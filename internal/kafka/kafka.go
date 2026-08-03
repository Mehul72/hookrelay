// Package kafka wraps franz-go with the two configurations HookRelay needs: a
// synchronous acked producer for the outbox publisher, and a manual-commit consumer
// for delivery workers.
package kafka

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kerr"
	"github.com/twmb/franz-go/pkg/kgo"
)

// Producer publishes outbox rows to Kafka.
type Producer struct {
	client *kgo.Client
	topic  string
}

// NewProducer builds a synchronous idempotent producer. Publisher restarts can
// still duplicate records, so consumers also deduplicate by delivery claim.
func NewProducer(brokers []string, topic, acks string) (*Producer, error) {
	ack := kgo.AllISRAcks()
	if acks == "leader" {
		ack = kgo.LeaderAck()
	}
	opts := []kgo.Opt{
		kgo.SeedBrokers(brokers...),
		kgo.DefaultProduceTopic(topic),
		kgo.RequiredAcks(ack),
		kgo.ProducerBatchCompression(kgo.SnappyCompression(), kgo.NoCompression()),
		kgo.RecordRetries(5),
		kgo.ProduceRequestTimeout(15 * time.Second),
		kgo.RetryTimeout(30 * time.Second),
	}
	if acks == "leader" {
		// franz-go requires idempotency to be disabled explicitly when acks != all.
		opts = append(opts, kgo.DisableIdempotentWrite())
	}
	client, err := kgo.NewClient(opts...)
	if err != nil {
		return nil, fmt.Errorf("new kafka producer: %w", err)
	}
	return &Producer{client: client, topic: topic}, nil
}

// Close flushes and shuts the producer down.
func (p *Producer) Close() { p.client.Close() }

// Ping verifies broker reachability, for /health/ready.
func (p *Producer) Ping(ctx context.Context) error { return p.client.Ping(ctx) }

// Message is one record to publish.
type Message struct {
	Key     string
	Value   []byte
	Headers map[string]string
	Topic   string
}

// ProduceSync returns after every record in the batch is acknowledged.
func (p *Producer) ProduceSync(ctx context.Context, msgs []Message) error {
	if len(msgs) == 0 {
		return nil
	}
	records := make([]*kgo.Record, 0, len(msgs))
	for _, m := range msgs {
		topic := m.Topic
		if topic == "" {
			topic = p.topic
		}
		r := &kgo.Record{
			Topic: topic,
			// The partition key is always the endpoint ID. See docs/adr/0003.
			Key:   []byte(m.Key),
			Value: m.Value,
		}
		for k, v := range m.Headers {
			r.Headers = append(r.Headers, kgo.RecordHeader{Key: k, Value: []byte(v)})
		}
		records = append(records, r)
	}
	results := p.client.ProduceSync(ctx, records...)
	return results.FirstErr()
}

// Consumer reads delivery messages with manual offset commits.
type Consumer struct {
	client *kgo.Client
}

// NewConsumer builds a consumer-group member with manual offset commits. Workers
// commit only after the delivery result is durable in PostgreSQL.
func NewConsumer(brokers []string, topic, group string, sessionTimeout time.Duration) (*Consumer, error) {
	client, err := kgo.NewClient(
		kgo.SeedBrokers(brokers...),
		kgo.ConsumerGroup(group),
		kgo.ConsumeTopics(topic),
		kgo.DisableAutoCommit(),
		kgo.SessionTimeout(sessionTimeout),
		// New consumer groups must include records produced while workers were down.
		kgo.ConsumeResetOffset(kgo.NewOffset().AtStart()),
		kgo.FetchMaxWait(500*time.Millisecond),
		// Bound memory use during backlog recovery.
		kgo.FetchMaxBytes(8*1024*1024),
	)
	if err != nil {
		return nil, fmt.Errorf("new kafka consumer: %w", err)
	}
	return &Consumer{client: client}, nil
}

// Poll fetches the next batch of records. It returns nil on context cancellation.
func (c *Consumer) Poll(ctx context.Context) (kgo.Fetches, error) {
	fetches := c.client.PollFetches(ctx)
	if fetches.IsClientClosed() {
		return nil, ErrClosed
	}
	if errs := fetches.Errors(); len(errs) > 0 {
		e := errs[0]
		if errors.Is(e.Err, context.Canceled) || errors.Is(e.Err, context.DeadlineExceeded) {
			return fetches, nil
		}
		// A retriable broker error (leader election, broker restart) is reported
		// so the caller can log and back off; franz-go retries internally.
		if kerr.IsRetriable(e.Err) {
			return fetches, fmt.Errorf("kafka fetch (retriable): %w", e.Err)
		}
		return fetches, fmt.Errorf("kafka fetch topic=%s partition=%d: %w", e.Topic, e.Partition, e.Err)
	}
	return fetches, nil
}

// ErrClosed is returned once the consumer client has been shut down.
var ErrClosed = errors.New("kafka consumer closed")

// CommitRecords commits the offsets of the given records, blocking until the broker
// confirms. Called only after the corresponding database writes have committed.
func (c *Consumer) CommitRecords(ctx context.Context, records ...*kgo.Record) error {
	if len(records) == 0 {
		return nil
	}
	if err := c.client.CommitRecords(ctx, records...); err != nil {
		return fmt.Errorf("commit offsets: %w", err)
	}
	return nil
}

// Close leaves the consumer group cleanly, triggering an immediate rebalance rather
// than making the rest of the group wait out the session timeout.
func (c *Consumer) Close() { c.client.Close() }

// Ping verifies broker reachability.
func (c *Consumer) Ping(ctx context.Context) error { return c.client.Ping(ctx) }

// EnsureTopic creates the delivery topic if it does not exist and waits until its
// partition metadata is visible.
func EnsureTopic(ctx context.Context, brokers []string, topic string, partitions int32, replication int16) error {
	client, err := kgo.NewClient(kgo.SeedBrokers(brokers...))
	if err != nil {
		return fmt.Errorf("admin client: %w", err)
	}
	defer client.Close()

	admin := kadm.NewClient(client)
	resp, err := admin.CreateTopic(ctx, partitions, replication, nil, topic)
	if err != nil {
		return fmt.Errorf("create topic %s: %w", topic, err)
	}
	if resp.Err != nil && !errors.Is(resp.Err, kerr.TopicAlreadyExists) {
		return fmt.Errorf("create topic %s: %w", topic, resp.Err)
	}
	// CreateTopics can return before leader metadata propagates.
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		details, err := admin.ListTopics(ctx, topic)
		if err == nil {
			if detail, ok := details[topic]; ok && detail.Err == nil && int32(len(detail.Partitions)) >= partitions {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("wait for topic %s metadata: %w", topic, ctx.Err())
		case <-ticker.C:
		}
	}
}

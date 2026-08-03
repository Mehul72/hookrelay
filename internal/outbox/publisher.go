// Package outbox implements the transactional-outbox publisher: the only component
// that turns committed PostgreSQL rows into Kafka messages.
package outbox

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Mehul72/hookrelay/internal/database"
	"github.com/Mehul72/hookrelay/internal/kafka"
	"github.com/Mehul72/hookrelay/internal/observability"
)

// Publisher drains the outbox table into Kafka.
type Publisher struct {
	db       *database.DB
	producer *kafka.Producer
	log      *slog.Logger
	metrics  *observability.Metrics

	batchSize    int
	pollInterval time.Duration
	// retentionSeconds bounds how long published rows are kept before pruning.
	retentionSeconds int
}

// Options configures a Publisher.
type Options struct {
	BatchSize        int
	PollInterval     time.Duration
	RetentionSeconds int
}

// New builds a Publisher.
func New(db *database.DB, producer *kafka.Producer, log *slog.Logger, m *observability.Metrics, opts Options) *Publisher {
	if opts.RetentionSeconds <= 0 {
		opts.RetentionSeconds = 3600
	}
	return &Publisher{
		db: db, producer: producer, log: log, metrics: m,
		batchSize: opts.BatchSize, pollInterval: opts.PollInterval,
		retentionSeconds: opts.RetentionSeconds,
	}
}

// Run drains the outbox until ctx is cancelled. Full batches are followed
// immediately; partial batches wait for the configured poll interval.
func (p *Publisher) Run(ctx context.Context) error {
	timer := time.NewTimer(0)
	defer timer.Stop()

	pruneTicker := time.NewTicker(5 * time.Minute)
	defer pruneTicker.Stop()

	backoff := p.pollInterval
	for {
		select {
		case <-ctx.Done():
			p.log.Info("outbox publisher stopping")
			return nil
		case <-pruneTicker.C:
			if n, err := p.db.PruneOutbox(ctx, p.retentionSeconds); err != nil {
				p.log.Warn("prune outbox failed", slog.Any("error", err))
			} else if n > 0 {
				p.log.Info("pruned published outbox rows", slog.Int64("rows", n))
			}
		case <-timer.C:
			n, err := p.PublishBatch(ctx)
			switch {
			case err != nil:
				// Kafka or PostgreSQL is unavailable. Back off so a total outage does
				// not turn into a hot loop hammering a recovering dependency; the
				// transaction rolled back, so nothing was marked published.
				p.log.Warn("publish batch failed", slog.Any("error", err))
				backoff = min(backoff*2, 5*time.Second)
				timer.Reset(backoff)
			case n == p.batchSize:
				backoff = p.pollInterval
				timer.Reset(0)
			default:
				backoff = p.pollInterval
				timer.Reset(p.pollInterval)
			}
		}
	}
}

// PublishBatch holds row locks while publishing, then marks acknowledged records
// published in the same transaction. A crash after Kafka acknowledges but before
// commit can duplicate a Kafka record; the delivery claim handles that downstream.
func (p *Publisher) PublishBatch(ctx context.Context) (int, error) {
	var published int
	err := p.db.InTx(ctx, func(tx pgx.Tx) error {
		msgs, err := database.ClaimOutboxBatch(ctx, tx, p.batchSize)
		if err != nil {
			return err
		}
		if len(msgs) == 0 {
			return nil
		}

		out := make([]kafka.Message, 0, len(msgs))
		ids := make([]uuid.UUID, 0, len(msgs))
		for _, m := range msgs {
			out = append(out, kafka.Message{
				Topic: m.Topic, Key: m.PartitionKey, Value: m.Payload, Headers: m.Headers,
			})
			ids = append(ids, m.ID)
		}

		if err := p.producer.ProduceSync(ctx, out); err != nil {
			return err
		}
		if err := database.MarkOutboxPublished(ctx, tx, ids); err != nil {
			return err
		}
		published = len(ids)
		return nil
	})
	if err != nil {
		return 0, err
	}
	if published > 0 {
		p.metrics.OutboxPublished.Add(float64(published))
		p.log.Debug("published outbox batch", slog.Int("count", published))
	}
	return published, nil
}

// RunBacklogGauge keeps hookrelay_outbox_backlog current.
func (p *Publisher) RunBacklogGauge(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			n, err := p.db.OutboxBacklog(ctx)
			if err != nil {
				if !errors.Is(err, context.Canceled) {
					p.log.Warn("outbox backlog query failed", slog.Any("error", err))
				}
				continue
			}
			p.metrics.OutboxBacklog.Set(float64(n))
		}
	}
}

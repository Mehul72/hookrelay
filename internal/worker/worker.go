// Package worker consumes delivery messages from Kafka and performs the signed
// HTTP delivery, holding an exclusive lease for the duration.
package worker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/twmb/franz-go/pkg/kgo"

	"github.com/Mehul72/hookrelay/internal/database"
	"github.com/Mehul72/hookrelay/internal/delivery"
	"github.com/Mehul72/hookrelay/internal/events"
	"github.com/Mehul72/hookrelay/internal/kafka"
	"github.com/Mehul72/hookrelay/internal/observability"
	"github.com/Mehul72/hookrelay/internal/ratelimit"
	"github.com/Mehul72/hookrelay/internal/security"
)

// Hooks exposes crash points used by fault tests. Production leaves them nil.
type Hooks struct {
	// AfterClaim runs once a lease is held but before the HTTP request is built.
	AfterClaim func(deliveryID uuid.UUID) error
	// AfterSend runs after the destination has responded but before the result is
	// written to PostgreSQL.
	AfterSend func(deliveryID uuid.UUID, resp delivery.Response) error
	// AfterRecord runs after the result is durably committed but before the Kafka
	// offset is committed.
	AfterRecord func(deliveryID uuid.UUID) error
}

// ErrSimulatedCrash is what the hooks return to abort processing without killing
// the test process.
var ErrSimulatedCrash = errors.New("simulated worker crash")

// Options configures a Worker.
type Options struct {
	Concurrency   int
	LeaseDuration time.Duration
	Backoff       delivery.Backoff
	Topic         string
	// WorkerID must be unique per process.
	WorkerID string
}

// Worker is one delivery-worker process.
type Worker struct {
	db       *database.DB
	consumer *kafka.Consumer
	sender   *delivery.Sender
	limiter  *ratelimit.Limiter
	cipher   *security.Cipher
	log      *slog.Logger
	metrics  *observability.Metrics
	opts     Options

	// Hooks is nil-valued in production.
	Hooks Hooks
}

// New builds a Worker.
func New(
	db *database.DB,
	consumer *kafka.Consumer,
	sender *delivery.Sender,
	limiter *ratelimit.Limiter,
	cipher *security.Cipher,
	log *slog.Logger,
	m *observability.Metrics,
	opts Options,
) *Worker {
	if opts.WorkerID == "" {
		host, _ := os.Hostname()
		opts.WorkerID = fmt.Sprintf("%s-%s", host, uuid.NewString()[:8])
	}
	if opts.Concurrency < 1 {
		opts.Concurrency = 1
	}
	return &Worker{
		db: db, consumer: consumer, sender: sender, limiter: limiter,
		cipher: cipher, log: log.With(slog.String("worker_id", opts.WorkerID)),
		metrics: m, opts: opts,
	}
}

// WorkerID returns this process's identity.
func (w *Worker) WorkerID() string { return w.opts.WorkerID }

// Run processes records concurrently and commits a fetched batch only after every
// result in it is durable.
func (w *Worker) Run(ctx context.Context) error {
	w.log.Info("delivery worker starting",
		slog.Int("concurrency", w.opts.Concurrency),
		slog.Duration("lease", w.opts.LeaseDuration))

	sem := make(chan struct{}, w.opts.Concurrency)

	for {
		if ctx.Err() != nil {
			w.log.Info("delivery worker stopped")
			return nil
		}

		fetches, err := w.consumer.Poll(ctx)
		if err != nil {
			if errors.Is(err, kafka.ErrClosed) || ctx.Err() != nil {
				return nil
			}
			w.log.Warn("kafka poll error", slog.Any("error", err))
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(time.Second):
			}
			continue
		}

		var (
			records  []*kgo.Record
			wg       sync.WaitGroup
			batchMu  sync.Mutex
			batchErr error
		)
		fetches.EachRecord(func(r *kgo.Record) { records = append(records, r) })
		if len(records) == 0 {
			continue
		}

		for _, rec := range records {
			// In-flight work gets a chance to finish during graceful shutdown.
			wg.Add(1)
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				wg.Done()
				w.log.Info("shutdown during batch dispatch; abandoning remaining records")
				wg.Wait()
				return nil
			}
			go func(r *kgo.Record) {
				defer wg.Done()
				defer func() { <-sem }()
				if err := w.processRecord(r); err != nil {
					batchMu.Lock()
					if batchErr == nil {
						batchErr = err
					}
					batchMu.Unlock()
				}
			}(rec)
		}
		wg.Wait()
		if batchErr != nil {
			// Leaving the group causes the uncommitted batch to be redelivered.
			return fmt.Errorf("batch contains non-durable delivery result: %w", batchErr)
		}

		commitCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		if err := w.consumer.CommitRecords(commitCtx, records...); err != nil {
			// The results are already durable; a failed commit only means the batch
			// is redelivered, where every message will fail to claim and exit.
			w.log.Warn("offset commit failed; batch will be redelivered",
				slog.Any("error", err), slog.Int("records", len(records)))
		}
		cancel()
	}
}

// processRecord returns an error when the delivery result is not durable.
func (w *Worker) processRecord(r *kgo.Record) error {
	var msg events.KafkaMessage
	if err := json.Unmarshal(r.Value, &msg); err != nil {
		// There is no delivery row to dead-letter for malformed transport data.
		w.log.Error("undecodable kafka message; skipping",
			slog.Any("error", err), slog.Int64("offset", r.Offset),
			slog.Int("partition", int(r.Partition)))
		return nil
	}

	ctx := observability.WithCorrelationID(context.Background(), msg.CorrelationID)
	// Keep request work within the lease window.
	ctx, cancel := context.WithTimeout(ctx, w.opts.LeaseDuration)
	defer cancel()

	log := observability.LoggerWith(ctx, w.log).With(
		slog.String("delivery_id", msg.DeliveryID.String()),
		slog.String("endpoint_id", msg.EndpointID.String()))

	w.metrics.InflightWorkers.Inc()
	defer w.metrics.InflightWorkers.Dec()

	err := w.deliver(ctx, log, msg)
	if err != nil && !errors.Is(err, ErrSimulatedCrash) {
		log.Error("delivery processing failed", slog.Any("error", err))
	}
	return err
}

func (w *Worker) deliver(ctx context.Context, log *slog.Logger, msg events.KafkaMessage) error {
	// The claim is the consumer-side deduplication point.
	target, err := w.db.ClaimDelivery(ctx, msg.DeliveryID, w.opts.WorkerID, w.opts.LeaseDuration)
	if err != nil {
		if errors.Is(err, database.ErrClaimNotAcquired) {
			w.metrics.DuplicateClaims.Inc()
			log.Debug("claim not acquired; duplicate or already terminal")
			return nil
		}
		return fmt.Errorf("claim delivery: %w", err)
	}

	if w.Hooks.AfterClaim != nil {
		if err := w.Hooks.AfterClaim(msg.DeliveryID); err != nil {
			return err
		}
	}

	// Endpoints may be deactivated after ingestion.
	if !target.EndpointActive {
		w.metrics.DeadLetters.WithLabelValues("endpoint_inactive").Inc()
		return w.db.FailClaim(ctx, msg.DeliveryID, w.opts.WorkerID,
			events.StateDeadLetter, "endpoint is inactive")
	}

	// Rate limits are checked while the lease is held.
	decision, rlErr := w.limiter.AllowDelivery(ctx,
		ratelimit.Quota{ID: target.Delivery.TenantID.String(), Rate: target.TenantRate, Burst: target.TenantBurst},
		ratelimit.Quota{ID: target.Delivery.EndpointID.String(), Rate: target.EndpointRate, Burst: target.EndpointBurst},
	)
	switch {
	case rlErr != nil:
		// Fail closed when Redis cannot enforce the shared limit.
		w.metrics.RateLimited.WithLabelValues("unavailable").Inc()
		log.Warn("rate limiter unavailable; rescheduling delivery", slog.Any("error", rlErr))
		return w.db.ReleaseClaim(ctx, msg.DeliveryID, w.opts.WorkerID,
			time.Now().Add(w.opts.Backoff.Delay(1)), "rate limiter unavailable")
	case !decision.Allowed:
		w.metrics.RateLimited.WithLabelValues(decision.Scope).Inc()
		retryAt := time.Now().Add(max(decision.RetryAfter, 100*time.Millisecond))
		log.Debug("rate limited; rescheduling",
			slog.String("scope", decision.Scope), slog.Duration("retry_after", decision.RetryAfter))
		return w.db.ReleaseClaim(ctx, msg.DeliveryID, w.opts.WorkerID, retryAt,
			"rate limited on "+decision.Scope)
	}

	// Decrypt the endpoint secret only for the request.
	secret, err := w.cipher.Decrypt(target.SecretCiphertext)
	if err != nil {
		// A missing re-wrap after master-key rotation is not retryable.
		w.metrics.DeadLetters.WithLabelValues("secret_undecryptable").Inc()
		return w.db.FailClaim(ctx, msg.DeliveryID, w.opts.WorkerID,
			events.StateDeadLetter, "signing secret could not be decrypted")
	}

	body := buildBody(target, msg)

	resp := w.sender.Send(ctx, delivery.Request{
		URL:           target.EndpointURL,
		Body:          body,
		EventID:       target.Delivery.EventID,
		DeliveryID:    target.Delivery.ID,
		Attempt:       target.Delivery.Attempt,
		Secret:        secret,
		CorrelationID: target.Delivery.CorrelationID,
	})
	for i := range secret {
		secret[i] = 0
	}

	w.metrics.DeliveryLatency.WithLabelValues(string(resp.Class.Outcome)).Observe(resp.Duration().Seconds())

	if w.Hooks.AfterSend != nil {
		if err := w.Hooks.AfterSend(msg.DeliveryID, resp); err != nil {
			return err
		}
	}

	nextState, nextAt, reason := w.decide(target, resp)

	rec := database.AttemptRecord{
		DeliveryID:    msg.DeliveryID,
		AttemptNumber: target.Delivery.Attempt,
		StartedAt:     resp.StartedAt,
		FinishedAt:    resp.FinishedAt,
		StatusCode:    resp.StatusCode,
		ResponseBody:  resp.Body,
		WorkerID:      w.opts.WorkerID,
	}
	if resp.Err != nil {
		e := resp.Err.Error()
		rec.Error = &e
	}

	// Give the database write an independent deadline once a response exists.
	recordCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()

	if err := w.db.CompleteAttempt(recordCtx, rec, nextState, nextAt); err != nil {
		if errors.Is(err, database.ErrLeaseLost) {
			log.Warn("lease lost before result recorded; reclaimer owns this delivery",
				slog.Int("attempt", target.Delivery.Attempt))
			return nil
		}
		return fmt.Errorf("record attempt: %w", err)
	}

	w.observe(target, resp, nextState, reason)
	log.Info("delivery attempt complete",
		slog.Int("attempt", target.Delivery.Attempt),
		slog.String("state", string(nextState)),
		slog.String("reason", reason),
		slog.Any("status", resp.StatusCode),
		slog.Duration("duration", resp.Duration()))

	if w.Hooks.AfterRecord != nil {
		return w.Hooks.AfterRecord(msg.DeliveryID)
	}
	return nil
}

// decide maps an attempt outcome onto the next delivery state.
func (w *Worker) decide(target *database.DeliveryTarget, resp delivery.Response) (events.DeliveryState, *time.Time, string) {
	class := resp.Class
	switch class.Outcome {
	case delivery.OutcomeSuccess:
		return events.StateSucceeded, nil, class.Reason

	case delivery.OutcomePermanent:
		return events.StateDeadLetter, nil, class.Reason

	default: // retryable
		if target.Delivery.Attempt >= target.Delivery.MaxAttempts {
			return events.StateDeadLetter, nil, "max_attempts_exhausted"
		}
		next := w.opts.Backoff.NextAttemptAt(time.Now(), target.Delivery.Attempt, class.RetryAfter)
		if next.After(target.Delivery.ExpiresAt) {
			return events.StateDeadLetter, nil, "max_age_exceeded"
		}
		return events.StateRetryScheduled, &next, class.Reason
	}
}

func (w *Worker) observe(target *database.DeliveryTarget, resp delivery.Response, state events.DeliveryState, reason string) {
	endpoint := target.Delivery.EndpointID.String()
	switch state {
	case events.StateSucceeded:
		w.metrics.DeliverySuccess.WithLabelValues(endpoint).Inc()
	case events.StateRetryScheduled:
		w.metrics.DeliveryFailure.WithLabelValues(endpoint, reason).Inc()
		w.metrics.RetriesScheduled.WithLabelValues(reason).Inc()
	case events.StateDeadLetter:
		w.metrics.DeliveryFailure.WithLabelValues(endpoint, reason).Inc()
		w.metrics.DeadLetters.WithLabelValues(reason).Inc()
	}
	_ = resp
}

// deliveryBody is the JSON envelope sent to destinations. The event payload is
// nested rather than merged so a customer payload can never shadow a platform field.
type deliveryBody struct {
	ID         uuid.UUID       `json:"id"`
	EventID    uuid.UUID       `json:"event_id"`
	DeliveryID uuid.UUID       `json:"delivery_id"`
	Type       string          `json:"type"`
	CreatedAt  string          `json:"created_at"`
	Attempt    int             `json:"attempt"`
	Data       json.RawMessage `json:"data"`
}

func buildBody(t *database.DeliveryTarget, msg events.KafkaMessage) []byte {
	b, err := json.Marshal(deliveryBody{
		ID:         msg.EventID,
		EventID:    msg.EventID,
		DeliveryID: t.Delivery.ID,
		Type:       t.EventType,
		CreatedAt:  t.Delivery.CreatedAt.UTC().Format(time.RFC3339Nano),
		Attempt:    t.Delivery.Attempt,
		Data:       t.Payload,
	})
	if err != nil {
		// t.Payload came out of a jsonb column, so it is valid JSON by construction;
		// this branch exists only so a marshal bug degrades to an empty envelope
		// rather than a panic in a worker goroutine.
		return []byte(`{"data":null}`)
	}
	return b
}

package database

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Mehul72/hookrelay/internal/events"
)

// ErrClaimNotAcquired means another worker holds a valid lease, or the delivery has
// already reached a terminal state. The caller must not send it again.
var ErrClaimNotAcquired = errors.New("delivery claim not acquired")

// ClaimDelivery atomically takes ownership of an eligible delivery and returns the
// data needed to send it.
func (db *DB) ClaimDelivery(ctx context.Context, deliveryID uuid.UUID, workerID string, lease time.Duration) (*DeliveryTarget, error) {
	t := &DeliveryTarget{}
	var (
		payloadRaw []byte
		nextAt     *time.Time
	)
	err := db.Pool.QueryRow(ctx, `
		WITH claimed AS (
			UPDATE deliveries d
			SET state            = 'delivering',
			    attempt          = d.attempt + 1,
			    lease_owner      = $2,
			    lease_expires_at = now() + make_interval(secs => $3),
			    updated_at       = now()
			WHERE d.id = $1
			  AND d.state IN ('queued', 'retry_scheduled')
			  AND (d.lease_expires_at IS NULL OR d.lease_expires_at < now())
			  AND d.expires_at > now()
			RETURNING d.*
		)
		SELECT c.id, c.event_id, c.tenant_id, c.endpoint_id, c.state, c.attempt,
		       c.max_attempts, c.next_attempt_at, c.expires_at, c.lease_owner,
		       c.lease_expires_at, c.correlation_id, c.created_at, c.updated_at,
		       e.url, e.active, e.secret_ciphertext, e.rate_limit_per_sec, e.rate_limit_burst,
		       t.rate_limit_per_sec, t.rate_limit_burst,
		       ev.event_type, ev.payload
		FROM claimed c
		JOIN endpoints e ON e.id = c.endpoint_id
		JOIN tenants   t ON t.id = c.tenant_id
		JOIN events    ev ON ev.id = c.event_id`,
		deliveryID, workerID, lease.Seconds(),
	).Scan(
		&t.Delivery.ID, &t.Delivery.EventID, &t.Delivery.TenantID, &t.Delivery.EndpointID,
		&t.Delivery.State, &t.Delivery.Attempt, &t.Delivery.MaxAttempts, &nextAt,
		&t.Delivery.ExpiresAt, &t.Delivery.LeaseOwner, &t.Delivery.LeaseExpiresAt,
		&t.Delivery.CorrelationID, &t.Delivery.CreatedAt, &t.Delivery.UpdatedAt,
		&t.EndpointURL, &t.EndpointActive, &t.SecretCiphertext, &t.EndpointRate, &t.EndpointBurst,
		&t.TenantRate, &t.TenantBurst, &t.EventType, &payloadRaw,
	)
	if err != nil {
		if normalize(err) == ErrNotFound {
			return nil, ErrClaimNotAcquired
		}
		return nil, fmt.Errorf("claim delivery: %w", err)
	}
	t.Delivery.NextAttemptAt = nextAt
	t.Payload = json.RawMessage(payloadRaw)
	return t, nil
}

// AttemptRecord is the outcome of one HTTP request to a destination.
type AttemptRecord struct {
	DeliveryID    uuid.UUID
	AttemptNumber int
	StartedAt     time.Time
	FinishedAt    time.Time
	StatusCode    *int
	ResponseBody  string
	Error         *string
	WorkerID      string
}

// CompleteAttempt records the request outcome and resulting state in one
// transaction. The lease-owner predicate fences workers whose lease was reclaimed.
func (db *DB) CompleteAttempt(
	ctx context.Context,
	rec AttemptRecord,
	nextState events.DeliveryState,
	nextAttemptAt *time.Time,
) error {
	if err := events.CanTransition(events.StateDelivering, nextState); err != nil {
		return err
	}
	leaseLost := false
	err := db.InTx(ctx, func(tx pgx.Tx) error {
		durationMS := int(rec.FinishedAt.Sub(rec.StartedAt).Milliseconds())
		// Retried writes of the same attempt are idempotent.
		if _, err := tx.Exec(ctx, `
			INSERT INTO delivery_attempts (id, delivery_id, attempt_number, started_at,
			                               finished_at, duration_ms, status_code,
			                               response_body, error, worker_id)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
			ON CONFLICT (delivery_id, attempt_number) DO NOTHING`,
			uuid.New(), rec.DeliveryID, rec.AttemptNumber, rec.StartedAt, rec.FinishedAt,
			durationMS, rec.StatusCode, rec.ResponseBody, rec.Error, rec.WorkerID,
		); err != nil {
			return fmt.Errorf("insert attempt: %w", err)
		}

		var completedAt any
		if nextState.Terminal() {
			completedAt = rec.FinishedAt
		}
		tag, err := tx.Exec(ctx, `
			UPDATE deliveries
			SET state            = $3,
			    next_attempt_at  = $4,
			    last_status_code = $5,
			    last_error       = $6,
			    lease_owner      = NULL,
			    lease_expires_at = NULL,
			    completed_at     = $7,
			    updated_at       = now()
			WHERE id = $1 AND state = 'delivering' AND lease_owner = $2`,
			rec.DeliveryID, rec.WorkerID, string(nextState), nextAttemptAt,
			rec.StatusCode, rec.Error, completedAt)
		if err != nil {
			return fmt.Errorf("update delivery state: %w", err)
		}
		if tag.RowsAffected() == 0 {
			// Keep the attempt for audit, but do not apply a stale result.
			leaseLost = true
			return nil
		}
		return nil
	})
	if err != nil {
		return err
	}
	if leaseLost {
		return ErrLeaseLost
	}
	return nil
}

// ErrLeaseLost means the worker's lease was reclaimed while its request was in
// flight, so its result was not applied to the delivery state.
var ErrLeaseLost = errors.New("delivery lease lost before result was recorded")

// ReleaseClaim returns unsent work to retry_scheduled without consuming an attempt.
func (db *DB) ReleaseClaim(ctx context.Context, deliveryID uuid.UUID, workerID string, nextAttemptAt time.Time, reason string) error {
	_, err := db.Pool.Exec(ctx, `
		UPDATE deliveries
		SET state            = 'retry_scheduled',
		    next_attempt_at  = $3,
		    last_error       = $4,
		    attempt          = GREATEST(attempt - 1, 0),
		    lease_owner      = NULL,
		    lease_expires_at = NULL,
		    updated_at       = now()
		WHERE id = $1 AND state = 'delivering' AND lease_owner = $2`,
		deliveryID, workerID, nextAttemptAt, reason)
	if err != nil {
		return fmt.Errorf("release claim: %w", err)
	}
	return nil
}

// FailClaim moves a claimed delivery straight to a terminal state without an HTTP
// attempt — for example when the endpoint has been deactivated since ingestion.
func (db *DB) FailClaim(ctx context.Context, deliveryID uuid.UUID, workerID string, state events.DeliveryState, reason string) error {
	if err := events.CanTransition(events.StateDelivering, state); err != nil {
		return err
	}
	_, err := db.Pool.Exec(ctx, `
		UPDATE deliveries
		SET state            = $3,
		    last_error       = $4,
		    next_attempt_at  = NULL,
		    lease_owner      = NULL,
		    lease_expires_at = NULL,
		    completed_at     = now(),
		    updated_at       = now()
		WHERE id = $1 AND state = 'delivering' AND lease_owner = $2`,
		deliveryID, workerID, string(state), reason)
	if err != nil {
		return fmt.Errorf("fail claim: %w", err)
	}
	return nil
}

// ReclaimExpiredLeases moves abandoned work back to retry_scheduled. A slow request
// may still cause a duplicate send; CompleteAttempt fences its stale result.
func (db *DB) ReclaimExpiredLeases(ctx context.Context, limit int) (int64, error) {
	tag, err := db.Pool.Exec(ctx, `
		WITH expired AS (
			SELECT id FROM deliveries
			WHERE state = 'delivering' AND lease_expires_at < now()
			ORDER BY lease_expires_at
			LIMIT $1
			FOR UPDATE SKIP LOCKED
		)
		UPDATE deliveries d
		SET state            = 'retry_scheduled',
		    next_attempt_at  = now(),
		    lease_owner      = NULL,
		    lease_expires_at = NULL,
		    last_error       = COALESCE(d.last_error, 'worker lease expired; delivery reclaimed'),
		    updated_at       = now()
		FROM expired
		WHERE d.id = expired.id`, limit)
	if err != nil {
		return 0, fmt.Errorf("reclaim expired leases: %w", err)
	}
	return tag.RowsAffected(), nil
}

// ExpireOverdueDeliveries dead-letters retries whose max delivery age has passed.
// A delivery whose destination is down for longer than its retry window must not be
// re-enqueued forever.
func (db *DB) ExpireOverdueDeliveries(ctx context.Context, limit int) (int64, error) {
	tag, err := db.Pool.Exec(ctx, `
		WITH overdue AS (
			SELECT id FROM deliveries
			WHERE state IN ('queued','retry_scheduled') AND expires_at <= now()
			ORDER BY expires_at
			LIMIT $1
			FOR UPDATE SKIP LOCKED
		)
		UPDATE deliveries d
		SET state        = 'dead_letter',
		    last_error   = COALESCE(d.last_error, '') || ' [max delivery age exceeded]',
		    next_attempt_at = NULL,
		    completed_at = now(),
		    updated_at   = now()
		FROM overdue
		WHERE d.id = overdue.id`, limit)
	if err != nil {
		return 0, fmt.Errorf("expire overdue deliveries: %w", err)
	}
	return tag.RowsAffected(), nil
}

// EnqueueDueRetries moves due deliveries to queued and inserts their outbox records
// in one transaction. SKIP LOCKED allows several schedulers to drain concurrently.
func (db *DB) EnqueueDueRetries(ctx context.Context, topic string, limit int) (int, error) {
	var enqueued int
	err := db.InTx(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id, event_id, tenant_id, endpoint_id, attempt, next_attempt_at, correlation_id
			FROM deliveries
			WHERE state = 'retry_scheduled'
			  AND next_attempt_at <= now()
			  AND expires_at > now()
			ORDER BY next_attempt_at
			LIMIT $1
			FOR UPDATE SKIP LOCKED`, limit)
		if err != nil {
			return fmt.Errorf("select due retries: %w", err)
		}
		type due struct {
			id, eventID, tenantID, endpointID uuid.UUID
			attempt                           int
			nextAttemptAt                     time.Time
			correlationID                     string
		}
		var batch []due
		for rows.Next() {
			var d due
			if err := rows.Scan(&d.id, &d.eventID, &d.tenantID, &d.endpointID, &d.attempt, &d.nextAttemptAt, &d.correlationID); err != nil {
				rows.Close()
				return err
			}
			batch = append(batch, d)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		if len(batch) == 0 {
			return nil
		}

		ids := make([]uuid.UUID, 0, len(batch))
		for _, d := range batch {
			msg, err := json.Marshal(events.KafkaMessage{
				DeliveryID: d.id, EventID: d.eventID, EndpointID: d.endpointID,
				TenantID: d.tenantID, CorrelationID: d.correlationID, Reason: "retry",
			})
			if err != nil {
				return fmt.Errorf("marshal retry message: %w", err)
			}
			if err := insertOutboxTx(ctx, tx, outboxRow{
				PartitionKey: d.endpointID.String(),
				Topic:        topic,
				Payload:      msg,
				Headers:      map[string]string{"correlation_id": d.correlationID},
				// Unsent work does not consume an attempt, so the schedule timestamp is
				// part of the key to avoid colliding with the initial message.
				DedupKey: fmt.Sprintf("delivery:%s:retry:%d:%d", d.id, d.attempt, d.nextAttemptAt.UnixMicro()),
			}); err != nil {
				return err
			}
			ids = append(ids, d.id)
		}

		tag, err := tx.Exec(ctx, `
			UPDATE deliveries
			SET state = 'queued', next_attempt_at = NULL, updated_at = now()
			WHERE id = ANY($1) AND state = 'retry_scheduled'`, ids)
		if err != nil {
			return fmt.Errorf("mark retries queued: %w", err)
		}
		enqueued = int(tag.RowsAffected())
		return nil
	})
	return enqueued, err
}

// RetryBacklog counts due retries, for the hookrelay_retry_backlog gauge.
func (db *DB) RetryBacklog(ctx context.Context) (int64, error) {
	var n int64
	err := db.Pool.QueryRow(ctx, `
		SELECT count(*) FROM deliveries
		WHERE state = 'retry_scheduled' AND next_attempt_at <= now()`).Scan(&n)
	return n, err
}

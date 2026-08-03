package database

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Mehul72/hookrelay/internal/events"
)

// Page describes a keyset-free offset page. Offset pagination is adequate here: the
// operations API is for humans and support tooling, not for bulk export.
type Page struct {
	Limit  int
	Offset int
}

const eventColumns = `id, tenant_id, endpoint_id, event_type, payload,
	idempotency_key, correlation_id, created_at`

func scanEvent(row pgx.Row) (*events.Event, error) {
	e := &events.Event{}
	var payload []byte
	if err := row.Scan(&e.ID, &e.TenantID, &e.EndpointID, &e.EventType, &payload,
		&e.IdempotencyKey, &e.CorrelationID, &e.CreatedAt); err != nil {
		return nil, normalize(err)
	}
	e.Payload = json.RawMessage(payload)
	return e, nil
}

// EventByID fetches one event scoped to its tenant.
func (db *DB) EventByID(ctx context.Context, tenantID, id uuid.UUID) (*events.Event, error) {
	return scanEvent(db.Pool.QueryRow(ctx,
		`SELECT `+eventColumns+` FROM events WHERE id = $1 AND tenant_id = $2`, id, tenantID))
}

// ListEvents returns a tenant's events newest first, optionally filtered by endpoint.
func (db *DB) ListEvents(ctx context.Context, tenantID uuid.UUID, endpointID *uuid.UUID, p Page) ([]*events.Event, error) {
	rows, err := db.Pool.Query(ctx,
		`SELECT `+eventColumns+` FROM events
		 WHERE tenant_id = $1 AND ($2::uuid IS NULL OR endpoint_id = $2)
		 ORDER BY created_at DESC, id DESC LIMIT $3 OFFSET $4`,
		tenantID, endpointID, p.Limit, p.Offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*events.Event{}
	for rows.Next() {
		e, err := scanEvent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

const deliveryColumns = `id, event_id, tenant_id, endpoint_id, state, attempt, max_attempts,
	next_attempt_at, expires_at, lease_owner, lease_expires_at, last_status_code,
	last_error, replayed_from, correlation_id, created_at, updated_at, completed_at`

func scanDelivery(row pgx.Row) (*events.Delivery, error) {
	d := &events.Delivery{}
	if err := row.Scan(&d.ID, &d.EventID, &d.TenantID, &d.EndpointID, &d.State, &d.Attempt,
		&d.MaxAttempts, &d.NextAttemptAt, &d.ExpiresAt, &d.LeaseOwner, &d.LeaseExpiresAt,
		&d.LastStatusCode, &d.LastError, &d.ReplayedFrom, &d.CorrelationID,
		&d.CreatedAt, &d.UpdatedAt, &d.CompletedAt); err != nil {
		return nil, normalize(err)
	}
	return d, nil
}

// DeliveryByID fetches one delivery scoped to its tenant.
func (db *DB) DeliveryByID(ctx context.Context, tenantID, id uuid.UUID) (*events.Delivery, error) {
	return scanDelivery(db.Pool.QueryRow(ctx,
		`SELECT `+deliveryColumns+` FROM deliveries WHERE id = $1 AND tenant_id = $2`, id, tenantID))
}

// ListDeliveries returns deliveries newest first with optional state/event filters.
func (db *DB) ListDeliveries(ctx context.Context, tenantID uuid.UUID, state *string, eventID *uuid.UUID, p Page) ([]*events.Delivery, error) {
	rows, err := db.Pool.Query(ctx,
		`SELECT `+deliveryColumns+` FROM deliveries
		 WHERE tenant_id = $1
		   AND ($2::text IS NULL OR state = $2)
		   AND ($3::uuid IS NULL OR event_id = $3)
		 ORDER BY created_at DESC, id DESC LIMIT $4 OFFSET $5`,
		tenantID, state, eventID, p.Limit, p.Offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*events.Delivery{}
	for rows.Next() {
		d, err := scanDelivery(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// ListDeadLetters returns permanently failed deliveries newest first.
func (db *DB) ListDeadLetters(ctx context.Context, tenantID uuid.UUID, p Page) ([]*events.Delivery, error) {
	state := string(events.StateDeadLetter)
	return db.ListDeliveries(ctx, tenantID, &state, nil, p)
}

// ListAttempts returns the full attempt history of one delivery, oldest first.
func (db *DB) ListAttempts(ctx context.Context, tenantID, deliveryID uuid.UUID) ([]*events.Attempt, error) {
	rows, err := db.Pool.Query(ctx, `
		SELECT a.id, a.delivery_id, a.attempt_number, a.started_at, a.finished_at,
		       a.duration_ms, a.status_code, a.response_body, a.error, a.worker_id
		FROM delivery_attempts a
		JOIN deliveries d ON d.id = a.delivery_id
		WHERE a.delivery_id = $1 AND d.tenant_id = $2
		ORDER BY a.attempt_number`, deliveryID, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*events.Attempt{}
	for rows.Next() {
		a := &events.Attempt{}
		if err := rows.Scan(&a.ID, &a.DeliveryID, &a.AttemptNumber, &a.StartedAt,
			&a.FinishedAt, &a.DurationMS, &a.StatusCode, &a.ResponseBody,
			&a.Error, &a.WorkerID); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// ---------------------------------------------------------------------------
// Replay
// ---------------------------------------------------------------------------

// ErrNotDeadLetter means the delivery is not in a replayable state.
var ErrNotDeadLetter = fmt.Errorf("delivery is not in dead_letter state")

// ReplayDeadLetter creates a NEW delivery for the same event rather than resetting
// the failed one. The original row and its attempt history stay exactly as they
// were, which is what makes post-mortem debugging possible; the new delivery records
// replayed_from so the chain is traceable, and a replay_audit row records who asked.
//
// The new delivery, the audit row and the outbox message are written in one
// transaction, so a replay either becomes fully visible or does not happen at all.
func (db *DB) ReplayDeadLetter(ctx context.Context, tenantID, deliveryID uuid.UUID, triggeredBy, reason, topic string, maxAge time.Duration) (*events.Delivery, error) {
	var newDelivery *events.Delivery
	err := db.InTx(ctx, func(tx pgx.Tx) error {
		var (
			eventID, endpointID uuid.UUID
			state               string
			maxAttempts         int
			correlationID       string
		)
		err := tx.QueryRow(ctx, `
			SELECT event_id, endpoint_id, state, max_attempts, correlation_id
			FROM deliveries WHERE id = $1 AND tenant_id = $2
			FOR UPDATE`, deliveryID, tenantID).Scan(
			&eventID, &endpointID, &state, &maxAttempts, &correlationID)
		if err != nil {
			return normalize(err)
		}
		if events.DeliveryState(state) != events.StateDeadLetter {
			return ErrNotDeadLetter
		}

		newID := uuid.New()
		d := &events.Delivery{}
		err = tx.QueryRow(ctx, `
			INSERT INTO deliveries (id, event_id, tenant_id, endpoint_id, state, attempt,
			                        max_attempts, expires_at, replayed_from, correlation_id)
			VALUES ($1,$2,$3,$4,'queued',0,$5, now() + $6::interval, $7, $8)
			RETURNING `+deliveryColumns,
			newID, eventID, tenantID, endpointID, maxAttempts,
			intervalArg(maxAge), deliveryID, correlationID,
		).Scan(&d.ID, &d.EventID, &d.TenantID, &d.EndpointID, &d.State, &d.Attempt,
			&d.MaxAttempts, &d.NextAttemptAt, &d.ExpiresAt, &d.LeaseOwner, &d.LeaseExpiresAt,
			&d.LastStatusCode, &d.LastError, &d.ReplayedFrom, &d.CorrelationID,
			&d.CreatedAt, &d.UpdatedAt, &d.CompletedAt)
		if err != nil {
			return fmt.Errorf("insert replay delivery: %w", err)
		}

		if _, err := tx.Exec(ctx, `
			INSERT INTO replay_audit (id, original_delivery_id, new_delivery_id, tenant_id,
			                          triggered_by, reason)
			VALUES ($1,$2,$3,$4,$5,$6)`,
			uuid.New(), deliveryID, newID, tenantID, triggeredBy, reason); err != nil {
			return fmt.Errorf("insert replay audit: %w", err)
		}

		msg, err := json.Marshal(events.KafkaMessage{
			DeliveryID: newID, EventID: eventID, EndpointID: endpointID,
			TenantID: tenantID, CorrelationID: correlationID, Reason: "replay",
		})
		if err != nil {
			return fmt.Errorf("marshal replay message: %w", err)
		}
		if err := insertOutboxTx(ctx, tx, outboxRow{
			PartitionKey: endpointID.String(),
			Topic:        topic,
			Payload:      msg,
			Headers:      map[string]string{"correlation_id": correlationID},
			DedupKey:     "delivery:" + newID.String() + ":0",
		}); err != nil {
			return err
		}
		newDelivery = d
		return nil
	})
	if err != nil {
		return nil, err
	}
	return newDelivery, nil
}

// ListReplays returns the replay audit trail for one original delivery.
func (db *DB) ListReplays(ctx context.Context, tenantID, deliveryID uuid.UUID) ([]*events.ReplayAudit, error) {
	rows, err := db.Pool.Query(ctx, `
		SELECT id, original_delivery_id, new_delivery_id, tenant_id, triggered_by, reason, created_at
		FROM replay_audit WHERE original_delivery_id = $1 AND tenant_id = $2
		ORDER BY created_at DESC`, deliveryID, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*events.ReplayAudit{}
	for rows.Next() {
		r := &events.ReplayAudit{}
		if err := rows.Scan(&r.ID, &r.OriginalDeliveryID, &r.NewDeliveryID, &r.TenantID,
			&r.TriggeredBy, &r.Reason, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

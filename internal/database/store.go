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

// ---------------------------------------------------------------------------
// Tenants
// ---------------------------------------------------------------------------

// CreateTenant inserts a tenant with an already-hashed API key.
func (db *DB) CreateTenant(ctx context.Context, name string, keyHash []byte, keyPrefix string, ratePerSec, burst int) (*events.Tenant, error) {
	t := &events.Tenant{
		ID: uuid.New(), Name: name,
		RateLimitPerSec: ratePerSec, RateLimitBurst: burst,
	}
	err := db.Pool.QueryRow(ctx, `
		INSERT INTO tenants (id, name, api_key_hash, api_key_prefix, rate_limit_per_sec, rate_limit_burst)
		VALUES ($1, $2, $3, $4, $5, $6)
		RETURNING created_at, updated_at`,
		t.ID, name, keyHash, keyPrefix, ratePerSec, burst,
	).Scan(&t.CreatedAt, &t.UpdatedAt)
	if err != nil {
		return nil, fmt.Errorf("insert tenant: %w", err)
	}
	return t, nil
}

// TenantByAPIKeyHash resolves an authenticated tenant. A single unique-index lookup.
func (db *DB) TenantByAPIKeyHash(ctx context.Context, hash []byte) (*events.Tenant, error) {
	t := &events.Tenant{}
	err := db.Pool.QueryRow(ctx, `
		SELECT id, name, rate_limit_per_sec, rate_limit_burst, created_at, updated_at
		FROM tenants WHERE api_key_hash = $1`, hash,
	).Scan(&t.ID, &t.Name, &t.RateLimitPerSec, &t.RateLimitBurst, &t.CreatedAt, &t.UpdatedAt)
	if err != nil {
		return nil, normalize(err)
	}
	return t, nil
}

// ---------------------------------------------------------------------------
// Endpoints
// ---------------------------------------------------------------------------

// CreateEndpoint stores an endpoint with its signing secret already encrypted.
func (db *DB) CreateEndpoint(ctx context.Context, e *events.Endpoint, secretCiphertext []byte) error {
	e.ID = uuid.New()
	err := db.Pool.QueryRow(ctx, `
		INSERT INTO endpoints (id, tenant_id, url, description, secret_ciphertext, active,
		                       rate_limit_per_sec, rate_limit_burst, max_attempts, max_retry_seconds)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
		RETURNING created_at, updated_at`,
		e.ID, e.TenantID, e.URL, e.Description, secretCiphertext, e.Active,
		e.RateLimitPerSec, e.RateLimitBurst, e.MaxAttempts, e.MaxRetrySeconds,
	).Scan(&e.CreatedAt, &e.UpdatedAt)
	if err != nil {
		return fmt.Errorf("insert endpoint: %w", err)
	}
	return nil
}

const endpointColumns = `id, tenant_id, url, description, active, rate_limit_per_sec,
	rate_limit_burst, max_attempts, max_retry_seconds, created_at, updated_at`

func scanEndpoint(row pgx.Row) (*events.Endpoint, error) {
	e := &events.Endpoint{}
	err := row.Scan(&e.ID, &e.TenantID, &e.URL, &e.Description, &e.Active,
		&e.RateLimitPerSec, &e.RateLimitBurst, &e.MaxAttempts, &e.MaxRetrySeconds,
		&e.CreatedAt, &e.UpdatedAt)
	if err != nil {
		return nil, normalize(err)
	}
	return e, nil
}

// EndpointByID fetches one endpoint scoped to its owning tenant.
func (db *DB) EndpointByID(ctx context.Context, tenantID, id uuid.UUID) (*events.Endpoint, error) {
	return scanEndpoint(db.Pool.QueryRow(ctx,
		`SELECT `+endpointColumns+` FROM endpoints WHERE id = $1 AND tenant_id = $2`, id, tenantID))
}

// ListEndpoints returns a tenant's endpoints newest first.
func (db *DB) ListEndpoints(ctx context.Context, tenantID uuid.UUID, limit, offset int) ([]*events.Endpoint, error) {
	rows, err := db.Pool.Query(ctx,
		`SELECT `+endpointColumns+` FROM endpoints WHERE tenant_id = $1
		 ORDER BY created_at DESC, id DESC LIMIT $2 OFFSET $3`, tenantID, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*events.Endpoint
	for rows.Next() {
		e, err := scanEndpoint(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// EndpointPatch carries the optional fields of PATCH /v1/endpoints/{id}.
type EndpointPatch struct {
	URL             *string
	Description     *string
	Active          *bool
	RateLimitPerSec *int
	RateLimitBurst  *int
	MaxAttempts     *int
	MaxRetrySeconds *int
	SecretCipher    []byte
}

// UpdateEndpoint applies a partial update. COALESCE keeps unset fields untouched
// without building dynamic SQL.
func (db *DB) UpdateEndpoint(ctx context.Context, tenantID, id uuid.UUID, p EndpointPatch) (*events.Endpoint, error) {
	var cipher any
	if p.SecretCipher != nil {
		cipher = p.SecretCipher
	}
	return scanEndpoint(db.Pool.QueryRow(ctx, `
		UPDATE endpoints SET
			url                = COALESCE($3, url),
			description        = COALESCE($4, description),
			active             = COALESCE($5, active),
			rate_limit_per_sec = COALESCE($6, rate_limit_per_sec),
			rate_limit_burst   = COALESCE($7, rate_limit_burst),
			max_attempts       = COALESCE($8, max_attempts),
			max_retry_seconds  = COALESCE($9, max_retry_seconds),
			secret_ciphertext  = COALESCE($10, secret_ciphertext),
			updated_at         = now()
		WHERE id = $1 AND tenant_id = $2
		RETURNING `+endpointColumns,
		id, tenantID, p.URL, p.Description, p.Active, p.RateLimitPerSec,
		p.RateLimitBurst, p.MaxAttempts, p.MaxRetrySeconds, cipher))
}

// DeliveryTarget contains the joined delivery data used by a worker.
type DeliveryTarget struct {
	Delivery         events.Delivery
	EndpointURL      string
	EndpointActive   bool
	SecretCiphertext []byte
	EndpointRate     int
	EndpointBurst    int
	TenantRate       int
	TenantBurst      int
	EventType        string
	Payload          json.RawMessage
}

// ---------------------------------------------------------------------------
// Event ingestion
// ---------------------------------------------------------------------------

// IngestParams describes one accepted event.
type IngestParams struct {
	TenantID       uuid.UUID
	Endpoint       *events.Endpoint
	EventType      string
	Payload        json.RawMessage
	IdempotencyKey *string
	RequestHash    []byte
	CorrelationID  string
	MaxAge         time.Duration
	Topic          string
}

// IngestResult reports what the ingest transaction produced.
type IngestResult struct {
	Event      *events.Event
	DeliveryID uuid.UUID
	// Replayed is true when an existing event with the same idempotency key and an
	// identical request hash was returned instead of creating a second one.
	Replayed bool
}

// EventsIdempotencyConstraint is the unique index backing idempotent ingestion.
const EventsIdempotencyConstraint = "events_tenant_idempotency_key_uniq"

// ErrIdempotencyConflict means the key was reused with different content.
type ErrIdempotencyConflict struct{ ExistingEventID uuid.UUID }

func (e *ErrIdempotencyConflict) Error() string {
	return fmt.Sprintf("idempotency key already used for event %s with different content", e.ExistingEventID)
}

// IngestEvent writes the event, delivery and outbox row in one transaction.
func (db *DB) IngestEvent(ctx context.Context, p IngestParams) (*IngestResult, error) {
	// The transactional path below still handles a concurrent duplicate.
	if p.IdempotencyKey != nil {
		if res, err := db.lookupIdempotent(ctx, p); err != nil {
			return nil, err
		} else if res != nil {
			return res, nil
		}
	}

	var result *IngestResult
	err := db.InTx(ctx, func(tx pgx.Tx) error {
		ev := &events.Event{
			ID: uuid.New(), TenantID: p.TenantID, EndpointID: p.Endpoint.ID,
			EventType: p.EventType, Payload: p.Payload,
			IdempotencyKey: p.IdempotencyKey, CorrelationID: p.CorrelationID,
		}
		err := tx.QueryRow(ctx, `
			INSERT INTO events (id, tenant_id, endpoint_id, event_type, payload,
			                    idempotency_key, request_hash, correlation_id)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING created_at`,
			ev.ID, ev.TenantID, ev.EndpointID, ev.EventType, []byte(p.Payload),
			p.IdempotencyKey, p.RequestHash, p.CorrelationID,
		).Scan(&ev.CreatedAt)
		if err != nil {
			return fmt.Errorf("insert event: %w", err)
		}

		deliveryID := uuid.New()
		maxAge := p.MaxAge
		if secs := p.Endpoint.MaxRetrySeconds; secs > 0 {
			maxAge = time.Duration(secs) * time.Second
		}
		_, err = tx.Exec(ctx, `
			INSERT INTO deliveries (id, event_id, tenant_id, endpoint_id, state, attempt,
			                        max_attempts, expires_at, correlation_id)
			VALUES ($1,$2,$3,$4,'queued',0,$5,now() + $6::interval,$7)`,
			deliveryID, ev.ID, p.TenantID, p.Endpoint.ID, p.Endpoint.MaxAttempts,
			intervalArg(maxAge), p.CorrelationID)
		if err != nil {
			return fmt.Errorf("insert delivery: %w", err)
		}

		msg, err := json.Marshal(events.KafkaMessage{
			DeliveryID: deliveryID, EventID: ev.ID, EndpointID: p.Endpoint.ID,
			TenantID: p.TenantID, CorrelationID: p.CorrelationID, Reason: "event",
		})
		if err != nil {
			return fmt.Errorf("marshal kafka message: %w", err)
		}
		if err := insertOutboxTx(ctx, tx, outboxRow{
			PartitionKey: p.Endpoint.ID.String(),
			Topic:        p.Topic,
			Payload:      msg,
			Headers:      map[string]string{"correlation_id": p.CorrelationID},
			// First delivery of a delivery ID: attempt 0 disambiguates it from retries.
			DedupKey: "delivery:" + deliveryID.String() + ":0",
		}); err != nil {
			return err
		}

		result = &IngestResult{Event: ev, DeliveryID: deliveryID}
		return nil
	})

	// Resolve a concurrent duplicate against the winning row.
	if err != nil && IsUniqueViolation(err, EventsIdempotencyConstraint) && p.IdempotencyKey != nil {
		res, lookupErr := db.lookupIdempotent(ctx, p)
		if lookupErr != nil {
			return nil, lookupErr
		}
		if res != nil {
			return res, nil
		}
	}
	if err != nil {
		return nil, err
	}
	return result, nil
}

// lookupIdempotent returns nil when the key is unused and ErrIdempotencyConflict
// when its request hash differs.
func (db *DB) lookupIdempotent(ctx context.Context, p IngestParams) (*IngestResult, error) {
	var (
		ev         events.Event
		storedHash []byte
		payloadRaw []byte
		deliveryID uuid.UUID
	)
	err := db.Pool.QueryRow(ctx, `
		SELECT e.id, e.tenant_id, e.endpoint_id, e.event_type, e.payload,
		       e.request_hash, e.correlation_id, e.created_at,
		       (SELECT d.id FROM deliveries d WHERE d.event_id = e.id
		        ORDER BY d.created_at LIMIT 1)
		FROM events e
		WHERE e.tenant_id = $1 AND e.idempotency_key = $2`,
		p.TenantID, *p.IdempotencyKey,
	).Scan(&ev.ID, &ev.TenantID, &ev.EndpointID, &ev.EventType, &payloadRaw,
		&storedHash, &ev.CorrelationID, &ev.CreatedAt, &deliveryID)
	if err != nil {
		if normalize(err) == ErrNotFound {
			return nil, nil
		}
		return nil, err
	}
	if !bytesEqual(storedHash, p.RequestHash) {
		return nil, &ErrIdempotencyConflict{ExistingEventID: ev.ID}
	}
	ev.Payload = payloadRaw
	ev.IdempotencyKey = p.IdempotencyKey
	return &IngestResult{Event: &ev, DeliveryID: deliveryID, Replayed: true}, nil
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func intervalArg(d time.Duration) string {
	return fmt.Sprintf("%d seconds", int64(d.Seconds()))
}

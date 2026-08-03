package database

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// outboxRow is one pending Kafka message stored transactionally with the state
// change that caused it.
type outboxRow struct {
	PartitionKey string
	Topic        string
	Payload      []byte
	Headers      map[string]string
	DedupKey     string
}

// insertOutboxTx appends a message to the outbox inside the caller's transaction.
// The dedup key is an additional guard against duplicate retry schedules.
func insertOutboxTx(ctx context.Context, tx pgx.Tx, r outboxRow) error {
	headers, err := json.Marshal(r.Headers)
	if err != nil {
		return fmt.Errorf("marshal outbox headers: %w", err)
	}
	_, err = tx.Exec(ctx, `
		INSERT INTO outbox (id, partition_key, topic, payload, headers, dedup_key)
		VALUES ($1,$2,$3,$4,$5,$6)
		ON CONFLICT (dedup_key) DO NOTHING`,
		uuid.New(), r.PartitionKey, r.Topic, r.Payload, headers, r.DedupKey)
	if err != nil {
		return fmt.Errorf("insert outbox: %w", err)
	}
	return nil
}

// OutboxMessage is a claimed, not-yet-published outbox row.
type OutboxMessage struct {
	ID           uuid.UUID
	PartitionKey string
	Topic        string
	Payload      []byte
	Headers      map[string]string
}

// ClaimOutboxBatch locks unpublished rows while allowing other publishers to work
// on the rest of the backlog.
func ClaimOutboxBatch(ctx context.Context, tx pgx.Tx, limit int) ([]OutboxMessage, error) {
	rows, err := tx.Query(ctx, `
		SELECT id, partition_key, topic, payload, headers
		FROM outbox
		WHERE published_at IS NULL
		ORDER BY created_at, id
		LIMIT $1
		FOR UPDATE SKIP LOCKED`, limit)
	if err != nil {
		return nil, fmt.Errorf("claim outbox batch: %w", err)
	}
	defer rows.Close()

	var out []OutboxMessage
	for rows.Next() {
		var (
			m          OutboxMessage
			headersRaw []byte
		)
		if err := rows.Scan(&m.ID, &m.PartitionKey, &m.Topic, &m.Payload, &headersRaw); err != nil {
			return nil, err
		}
		if len(headersRaw) > 0 {
			if err := json.Unmarshal(headersRaw, &m.Headers); err != nil {
				return nil, fmt.Errorf("decode outbox headers: %w", err)
			}
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// MarkOutboxPublished stamps acknowledged rows inside the publisher transaction.
func MarkOutboxPublished(ctx context.Context, tx pgx.Tx, ids []uuid.UUID) error {
	if len(ids) == 0 {
		return nil
	}
	_, err := tx.Exec(ctx,
		`UPDATE outbox SET published_at = now() WHERE id = ANY($1)`, ids)
	if err != nil {
		return fmt.Errorf("mark outbox published: %w", err)
	}
	return nil
}

// OutboxBacklog counts unpublished rows, for the hookrelay_outbox_backlog gauge.
func (db *DB) OutboxBacklog(ctx context.Context) (int64, error) {
	var n int64
	err := db.Pool.QueryRow(ctx,
		`SELECT count(*) FROM outbox WHERE published_at IS NULL`).Scan(&n)
	return n, err
}

// PruneOutbox deletes published rows older than the retention window. Without this
// the partial index stays small but the heap grows without bound.
func (db *DB) PruneOutbox(ctx context.Context, olderThanSeconds int) (int64, error) {
	tag, err := db.Pool.Exec(ctx, `
		DELETE FROM outbox
		WHERE published_at IS NOT NULL
		  AND published_at < now() - make_interval(secs => $1)`, olderThanSeconds)
	if err != nil {
		return 0, fmt.Errorf("prune outbox: %w", err)
	}
	return tag.RowsAffected(), nil
}

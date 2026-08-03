//go:build integration

package integration

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"

	"github.com/Mehul72/hookrelay/internal/auth"
	"github.com/Mehul72/hookrelay/internal/database"
	"github.com/Mehul72/hookrelay/internal/events"
	"github.com/Mehul72/hookrelay/internal/ratelimit"
	"github.com/Mehul72/hookrelay/internal/security"
)

type fixture struct {
	db       *database.DB
	tenantID uuid.UUID
	endpoint *events.Endpoint
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	ctx := context.Background()
	dsn := env("HOOKRELAY_DATABASE_URL", "postgres://hookrelay:hookrelay@localhost:5432/hookrelay_test?sslmode=disable")
	db, err := database.Connect(ctx, dsn, 20, 1, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	if err := database.Migrate(ctx, db.Pool); err != nil {
		t.Fatal(err)
	}
	key, err := auth.GenerateAPIKey()
	if err != nil {
		t.Fatal(err)
	}
	tenant, err := db.CreateTenant(ctx, "integration-"+uuid.NewString(), key.Hash, key.Prefix, 100, 200)
	if err != nil {
		t.Fatal(err)
	}
	cipher, err := security.NewCipher([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	secret, err := cipher.Encrypt([]byte("integration-signing-secret"))
	if err != nil {
		t.Fatal(err)
	}
	ep := &events.Endpoint{TenantID: tenant.ID, URL: "http://127.0.0.1:9000/webhook", Active: true,
		RateLimitPerSec: 100, RateLimitBurst: 200, MaxAttempts: 4, MaxRetrySeconds: 60}
	if err := db.CreateEndpoint(ctx, ep, secret); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = db.Pool.Exec(context.Background(), `DELETE FROM tenants WHERE id=$1`, tenant.ID) })
	return &fixture{db: db, tenantID: tenant.ID, endpoint: ep}
}

func (f *fixture) ingest(t *testing.T, key string) *database.IngestResult {
	t.Helper()
	payload := json.RawMessage(`{"value":1}`)
	h := sha256.Sum256(append([]byte(f.endpoint.ID.String()+"integration.test"), payload...))
	r, err := f.db.IngestEvent(context.Background(), database.IngestParams{TenantID: f.tenantID,
		Endpoint: f.endpoint, EventType: "integration.test", Payload: payload,
		IdempotencyKey: &key, RequestHash: h[:], CorrelationID: uuid.NewString(),
		MaxAge: time.Minute, Topic: "hookrelay.deliveries"})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestConcurrentIdempotencyCreatesOneAtomicTriple(t *testing.T) {
	f := newFixture(t)
	key := "concurrent-" + uuid.NewString()
	const n = 20
	var wg sync.WaitGroup
	var failed atomic.Bool
	ids := make(chan uuid.UUID, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			payload := json.RawMessage(`{"value":1}`)
			h := sha256.Sum256(append([]byte(f.endpoint.ID.String()+"integration.test"), payload...))
			r, err := f.db.IngestEvent(context.Background(), database.IngestParams{TenantID: f.tenantID,
				Endpoint: f.endpoint, EventType: "integration.test", Payload: payload,
				IdempotencyKey: &key, RequestHash: h[:], CorrelationID: uuid.NewString(), MaxAge: time.Minute,
				Topic: "hookrelay.deliveries"})
			if err != nil {
				failed.Store(true)
				return
			}
			ids <- r.Event.ID
		}()
	}
	wg.Wait()
	close(ids)
	if failed.Load() {
		t.Fatal("a concurrent ingestion failed")
	}
	var first uuid.UUID
	for id := range ids {
		if first == uuid.Nil {
			first = id
		}
		if id != first {
			t.Fatalf("different events: %s != %s", id, first)
		}
	}
	var eventsN, deliveriesN, outboxN int
	if err := f.db.Pool.QueryRow(context.Background(), `SELECT count(*) FROM events WHERE tenant_id=$1`, f.tenantID).Scan(&eventsN); err != nil {
		t.Fatal(err)
	}
	if err := f.db.Pool.QueryRow(context.Background(), `SELECT count(*) FROM deliveries WHERE tenant_id=$1`, f.tenantID).Scan(&deliveriesN); err != nil {
		t.Fatal(err)
	}
	if err := f.db.Pool.QueryRow(context.Background(), `SELECT count(*) FROM outbox o JOIN deliveries d ON o.dedup_key='delivery:'||d.id||':0' WHERE d.tenant_id=$1`, f.tenantID).Scan(&outboxN); err != nil {
		t.Fatal(err)
	}
	if eventsN != 1 || deliveriesN != 1 || outboxN != 1 {
		t.Fatalf("atomic triple counts event=%d delivery=%d outbox=%d", eventsN, deliveriesN, outboxN)
	}
}

func TestAtomicClaimLeaseReclaimRetryOutboxAndReplay(t *testing.T) {
	f := newFixture(t)
	r := f.ingest(t, "lease-"+uuid.NewString())
	const racers = 12
	var won atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < racers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, err := f.db.ClaimDelivery(context.Background(), r.DeliveryID, uuid.NewString(), 20*time.Millisecond)
			if err == nil {
				won.Add(1)
			} else if !errors.Is(err, database.ErrClaimNotAcquired) {
				t.Errorf("claim: %v", err)
			}
		}(i)
	}
	wg.Wait()
	if won.Load() != 1 {
		t.Fatalf("claims won=%d, want 1", won.Load())
	}
	time.Sleep(30 * time.Millisecond)
	if n, err := f.db.ReclaimExpiredLeases(context.Background(), 10); err != nil || n != 1 {
		t.Fatalf("reclaim n=%d err=%v", n, err)
	}
	if n, err := f.db.EnqueueDueRetries(context.Background(), "hookrelay.deliveries", 10); err != nil || n != 1 {
		t.Fatalf("enqueue n=%d err=%v", n, err)
	}
	var state string
	var retryRows int
	if err := f.db.Pool.QueryRow(context.Background(), `SELECT state FROM deliveries WHERE id=$1`, r.DeliveryID).Scan(&state); err != nil {
		t.Fatal(err)
	}
	if err := f.db.Pool.QueryRow(context.Background(), `SELECT count(*) FROM outbox WHERE dedup_key LIKE $1`, "delivery:"+r.DeliveryID.String()+":retry:%").Scan(&retryRows); err != nil {
		t.Fatal(err)
	}
	if state != "queued" || retryRows != 1 {
		t.Fatalf("state=%s retry outbox=%d", state, retryRows)
	}
	if _, err := f.db.Pool.Exec(context.Background(), `UPDATE deliveries SET state='dead_letter', completed_at=now() WHERE id=$1`, r.DeliveryID); err != nil {
		t.Fatal(err)
	}
	replay, err := f.db.ReplayDeadLetter(context.Background(), f.tenantID, r.DeliveryID, "integration", "recovered", "hookrelay.deliveries", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if replay.ID == r.DeliveryID || replay.ReplayedFrom == nil || *replay.ReplayedFrom != r.DeliveryID {
		t.Fatalf("bad replay lineage: %+v", replay)
	}

	// A rate-limit release does not consume an HTTP attempt. Its retry outbox key
	// must still differ from the initial attempt-zero key or the delivery is stranded.
	released := f.ingest(t, "release-"+uuid.NewString())
	if _, err := f.db.ClaimDelivery(context.Background(), released.DeliveryID, "rate-limited-worker", time.Second); err != nil {
		t.Fatal(err)
	}
	if err := f.db.ReleaseClaim(context.Background(), released.DeliveryID, "rate-limited-worker", time.Now(), "rate limited"); err != nil {
		t.Fatal(err)
	}
	if n, err := f.db.EnqueueDueRetries(context.Background(), "hookrelay.deliveries", 10); err != nil || n != 1 {
		t.Fatalf("release enqueue n=%d err=%v", n, err)
	}
	var releaseRows int
	if err := f.db.Pool.QueryRow(context.Background(), `SELECT count(*) FROM outbox WHERE dedup_key LIKE $1`, "delivery:"+released.DeliveryID.String()+"%").Scan(&releaseRows); err != nil {
		t.Fatal(err)
	}
	if releaseRows != 2 {
		t.Fatalf("initial + no-attempt retry outbox rows=%d, want 2", releaseRows)
	}
}

func TestRedisTokenBucketIsAtomicAcrossClients(t *testing.T) {
	addr := env("HOOKRELAY_REDIS_ADDR", "localhost:6379")
	a := redis.NewClient(&redis.Options{Addr: addr})
	defer a.Close()
	b := redis.NewClient(&redis.Options{Addr: addr})
	defer b.Close()
	if err := a.Ping(context.Background()).Err(); err != nil {
		t.Fatal(err)
	}
	la := ratelimit.New(a, time.Second)
	lb := ratelimit.New(b, time.Second)
	id := uuid.NewString()
	const attempts = 40
	var allowed atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < attempts; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			l := la
			if i%2 == 1 {
				l = lb
			}
			d, err := l.Allow(context.Background(), "hookrelay:rl:test:"+id, 1, 5)
			if err != nil {
				t.Errorf("allow: %v", err)
				return
			}
			if d.Allowed {
				allowed.Add(1)
			}
		}(i)
	}
	wg.Wait()
	if got := allowed.Load(); got != 5 {
		t.Fatalf("allowed=%d, want burst 5", got)
	}
}

func env(k, fallback string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return fallback
}

//go:build fault

package fault

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Mehul72/hookrelay/internal/auth"
	"github.com/Mehul72/hookrelay/internal/database"
	"github.com/Mehul72/hookrelay/internal/delivery"
	"github.com/Mehul72/hookrelay/internal/events"
	"github.com/Mehul72/hookrelay/internal/kafka"
	"github.com/Mehul72/hookrelay/internal/observability"
	"github.com/Mehul72/hookrelay/internal/outbox"
	"github.com/Mehul72/hookrelay/internal/ratelimit"
	"github.com/Mehul72/hookrelay/internal/security"
)

type fixture struct {
	db       *database.DB
	tenant   uuid.UUID
	endpoint *events.Endpoint
}

func setup(t *testing.T) *fixture {
	t.Helper()
	ctx := context.Background()
	db, err := database.Connect(ctx, env("HOOKRELAY_DATABASE_URL", "postgres://hookrelay:hookrelay@localhost:5432/hookrelay_test?sslmode=disable"), 20, 1, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	if err := database.Migrate(ctx, db.Pool); err != nil {
		t.Fatal(err)
	}
	key, _ := auth.GenerateAPIKey()
	tenant, err := db.CreateTenant(ctx, "fault-"+uuid.NewString(), key.Hash, key.Prefix, 100, 200)
	if err != nil {
		t.Fatal(err)
	}
	cipher, _ := security.NewCipher([]byte("0123456789abcdef0123456789abcdef"))
	encrypted, _ := cipher.Encrypt([]byte("fault-signing-secret-long"))
	ep := &events.Endpoint{TenantID: tenant.ID, URL: "http://127.0.0.1:9000/webhook", Active: true, RateLimitPerSec: 100, RateLimitBurst: 200, MaxAttempts: 5, MaxRetrySeconds: 120}
	if err := db.CreateEndpoint(ctx, ep, encrypted); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = db.Pool.Exec(context.Background(), `DELETE FROM outbox WHERE convert_from(payload,'UTF8') LIKE '%' || $1::text || '%'`, tenant.ID)
		_, _ = db.Pool.Exec(context.Background(), `DELETE FROM tenants WHERE id=$1`, tenant.ID)
	})
	return &fixture{db: db, tenant: tenant.ID, endpoint: ep}
}

func (f *fixture) ingest(t *testing.T, topic string) *database.IngestResult {
	t.Helper()
	key := uuid.NewString()
	payload := json.RawMessage(`{"fault":true}`)
	h := sha256.Sum256([]byte(key))
	r, err := f.db.IngestEvent(context.Background(), database.IngestParams{TenantID: f.tenant, Endpoint: f.endpoint, EventType: "fault.test", Payload: payload,
		IdempotencyKey: &key, RequestHash: h[:], CorrelationID: key, MaxAge: time.Minute, Topic: topic})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestCrashAfterClaimIsReclaimedAndNotLost(t *testing.T) {
	f := setup(t)
	r := f.ingest(t, "fault.claim")
	if _, err := f.db.ClaimDelivery(context.Background(), r.DeliveryID, "dead-worker", 20*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	time.Sleep(30 * time.Millisecond)
	if n, err := f.db.ReclaimExpiredLeases(context.Background(), 10); err != nil || n != 1 {
		t.Fatalf("reclaim n=%d err=%v", n, err)
	}
	if n, err := f.db.EnqueueDueRetries(context.Background(), "fault.claim", 10); err != nil || n != 1 {
		t.Fatalf("enqueue n=%d err=%v", n, err)
	}
	if _, err := f.db.ClaimDelivery(context.Background(), r.DeliveryID, "replacement", time.Second); err != nil {
		t.Fatalf("replacement claim: %v", err)
	}
}

func TestCrashAfterDurableResultBeforeOffsetDoesNotResend(t *testing.T) {
	f := setup(t)
	r := f.ingest(t, "fault.offset")
	target, err := f.db.ClaimDelivery(context.Background(), r.DeliveryID, "worker-a", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	code := 200
	err = f.db.CompleteAttempt(context.Background(), database.AttemptRecord{DeliveryID: r.DeliveryID, AttemptNumber: target.Delivery.Attempt,
		StartedAt: now, FinishedAt: now.Add(time.Millisecond), StatusCode: &code, WorkerID: "worker-a"}, events.StateSucceeded, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.ClaimDelivery(context.Background(), r.DeliveryID, "redelivery", time.Second); !errors.Is(err, database.ErrClaimNotAcquired) {
		t.Fatalf("redelivered terminal claim: %v", err)
	}
}

func TestCrashAfterReceiverProcessesBeforeResultCausesDocumentedDuplicate(t *testing.T) {
	f := setup(t)
	r := f.ingest(t, "fault.after-send")
	var requests atomic.Int32
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Header.Get("X-HookRelay-Delivery-ID") != r.DeliveryID.String() {
			t.Errorf("delivery ID changed")
		}
		requests.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer receiver.Close()
	sender := delivery.NewSender(security.Policy{AllowPrivateNetworks: true, AllowInsecureHTTP: true,
		ConnectTimeout: time.Second, RequestTimeout: time.Second, ResponseBodyLimit: 1024}, "fault-test")

	target, err := f.db.ClaimDelivery(context.Background(), r.DeliveryID, "crashing-worker", 20*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	first := sender.Send(context.Background(), delivery.Request{URL: receiver.URL, Body: []byte(`{"fault":true}`),
		EventID: target.Delivery.EventID, DeliveryID: r.DeliveryID, Attempt: target.Delivery.Attempt, Secret: []byte("fault-secret")})
	if first.StatusCode == nil || *first.StatusCode != http.StatusNoContent {
		t.Fatalf("first send: %+v", first)
	}
	// Simulated crash: intentionally omit CompleteAttempt.
	time.Sleep(30 * time.Millisecond)
	if _, err := f.db.ReclaimExpiredLeases(context.Background(), 10); err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.EnqueueDueRetries(context.Background(), "fault.after-send", 10); err != nil {
		t.Fatal(err)
	}
	replacement, err := f.db.ClaimDelivery(context.Background(), r.DeliveryID, "replacement", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	second := sender.Send(context.Background(), delivery.Request{URL: receiver.URL, Body: []byte(`{"fault":true}`),
		EventID: replacement.Delivery.EventID, DeliveryID: r.DeliveryID, Attempt: replacement.Delivery.Attempt, Secret: []byte("fault-secret")})
	if second.StatusCode == nil || *second.StatusCode != http.StatusNoContent {
		t.Fatalf("second send: %+v", second)
	}
	if requests.Load() != 2 {
		t.Fatalf("receiver requests=%d, want documented duplicate", requests.Load())
	}
}

func TestLeaseExpiryWhileOriginalInFlightFencesOriginal(t *testing.T) {
	f := setup(t)
	r := f.ingest(t, "fault.slow")
	target, err := f.db.ClaimDelivery(context.Background(), r.DeliveryID, "slow-worker", 20*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(30 * time.Millisecond)
	if _, err := f.db.ReclaimExpiredLeases(context.Background(), 10); err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.EnqueueDueRetries(context.Background(), "fault.slow", 10); err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.ClaimDelivery(context.Background(), r.DeliveryID, "replacement", time.Second); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	code := 200
	err = f.db.CompleteAttempt(context.Background(), database.AttemptRecord{DeliveryID: r.DeliveryID, AttemptNumber: target.Delivery.Attempt, StartedAt: now, FinishedAt: now, StatusCode: &code, WorkerID: "slow-worker"}, events.StateSucceeded, nil)
	if !errors.Is(err, database.ErrLeaseLost) {
		t.Fatalf("slow worker was not fenced: %v", err)
	}
	var attempts int
	if err := f.db.Pool.QueryRow(context.Background(), `SELECT count(*) FROM delivery_attempts WHERE delivery_id=$1`, r.DeliveryID).Scan(&attempts); err != nil || attempts != 1 {
		t.Fatalf("lost-lease attempt history count=%d err=%v", attempts, err)
	}
}

func TestKafkaOutageLeavesOutboxUnpublished(t *testing.T) {
	f := setup(t)
	topic := "fault.kafka." + uuid.NewString()
	r := f.ingest(t, topic)
	producer, err := kafka.NewProducer([]string{"127.0.0.1:1"}, topic, "all")
	if err != nil {
		t.Fatal(err)
	}
	defer producer.Close()
	pub := outbox.New(f.db, producer, slog.New(slog.NewTextHandler(io.Discard, nil)), observability.NewMetrics(), outbox.Options{BatchSize: 100, PollInterval: time.Millisecond})
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if _, err := pub.PublishBatch(ctx); err == nil {
		t.Fatal("publish unexpectedly succeeded")
	}
	var published *time.Time
	if err := f.db.Pool.QueryRow(context.Background(), `SELECT published_at FROM outbox WHERE dedup_key=$1`, "delivery:"+r.DeliveryID.String()+":0").Scan(&published); err != nil {
		t.Fatal(err)
	}
	if published != nil {
		t.Fatal("outbox marked published without Kafka acknowledgement")
	}
}

func TestRedisAndPostgresOutagesFailClosed(t *testing.T) {
	rdb := ratelimit.NewClient("127.0.0.1:1", "", 0, 50*time.Millisecond)
	defer rdb.Close()
	limiter := ratelimit.New(rdb, 50*time.Millisecond)
	if _, err := limiter.Allow(context.Background(), "fault", 1, 1); !errors.Is(err, ratelimit.ErrUnavailable) {
		t.Fatalf("redis outage: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if db, err := database.Connect(ctx, "postgres://x:x@127.0.0.1:1/x?sslmode=disable", 1, 0, 50*time.Millisecond); err == nil {
		db.Close()
		t.Fatal("postgres outage unexpectedly connected")
	}
}

func env(k, fallback string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return fallback
}

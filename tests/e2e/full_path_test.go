//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Mehul72/hookrelay/internal/api"
	"github.com/Mehul72/hookrelay/internal/auth"
	"github.com/Mehul72/hookrelay/internal/config"
	"github.com/Mehul72/hookrelay/internal/database"
	"github.com/Mehul72/hookrelay/internal/delivery"
	"github.com/Mehul72/hookrelay/internal/kafka"
	"github.com/Mehul72/hookrelay/internal/observability"
	"github.com/Mehul72/hookrelay/internal/outbox"
	"github.com/Mehul72/hookrelay/internal/ratelimit"
	"github.com/Mehul72/hookrelay/internal/security"
	"github.com/Mehul72/hookrelay/internal/signing"
	"github.com/Mehul72/hookrelay/internal/worker"
)

func TestAPIToSignedReceiver(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	dsn := getenv("HOOKRELAY_DATABASE_URL", "postgres://hookrelay:hookrelay@localhost:5432/hookrelay_test?sslmode=disable")
	brokers := []string{getenv("HOOKRELAY_KAFKA_BROKERS", "localhost:29092")}
	redisAddr := getenv("HOOKRELAY_REDIS_ADDR", "localhost:6379")
	topic := "hookrelay.e2e." + uuid.NewString()
	if err := kafka.EnsureTopic(ctx, brokers, topic, 3, 1); err != nil {
		t.Fatal(err)
	}

	db, err := database.Connect(ctx, dsn, 20, 1, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := database.Migrate(ctx, db.Pool); err != nil {
		t.Fatal(err)
	}
	// Suites share hookrelay_test; remove unpublished rows deliberately left by an
	// earlier Kafka-outage test so this publisher batch contains only this run.
	if _, err := db.Pool.Exec(ctx, `DELETE FROM outbox WHERE published_at IS NULL`); err != nil {
		t.Fatal(err)
	}
	key, _ := auth.GenerateAPIKey()
	tenant, err := db.CreateTenant(ctx, "e2e-"+uuid.NewString(), key.Hash, key.Prefix, 100, 200)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Pool.Exec(context.Background(), `DELETE FROM tenants WHERE id=$1`, tenant.ID)

	secret := []byte("e2e-signing-secret-long-enough")
	var received atomic.Int32
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if err := signing.Verify(secret, r.Header.Get(signing.HeaderSignature), r.Header.Get(signing.HeaderTimestamp), body, time.Now(), time.Minute); err != nil {
			t.Errorf("signature: %v", err)
			http.Error(w, "bad signature", 401)
			return
		}
		if r.Header.Get(signing.HeaderDeliveryID) == "" {
			t.Error("missing delivery id")
		}
		received.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer receiver.Close()

	master := []byte("0123456789abcdef0123456789abcdef")
	cipher, _ := security.NewCipher(master)
	rdb := ratelimit.NewClient(redisAddr, "", 0, time.Second)
	defer rdb.Close()
	limiter := ratelimit.New(rdb, time.Second)
	producer, err := kafka.NewProducer(brokers, topic, "all")
	if err != nil {
		t.Fatal(err)
	}
	defer producer.Close()
	consumer, err := kafka.NewConsumer(brokers, topic, "e2e-"+uuid.NewString(), 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer consumer.Close()

	policy := security.Policy{AllowPrivateNetworks: true, AllowInsecureHTTP: true, MaxRedirects: 1,
		ConnectTimeout: time.Second, RequestTimeout: 3 * time.Second, ResponseBodyLimit: 1024}
	cfg := &config.Config{KafkaTopic: topic, MaxRequestBytes: 256 * 1024, DefaultRateLimit: 100,
		DefaultRateBurst: 200, DefaultMaxAttempts: 3, DefaultMaxAge: time.Minute}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	metrics := observability.NewMetrics()
	server := httptest.NewServer(api.New(cfg, db, cipher, policy, log, metrics, producer, api.NewLimiterReadiness(limiter)).Routes())
	defer server.Close()

	workerCtx, stopWorker := context.WithCancel(ctx)
	w := worker.New(db, consumer, delivery.NewSender(policy, "HookRelay-e2e"), limiter, cipher, log, metrics,
		worker.Options{Concurrency: 2, LeaseDuration: 10 * time.Second, Backoff: delivery.NewBackoff(50*time.Millisecond, time.Second), Topic: topic, WorkerID: "e2e-worker"})
	workerDone := make(chan struct{})
	go func() { defer close(workerDone); _ = w.Run(workerCtx) }()

	endpointBody := fmt.Sprintf(`{"url":%q,"signing_secret":%q,"max_attempts":3,"max_retry_seconds":60}`, receiver.URL, string(secret))
	endpointResp := request(t, server.URL+"/v1/endpoints", key.Plaintext, "", endpointBody)
	var endpoint struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(endpointResp, &endpoint); err != nil || endpoint.ID == "" {
		t.Fatalf("endpoint response: %s (%v)", endpointResp, err)
	}
	eventBody := fmt.Sprintf(`{"endpoint_id":%q,"event_type":"e2e.test","payload":{"ok":true}}`, endpoint.ID)
	eventResp := request(t, server.URL+"/v1/events", key.Plaintext, "e2e-idempotency", eventBody)
	var event struct {
		DeliveryID uuid.UUID `json:"delivery_id"`
	}
	if err := json.Unmarshal(eventResp, &event); err != nil || event.DeliveryID == uuid.Nil {
		t.Fatalf("event response: %s (%v)", eventResp, err)
	}

	pub := outbox.New(db, producer, log, metrics, outbox.Options{BatchSize: 20, PollInterval: 10 * time.Millisecond})
	if n, err := pub.PublishBatch(ctx); err != nil || n < 1 {
		t.Fatalf("publish n=%d err=%v", n, err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		d, err := db.DeliveryByID(ctx, tenant.ID, event.DeliveryID)
		if err == nil && d.State == "succeeded" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	d, err := db.DeliveryByID(ctx, tenant.ID, event.DeliveryID)
	if err != nil {
		t.Fatal(err)
	}
	if d.State != "succeeded" || received.Load() != 1 {
		t.Fatalf("state=%s received=%d", d.State, received.Load())
	}
	stopWorker()
	consumer.Close()
	<-workerDone
}

func request(t *testing.T, url, key, idem, body string) []byte {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, url, bytes.NewBufferString(body))
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Content-Type", "application/json")
	if idem != "" {
		req.Header.Set("Idempotency-Key", idem)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		t.Fatalf("POST %s: %d %s", url, resp.StatusCode, out)
	}
	return out
}

func getenv(k, fallback string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return fallback
}

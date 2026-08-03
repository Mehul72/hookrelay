// Command mock-receiver is a programmable webhook destination used by the demo,
// the end-to-end test and the fault tests.
//
// It verifies every signature it receives, records delivery IDs so duplicates are
// visible, and can be told at runtime to fail, stall, rate-limit or hang up.
package main

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/Mehul72/hookrelay/internal/observability"
	"github.com/Mehul72/hookrelay/internal/signing"
)

// behaviour is the runtime-configurable response policy. It is a plain value so it
// can be copied out from under the lock and read without holding it.
type behaviour struct {
	// Mode selects the response strategy.
	//   ok           always 200
	//   fail_first_n first N attempts per delivery fail with 500, then 200
	//   always_500   always 500
	//   rate_limit   always 429 with Retry-After
	//   slow         200 after Delay
	//   hangup       close the connection without responding
	Mode string
	// FailFirstN is the N of fail_first_n.
	FailFirstN int
	// Delay is how long "slow" waits before responding.
	Delay time.Duration
	// RetryAfter is the Retry-After value sent with 429.
	RetryAfter time.Duration
}

// receiver holds delivery bookkeeping.
type receiver struct {
	log    *slog.Logger
	secret []byte
	// tolerance bounds signature timestamp drift. 0 disables the check.
	tolerance time.Duration

	// behaviourMu guards behaviour, which the /behaviour endpoint mutates at runtime.
	behaviourMu sync.RWMutex
	behaviour   behaviour

	mu sync.Mutex
	// seen counts how many times each delivery ID arrived. A count above 1 is a
	// duplicate delivery, which the fault tests assert on explicitly.
	seen map[string]int
	// attemptsPerDelivery drives fail_first_n independently of the attempt header,
	// so the mode works even if a client lies about its attempt number.
	attemptsPerDelivery map[string]int
	// order preserves arrival order for the report endpoint.
	order []string
	// verificationFailures counts requests whose signature did not verify. Any
	// non-zero value is a test failure, not a warning.
	verificationFailures int
	totalRequests        int
}

type report struct {
	TotalRequests        int            `json:"total_requests"`
	UniqueDeliveries     int            `json:"unique_deliveries"`
	DuplicateDeliveries  int            `json:"duplicate_deliveries"`
	VerificationFailures int            `json:"verification_failures"`
	Counts               map[string]int `json:"counts"`
	Order                []string       `json:"order"`
}

func main() {
	log := observability.NewLogger("mock-receiver", envOr("HOOKRELAY_LOG_LEVEL", "info"))

	secret := os.Getenv("HOOKRELAY_RECEIVER_SECRET")
	if secret == "" {
		log.Error("HOOKRELAY_RECEIVER_SECRET is required so the receiver can verify signatures")
		os.Exit(1)
	}
	tolerance, err := time.ParseDuration(envOr("HOOKRELAY_RECEIVER_TOLERANCE", "5m"))
	if err != nil {
		log.Error("invalid HOOKRELAY_RECEIVER_TOLERANCE", slog.Any("error", err))
		os.Exit(1)
	}

	r := &receiver{
		log:                 log,
		secret:              []byte(secret),
		tolerance:           tolerance,
		seen:                map[string]int{},
		attemptsPerDelivery: map[string]int{},
	}
	r.behaviour.Mode = envOr("HOOKRELAY_RECEIVER_MODE", "ok")
	r.behaviour.FailFirstN = atoiOr(os.Getenv("HOOKRELAY_RECEIVER_FAIL_FIRST_N"), 0)
	r.behaviour.Delay, _ = time.ParseDuration(envOr("HOOKRELAY_RECEIVER_DELAY", "0s"))
	r.behaviour.RetryAfter, _ = time.ParseDuration(envOr("HOOKRELAY_RECEIVER_RETRY_AFTER", "2s"))

	mux := http.NewServeMux()
	mux.HandleFunc("POST /webhook", r.handleWebhook)
	mux.HandleFunc("GET /report", r.handleReport)
	mux.HandleFunc("POST /reset", r.handleReset)
	mux.HandleFunc("POST /behaviour", r.handleBehaviour)
	mux.HandleFunc("GET /health/live", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})

	addr := envOr("HOOKRELAY_RECEIVER_ADDR", ":9000")
	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}

	ctx, cancel := signalContext()
	defer cancel()
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()

	log.Info("mock receiver listening", slog.String("addr", addr), slog.String("mode", r.behaviour.Mode))
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Error("receiver error", slog.Any("error", err))
		os.Exit(1)
	}
}

func (r *receiver) handleWebhook(w http.ResponseWriter, req *http.Request) {
	// Read the RAW body. Verifying against re-serialised JSON is the single most
	// common way receiver implementations break their own signature check.
	body, err := io.ReadAll(io.LimitReader(req.Body, 4*1024*1024))
	if err != nil {
		http.Error(w, "read body", http.StatusBadRequest)
		return
	}

	deliveryID := req.Header.Get(signing.HeaderDeliveryID)
	sigErr := signing.Verify(
		r.secret,
		req.Header.Get(signing.HeaderSignature),
		req.Header.Get(signing.HeaderTimestamp),
		body, time.Now(), r.tolerance,
	)

	r.mu.Lock()
	r.totalRequests++
	if sigErr != nil {
		r.verificationFailures++
	}
	if deliveryID != "" {
		if _, ok := r.seen[deliveryID]; !ok {
			r.order = append(r.order, deliveryID)
		}
		r.seen[deliveryID]++
		r.attemptsPerDelivery[deliveryID]++
	}
	attemptCount := r.attemptsPerDelivery[deliveryID]
	duplicate := r.seen[deliveryID] > 1
	r.mu.Unlock()

	if sigErr != nil {
		r.log.Warn("signature verification FAILED",
			slog.String("delivery_id", deliveryID), slog.Any("error", sigErr))
		http.Error(w, "invalid signature", http.StatusUnauthorized)
		return
	}

	r.log.Info("webhook received",
		slog.String("delivery_id", deliveryID),
		slog.String("event_id", req.Header.Get(signing.HeaderEventID)),
		slog.String("attempt", req.Header.Get(signing.HeaderAttempt)),
		slog.Bool("duplicate", duplicate),
		slog.String("correlation_id", req.Header.Get(observability.CorrelationHeader)))

	r.behaviourMu.RLock()
	b := r.behaviour
	r.behaviourMu.RUnlock()

	switch b.Mode {
	case "always_500":
		http.Error(w, "simulated server error", http.StatusInternalServerError)

	case "fail_first_n":
		if attemptCount <= b.FailFirstN {
			http.Error(w, "simulated transient failure", http.StatusInternalServerError)
			return
		}
		writeOK(w, deliveryID, duplicate)

	case "rate_limit":
		w.Header().Set("Retry-After", strconv.Itoa(int(b.RetryAfter.Seconds())))
		http.Error(w, "slow down", http.StatusTooManyRequests)

	case "slow":
		time.Sleep(b.Delay)
		writeOK(w, deliveryID, duplicate)

	case "hangup":
		// Hijack and close without a response, simulating a destination that drops
		// the connection mid-request. The worker must classify this as retryable.
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "hijack unsupported", http.StatusInternalServerError)
			return
		}
		conn, _, err := hj.Hijack()
		if err != nil {
			return
		}
		if tcp, ok := conn.(*net.TCPConn); ok {
			// Zero linger sends RST rather than FIN, which surfaces to the client as
			// "connection reset by peer" instead of a clean EOF.
			_ = tcp.SetLinger(0)
		}
		_ = conn.Close()

	default: // "ok"
		writeOK(w, deliveryID, duplicate)
	}
}

func writeOK(w http.ResponseWriter, deliveryID string, duplicate bool) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"received": true, "delivery_id": deliveryID, "duplicate": duplicate,
	})
}

func (r *receiver) handleReport(w http.ResponseWriter, _ *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()

	dupes := 0
	counts := make(map[string]int, len(r.seen))
	for id, n := range r.seen {
		counts[id] = n
		if n > 1 {
			dupes += n - 1
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(report{
		TotalRequests:        r.totalRequests,
		UniqueDeliveries:     len(r.seen),
		DuplicateDeliveries:  dupes,
		VerificationFailures: r.verificationFailures,
		Counts:               counts,
		Order:                append([]string{}, r.order...),
	})
}

func (r *receiver) handleReset(w http.ResponseWriter, _ *http.Request) {
	r.mu.Lock()
	r.seen = map[string]int{}
	r.attemptsPerDelivery = map[string]int{}
	r.order = nil
	r.verificationFailures = 0
	r.totalRequests = 0
	r.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}

type behaviourRequest struct {
	Mode       string `json:"mode"`
	FailFirstN int    `json:"fail_first_n"`
	DelayMS    int    `json:"delay_ms"`
	RetryAfter int    `json:"retry_after_seconds"`
}

func (r *receiver) handleBehaviour(w http.ResponseWriter, req *http.Request) {
	var b behaviourRequest
	if err := json.NewDecoder(io.LimitReader(req.Body, 4096)).Decode(&b); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	switch b.Mode {
	case "ok", "fail_first_n", "always_500", "rate_limit", "slow", "hangup":
	default:
		http.Error(w, "unknown mode "+b.Mode, http.StatusBadRequest)
		return
	}
	r.behaviourMu.Lock()
	r.behaviour.Mode = b.Mode
	r.behaviour.FailFirstN = b.FailFirstN
	r.behaviour.Delay = time.Duration(b.DelayMS) * time.Millisecond
	if b.RetryAfter > 0 {
		r.behaviour.RetryAfter = time.Duration(b.RetryAfter) * time.Second
	}
	r.behaviourMu.Unlock()

	r.log.Info("behaviour updated", slog.String("mode", b.Mode), slog.Int("fail_first_n", b.FailFirstN))
	w.WriteHeader(http.StatusNoContent)
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func atoiOr(s string, def int) int {
	if n, err := strconv.Atoi(s); err == nil {
		return n
	}
	return def
}

package delivery_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Mehul72/hookrelay/internal/delivery"
	"github.com/Mehul72/hookrelay/internal/security"
	"github.com/Mehul72/hookrelay/internal/signing"
)

func devPolicy() security.Policy {
	return security.Policy{
		AllowPrivateNetworks: true,
		AllowInsecureHTTP:    true,
		MaxRedirects:         2,
		ConnectTimeout:       time.Second,
		RequestTimeout:       3 * time.Second,
		ResponseBodyLimit:    64,
	}
}

func testRequest(url string) delivery.Request {
	return delivery.Request{
		URL:           url,
		Body:          []byte(`{"data":{"amount":100}}`),
		EventID:       uuid.New(),
		DeliveryID:    uuid.New(),
		Attempt:       2,
		Secret:        []byte("whsec_unit_test_secret_value_1234"),
		CorrelationID: "corr-123",
	}
}

// TestSendProducesAVerifiableSignature is the contract between the sender and any
// receiver implementation: what we sign must be what the documented scheme verifies.
func TestSendProducesAVerifiableSignature(t *testing.T) {
	var (
		gotBody    []byte
		gotHeaders http.Header
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotBody, _ = io.ReadAll(r.Body)
		gotHeaders = r.Header.Clone()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	req := testRequest(srv.URL)
	resp := delivery.NewSender(devPolicy(), "HookRelay/test").Send(context.Background(), req)

	if resp.Err != nil {
		t.Fatalf("send failed: %v", resp.Err)
	}
	if resp.StatusCode == nil || *resp.StatusCode != 200 {
		t.Fatalf("status = %v", resp.StatusCode)
	}
	if string(gotBody) != string(req.Body) {
		t.Fatalf("body was altered in transit: %q", gotBody)
	}

	err := signing.Verify(req.Secret,
		gotHeaders.Get(signing.HeaderSignature),
		gotHeaders.Get(signing.HeaderTimestamp),
		gotBody, time.Now(), 5*time.Minute)
	if err != nil {
		t.Fatalf("the receiver could not verify our own signature: %v", err)
	}
}

func TestSendSetsEveryDocumentedHeader(t *testing.T) {
	var gotHeaders http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeaders = r.Header.Clone()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	req := testRequest(srv.URL)
	delivery.NewSender(devPolicy(), "HookRelay/test").Send(context.Background(), req)

	checks := map[string]string{
		signing.HeaderEventID:    req.EventID.String(),
		signing.HeaderDeliveryID: req.DeliveryID.String(),
		signing.HeaderAttempt:    strconv.Itoa(req.Attempt),
		"X-Correlation-ID":       req.CorrelationID,
		"Content-Type":           "application/json",
		"User-Agent":             "HookRelay/test",
	}
	for header, want := range checks {
		if got := gotHeaders.Get(header); got != want {
			t.Errorf("%s = %q, want %q", header, got, want)
		}
	}
	if ts := gotHeaders.Get(signing.HeaderTimestamp); ts == "" {
		t.Error("timestamp header is missing")
	} else if _, err := strconv.ParseInt(ts, 10, 64); err != nil {
		t.Errorf("timestamp header %q is not decimal unix seconds", ts)
	}
	if !strings.HasPrefix(gotHeaders.Get(signing.HeaderSignature), "v1=") {
		t.Error("signature header is missing its scheme version")
	}
}

// TestResponseBodyIsTruncated protects the database: a hostile destination that
// answers with megabytes must not get megabytes stored per attempt.
func TestResponseBodyIsTruncated(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(strings.Repeat("A", 1<<20)))
	}))
	defer srv.Close()

	resp := delivery.NewSender(devPolicy(), "HookRelay/test").
		Send(context.Background(), testRequest(srv.URL))

	if len(resp.Body) > 64 {
		t.Fatalf("stored %d bytes, limit is 64", len(resp.Body))
	}
	if resp.Class.Outcome != delivery.OutcomeRetryable {
		t.Fatalf("a 500 should be retryable, got %s", resp.Class.Outcome)
	}
}

// TestControlCharactersAreStripped stops a destination injecting terminal escape
// sequences into an operator's log viewer through a stored response body.
func TestControlCharactersAreStripped(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok\x1b[31mRED\x00\x07 end"))
	}))
	defer srv.Close()

	resp := delivery.NewSender(devPolicy(), "HookRelay/test").
		Send(context.Background(), testRequest(srv.URL))

	for _, bad := range []string{"\x1b", "\x00", "\x07"} {
		if strings.Contains(resp.Body, bad) {
			t.Fatalf("control character %q survived sanitisation: %q", bad, resp.Body)
		}
	}
	if !strings.Contains(resp.Body, "RED") {
		t.Fatalf("sanitisation removed printable text: %q", resp.Body)
	}
}

func TestSendClassifiesDestinationOutcomes(t *testing.T) {
	tests := []struct {
		name   string
		handle http.HandlerFunc
		want   delivery.Outcome
	}{
		{"200", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }, delivery.OutcomeSuccess},
		{"404", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(404) }, delivery.OutcomePermanent},
		{"500", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(500) }, delivery.OutcomeRetryable},
		{"429", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Retry-After", "7")
			w.WriteHeader(429)
		}, delivery.OutcomeRetryable},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(tc.handle)
			defer srv.Close()

			resp := delivery.NewSender(devPolicy(), "HookRelay/test").
				Send(context.Background(), testRequest(srv.URL))
			if resp.Class.Outcome != tc.want {
				t.Fatalf("outcome %s, want %s", resp.Class.Outcome, tc.want)
			}
		})
	}
}

func TestSendPropagatesRetryAfter(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Retry-After", "12")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()

	resp := delivery.NewSender(devPolicy(), "HookRelay/test").
		Send(context.Background(), testRequest(srv.URL))
	if resp.Class.RetryAfter != 12*time.Second {
		t.Fatalf("RetryAfter = %s, want 12s", resp.Class.RetryAfter)
	}
}

func TestSendTimesOutSlowDestination(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(2 * time.Second)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	p := devPolicy()
	p.RequestTimeout = 200 * time.Millisecond

	start := time.Now()
	resp := delivery.NewSender(p, "HookRelay/test").
		Send(context.Background(), testRequest(srv.URL))
	elapsed := time.Since(start)

	if resp.Err == nil {
		t.Fatal("a stalled destination must produce an error, not a success")
	}
	if elapsed > time.Second {
		t.Fatalf("the request timeout was not enforced: took %s", elapsed)
	}
	if resp.Class.Outcome != delivery.OutcomeRetryable {
		t.Fatalf("a timeout should be retryable, got %s", resp.Class.Outcome)
	}
}

// TestSendRejectsBlockedDestinationBeforeDialling proves the policy is re-applied on
// every attempt, not only when the endpoint is registered.
func TestSendRejectsBlockedDestinationBeforeDialling(t *testing.T) {
	p := devPolicy()
	p.AllowPrivateNetworks = false
	p.AllowInsecureHTTP = false

	resp := delivery.NewSender(p, "HookRelay/test").
		Send(context.Background(), testRequest("http://169.254.169.254/latest/meta-data/"))

	if resp.Err == nil {
		t.Fatal("a metadata-service destination must be refused")
	}
	if resp.Class.Outcome != delivery.OutcomePermanent {
		t.Fatalf("a blocked destination is permanent, got %s", resp.Class.Outcome)
	}
	if resp.StatusCode != nil {
		t.Fatal("no request should have been made")
	}
}

func TestSendHonoursContextCancellation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(2 * time.Second)
	}))
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(50 * time.Millisecond)
		cancel()
	}()

	start := time.Now()
	resp := delivery.NewSender(devPolicy(), "HookRelay/test").Send(ctx, testRequest(srv.URL))
	if resp.Err == nil {
		t.Fatal("cancellation should surface as an error")
	}
	if time.Since(start) > time.Second {
		t.Fatal("cancellation was not honoured promptly")
	}
}

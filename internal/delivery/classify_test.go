package delivery_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/Mehul72/hookrelay/internal/delivery"
	"github.com/Mehul72/hookrelay/internal/security"
)

func TestClassifyStatus(t *testing.T) {
	tests := []struct {
		status int
		want   delivery.Outcome
		reason string
	}{
		{200, delivery.OutcomeSuccess, "2xx"},
		{201, delivery.OutcomeSuccess, "2xx"},
		{204, delivery.OutcomeSuccess, "2xx"},
		{299, delivery.OutcomeSuccess, "2xx"},
		{301, delivery.OutcomePermanent, "unfollowed_redirect"},
		{400, delivery.OutcomePermanent, "http_4xx"},
		{401, delivery.OutcomePermanent, "http_4xx"},
		{403, delivery.OutcomePermanent, "http_4xx"},
		{404, delivery.OutcomePermanent, "http_4xx"},
		{410, delivery.OutcomePermanent, "http_4xx"},
		{422, delivery.OutcomePermanent, "http_4xx"},
		{408, delivery.OutcomeRetryable, "http_408"},
		{429, delivery.OutcomeRetryable, "http_429"},
		{500, delivery.OutcomeRetryable, "http_5xx"},
		{502, delivery.OutcomeRetryable, "http_5xx"},
		{503, delivery.OutcomeRetryable, "http_5xx"},
		{504, delivery.OutcomeRetryable, "http_5xx"},
	}
	for _, tc := range tests {
		t.Run(fmt.Sprintf("status_%d", tc.status), func(t *testing.T) {
			got := delivery.ClassifyStatus(tc.status, "")
			if got.Outcome != tc.want {
				t.Errorf("status %d: outcome %s, want %s", tc.status, got.Outcome, tc.want)
			}
			if got.Reason != tc.reason {
				t.Errorf("status %d: reason %q, want %q", tc.status, got.Reason, tc.reason)
			}
		})
	}
}

func TestClassifyStatusPicksUpRetryAfter(t *testing.T) {
	got := delivery.ClassifyStatus(429, "30")
	if got.RetryAfter != 30*time.Second {
		t.Fatalf("RetryAfter = %s, want 30s", got.RetryAfter)
	}
}

func TestClassifyError(t *testing.T) {
	tests := []struct {
		name   string
		err    error
		want   delivery.Outcome
		reason string
	}{
		{"nil", nil, delivery.OutcomeSuccess, "none"},
		{"blocked address is permanent", fmt.Errorf("dial: %w", security.ErrBlockedAddress), delivery.OutcomePermanent, "blocked_address"},
		{"insecure scheme is permanent", security.ErrInsecureScheme, delivery.OutcomePermanent, "invalid_destination"},
		{"embedded creds is permanent", security.ErrEmbeddedCreds, delivery.OutcomePermanent, "invalid_destination"},
		{"redirect limit is permanent", security.ErrTooManyRedirects, delivery.OutcomePermanent, "too_many_redirects"},
		{"deadline exceeded is retryable", context.DeadlineExceeded, delivery.OutcomeRetryable, "timeout"},
		{"cancellation is retryable", context.Canceled, delivery.OutcomeRetryable, "cancelled"},
		{"dns failure is retryable", &net.DNSError{Err: "no such host", Name: "nope.invalid"}, delivery.OutcomeRetryable, "dns"},
		{"connection reset is retryable", errors.New("read tcp: connection reset by peer"), delivery.OutcomeRetryable, "connection_closed"},
		{"unexpected EOF is retryable", errors.New("unexpected EOF"), delivery.OutcomeRetryable, "connection_closed"},
		{"unknown error is retryable", errors.New("something odd"), delivery.OutcomeRetryable, "unknown"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := delivery.ClassifyError(tc.err)
			if got.Outcome != tc.want {
				t.Errorf("outcome %s, want %s", got.Outcome, tc.want)
			}
			if got.Reason != tc.reason {
				t.Errorf("reason %q, want %q", got.Reason, tc.reason)
			}
		})
	}
}

func TestClassifyNetworkTimeout(t *testing.T) {
	err := &net.OpError{Op: "dial", Err: timeoutErr{}}
	got := delivery.ClassifyError(err)
	if got.Outcome != delivery.OutcomeRetryable || got.Reason != "timeout" {
		t.Fatalf("got %+v, want retryable/timeout", got)
	}
}

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

func TestParseRetryAfter(t *testing.T) {
	now := time.Date(2026, 8, 3, 12, 0, 0, 0, time.UTC)

	tests := []struct {
		name   string
		header string
		want   time.Duration
	}{
		{"empty", "", 0},
		{"delta seconds", "120", 2 * time.Minute},
		{"whitespace tolerated", "  45  ", 45 * time.Second},
		{"zero means no hint", "0", 0},
		{"negative ignored", "-30", 0},
		{"garbage ignored", "soon", 0},
		{"http date in the future", "Mon, 03 Aug 2026 12:05:00 GMT", 5 * time.Minute},
		{"http date in the past", "Mon, 03 Aug 2026 11:00:00 GMT", 0},
		// A hostile destination must not be able to park a delivery indefinitely.
		{"absurd delta is capped", "999999999", 6 * time.Hour},
		{"absurd date is capped", "Tue, 03 Aug 2027 12:00:00 GMT", 6 * time.Hour},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := delivery.ParseRetryAfter(tc.header, now); got != tc.want {
				t.Fatalf("ParseRetryAfter(%q) = %s, want %s", tc.header, got, tc.want)
			}
		})
	}
}

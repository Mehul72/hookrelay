package delivery

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/Mehul72/hookrelay/internal/security"
	"github.com/Mehul72/hookrelay/internal/signing"
)

// Request is one signed webhook delivery.
type Request struct {
	URL        string
	Body       []byte
	EventID    uuid.UUID
	DeliveryID uuid.UUID
	Attempt    int
	Secret     []byte
	// CorrelationID is echoed to the destination so a customer's logs can be joined
	// to ours during an incident.
	CorrelationID string
}

// Response is the recorded outcome of one attempt.
type Response struct {
	StatusCode *int
	// Body is truncated to the configured limit before it ever reaches memory in
	// full: a destination that streams gigabytes gets cut off at the reader.
	Body       string
	Err        error
	StartedAt  time.Time
	FinishedAt time.Time
	Class      Classification
}

// Duration is the wall-clock time the attempt took.
func (r Response) Duration() time.Duration { return r.FinishedAt.Sub(r.StartedAt) }

// Sender performs signed HTTP deliveries under a transport-security policy.
type Sender struct {
	client *http.Client
	policy security.Policy
	// userAgent identifies the platform to destinations.
	userAgent string
}

// NewSender builds a Sender. The client is shared and connection-pooled across all
// concurrent deliveries in the process.
func NewSender(policy security.Policy, userAgent string) *Sender {
	return &Sender{client: policy.NewClient(), policy: policy, userAgent: userAgent}
}

// Send signs and performs one delivery attempt.
//
// It never returns an error for a failed delivery — a failure is data, recorded in
// the returned Response and classified for the retry decision. It returns early only
// when the request could not be constructed at all.
func (s *Sender) Send(ctx context.Context, req Request) Response {
	started := time.Now()

	// Validate on every attempt, not just at registration: the endpoint URL may have
	// been changed by a PATCH since this delivery was queued.
	if _, err := s.policy.ValidateURL(req.URL); err != nil {
		return Response{
			Err: err, StartedAt: started, FinishedAt: time.Now(),
			Class: ClassifyError(err),
		}
	}

	timestamp := started.Unix()
	signature := signing.Sign(req.Secret, timestamp, req.Body)

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, req.URL, bytes.NewReader(req.Body))
	if err != nil {
		wrapped := fmt.Errorf("build request: %w", err)
		return Response{
			Err: wrapped, StartedAt: started, FinishedAt: time.Now(),
			Class: Classification{Outcome: OutcomePermanent, Reason: "malformed_request"},
		}
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("User-Agent", s.userAgent)
	httpReq.Header.Set("Accept", "application/json, text/plain, */*")
	httpReq.Header.Set(signing.HeaderEventID, req.EventID.String())
	httpReq.Header.Set(signing.HeaderDeliveryID, req.DeliveryID.String())
	httpReq.Header.Set(signing.HeaderTimestamp, strconv.FormatInt(timestamp, 10))
	httpReq.Header.Set(signing.HeaderSignature, signature)
	httpReq.Header.Set(signing.HeaderAttempt, strconv.Itoa(req.Attempt))
	if req.CorrelationID != "" {
		httpReq.Header.Set("X-Correlation-ID", req.CorrelationID)
	}
	httpReq.ContentLength = int64(len(req.Body))

	resp, err := s.client.Do(httpReq)
	if err != nil {
		return Response{
			Err: err, StartedAt: started, FinishedAt: time.Now(),
			Class: ClassifyError(err),
		}
	}
	defer func() {
		// Drain a bounded amount so the connection can be reused, then close. Without
		// the drain every attempt would burn a fresh TCP connection.
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, s.policy.ResponseBodyLimit))
		_ = resp.Body.Close()
	}()

	body, readErr := io.ReadAll(io.LimitReader(resp.Body, s.policy.ResponseBodyLimit))
	finished := time.Now()
	status := resp.StatusCode

	class := ClassifyStatus(status, resp.Header.Get("Retry-After"))
	out := Response{
		StatusCode: &status,
		Body:       sanitizeBody(body),
		StartedAt:  started,
		FinishedAt: finished,
		Class:      class,
	}
	// A body that fails mid-read after headers arrived is still a failed attempt,
	// even if the status line looked fine.
	if readErr != nil && class.Outcome == OutcomeSuccess {
		out.Err = fmt.Errorf("read response body: %w", readErr)
		out.Class = ClassifyError(readErr)
	}
	return out
}

// sanitizeBody makes a destination's response safe to store and to render back
// through the operations API.
//
// Destination responses are untrusted input that we persist and later serve to
// operators. Stripping control characters (except tab/newline) prevents terminal
// escape-sequence injection in a log viewer, and the invalid-UTF-8 replacement keeps
// the value storable in a Postgres TEXT column, which rejects NUL bytes outright.
func sanitizeBody(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	s := strings.ToValidUTF8(string(b), "�")
	return strings.Map(func(r rune) rune {
		if r == '\t' || r == '\n' || r == '\r' {
			return r
		}
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
}

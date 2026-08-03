package delivery

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Mehul72/hookrelay/internal/security"
)

// Outcome classifies the result of one delivery attempt.
type Outcome string

const (
	// OutcomeSuccess: the destination returned 2xx. Terminal.
	OutcomeSuccess Outcome = "success"
	// OutcomeRetryable: transient. Schedule another attempt if budget remains.
	OutcomeRetryable Outcome = "retryable"
	// OutcomePermanent: the destination will never accept this request. Dead-letter
	// immediately rather than burning the whole retry budget on a certainty.
	OutcomePermanent Outcome = "permanent"
)

// Classification is the full verdict on an attempt.
type Classification struct {
	Outcome Outcome
	// Reason is a low-cardinality label safe to use as a metric dimension.
	Reason string
	// RetryAfter is the destination's hint, if it sent a usable one.
	RetryAfter time.Duration
}

// ClassifyStatus decides what an HTTP status code means for retrying.
//
// Retryable: 408 (request timeout), 429 (too many requests) and every 5xx — these
// all describe a server-side or timing condition that may differ next time.
//
// Permanent: the remaining 4xx. A 400, 401, 403 or 404 is a statement about the
// request or the route, and re-sending an identical request cannot change it.
// Retrying those wastes the delivery budget and looks like an attack to the
// destination. 410 Gone is the clearest case: the endpoint is telling us to stop.
func ClassifyStatus(status int, retryAfterHeader string) Classification {
	switch {
	case status >= 200 && status < 300:
		return Classification{Outcome: OutcomeSuccess, Reason: "2xx"}
	case status == http.StatusRequestTimeout:
		return Classification{Outcome: OutcomeRetryable, Reason: "http_408",
			RetryAfter: ParseRetryAfter(retryAfterHeader, time.Now())}
	case status == http.StatusTooManyRequests:
		return Classification{Outcome: OutcomeRetryable, Reason: "http_429",
			RetryAfter: ParseRetryAfter(retryAfterHeader, time.Now())}
	case status >= 500:
		return Classification{Outcome: OutcomeRetryable, Reason: "http_5xx",
			RetryAfter: ParseRetryAfter(retryAfterHeader, time.Now())}
	case status >= 300 && status < 400:
		// Only reachable when redirects are disabled or exhausted; an unfollowed
		// redirect is a configuration problem, not a transient one.
		return Classification{Outcome: OutcomePermanent, Reason: "unfollowed_redirect"}
	default:
		return Classification{Outcome: OutcomePermanent, Reason: "http_4xx"}
	}
}

// ClassifyError decides what a transport-level failure means for retrying.
//
// Network errors, DNS failures, connection resets and timeouts are all retryable:
// they describe the state of the network right now. A blocked address (SSRF policy)
// or a rejected redirect is permanent — the destination configuration itself is
// disallowed, and no amount of waiting fixes it.
func ClassifyError(err error) Classification {
	switch {
	case err == nil:
		return Classification{Outcome: OutcomeSuccess, Reason: "none"}

	case errors.Is(err, security.ErrBlockedAddress):
		return Classification{Outcome: OutcomePermanent, Reason: "blocked_address"}
	case errors.Is(err, security.ErrSchemeNotAllowed),
		errors.Is(err, security.ErrInsecureScheme),
		errors.Is(err, security.ErrEmbeddedCreds):
		return Classification{Outcome: OutcomePermanent, Reason: "invalid_destination"}
	case errors.Is(err, security.ErrTooManyRedirects):
		return Classification{Outcome: OutcomePermanent, Reason: "too_many_redirects"}

	case errors.Is(err, context.DeadlineExceeded), os_IsTimeout(err):
		return Classification{Outcome: OutcomeRetryable, Reason: "timeout"}
	case errors.Is(err, context.Canceled):
		// Shutdown cancelled the request; the delivery must come back, not die.
		return Classification{Outcome: OutcomeRetryable, Reason: "cancelled"}
	}

	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		// A permanently non-existent host still gets retried: DNS is frequently
		// wrong transiently, and the max-age ceiling bounds the damage.
		return Classification{Outcome: OutcomeRetryable, Reason: "dns"}
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		if netErr.Timeout() {
			return Classification{Outcome: OutcomeRetryable, Reason: "timeout"}
		}
		return Classification{Outcome: OutcomeRetryable, Reason: "network"}
	}
	if strings.Contains(err.Error(), "connection reset") ||
		strings.Contains(err.Error(), "EOF") ||
		strings.Contains(err.Error(), "server closed") {
		// The abrupt-close case the mock receiver simulates.
		return Classification{Outcome: OutcomeRetryable, Reason: "connection_closed"}
	}
	return Classification{Outcome: OutcomeRetryable, Reason: "unknown"}
}

func os_IsTimeout(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

// ParseRetryAfter interprets a Retry-After header in either RFC 7231 form: delta
// seconds, or an HTTP date. It returns 0 for anything unparseable or non-positive,
// and caps the value so a hostile destination cannot park a delivery for a month.
func ParseRetryAfter(header string, now time.Time) time.Duration {
	const maxRetryAfter = 6 * time.Hour

	h := strings.TrimSpace(header)
	if h == "" {
		return 0
	}
	if secs, err := strconv.ParseInt(h, 10, 64); err == nil {
		if secs <= 0 {
			return 0
		}
		d := time.Duration(secs) * time.Second
		return min(d, maxRetryAfter)
	}
	if t, err := http.ParseTime(h); err == nil {
		d := t.Sub(now)
		if d <= 0 {
			return 0
		}
		return min(d, maxRetryAfter)
	}
	return 0
}

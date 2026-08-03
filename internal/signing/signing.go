// Package signing implements the HookRelay webhook signature scheme.
//
// # Signed sequence
//
// The signature is HMAC-SHA256 over exactly:
//
//	timestamp + "." + raw_request_body
//
// where:
//
//   - timestamp is the decimal ASCII representation of Unix seconds, with no
//     padding and no sign, e.g. "1754212345". It is also sent verbatim in the
//     X-HookRelay-Timestamp header.
//   - "." is a single ASCII full stop (0x2E).
//   - raw_request_body is the exact byte sequence of the HTTP request body — the
//     bytes on the wire, before any JSON parsing or re-serialisation. Receivers must
//     verify against the raw body; re-encoding parsed JSON can change key order or
//     whitespace and will produce a different signature.
//
// The MAC is computed over the UTF-8/ASCII bytes of that concatenation and encoded
// as lowercase hexadecimal.
//
// # Headers
//
//	X-HookRelay-Event-ID     UUID of the event
//	X-HookRelay-Delivery-ID  UUID of this delivery — the deduplication key
//	X-HookRelay-Timestamp    Unix seconds, decimal ASCII
//	X-HookRelay-Signature    "v1=<lowercase hex HMAC-SHA256>"
//	X-HookRelay-Attempt      1-based attempt number of this delivery
//
// The scheme version prefix ("v1=") allows a future algorithm change without
// breaking existing receivers.
package signing

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Header names sent with every delivery.
const (
	HeaderEventID    = "X-HookRelay-Event-ID"
	HeaderDeliveryID = "X-HookRelay-Delivery-ID"
	HeaderTimestamp  = "X-HookRelay-Timestamp"
	HeaderSignature  = "X-HookRelay-Signature"
	HeaderAttempt    = "X-HookRelay-Attempt"
)

// SchemeVersion prefixes every signature value.
const SchemeVersion = "v1"

// Errors returned by Verify.
var (
	ErrMissingSignature = errors.New("missing signature header")
	ErrMalformed        = errors.New("malformed signature header")
	ErrUnknownScheme    = errors.New("unknown signature scheme version")
	ErrBadTimestamp     = errors.New("malformed timestamp header")
	ErrStale            = errors.New("signature timestamp outside tolerance")
	ErrMismatch         = errors.New("signature does not match")
)

// SignedPayload builds the canonical byte sequence covered by the MAC.
func SignedPayload(timestamp int64, body []byte) []byte {
	ts := strconv.FormatInt(timestamp, 10)
	buf := make([]byte, 0, len(ts)+1+len(body))
	buf = append(buf, ts...)
	buf = append(buf, '.')
	buf = append(buf, body...)
	return buf
}

// Sign returns the header value "v1=<hex>" for the given secret, timestamp and body.
func Sign(secret []byte, timestamp int64, body []byte) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write(SignedPayload(timestamp, body))
	return SchemeVersion + "=" + hex.EncodeToString(mac.Sum(nil))
}

// Verify checks a signature and timestamp against the raw body. A zero tolerance
// disables the timestamp drift check.
func Verify(secret []byte, sigHeader, tsHeader string, body []byte, now time.Time, tolerance time.Duration) error {
	if sigHeader == "" {
		return ErrMissingSignature
	}
	version, hexSig, ok := strings.Cut(sigHeader, "=")
	if !ok {
		return ErrMalformed
	}
	if version != SchemeVersion {
		return fmt.Errorf("%w: %q", ErrUnknownScheme, version)
	}
	provided, err := hex.DecodeString(hexSig)
	if err != nil {
		return ErrMalformed
	}
	ts, err := strconv.ParseInt(tsHeader, 10, 64)
	if err != nil {
		return ErrBadTimestamp
	}

	mac := hmac.New(sha256.New, secret)
	mac.Write(SignedPayload(ts, body))
	expected := mac.Sum(nil)

	if !hmac.Equal(provided, expected) {
		return ErrMismatch
	}

	if tolerance > 0 {
		drift := now.Sub(time.Unix(ts, 0))
		if drift < 0 {
			drift = -drift
		}
		if drift > tolerance {
			return fmt.Errorf("%w: drift %s exceeds tolerance %s", ErrStale, drift, tolerance)
		}
	}
	return nil
}

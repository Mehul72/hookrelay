package signing_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Mehul72/hookrelay/internal/signing"
)

var (
	secret = []byte("whsec_test_secret_value_0123456789")
	body   = []byte(`{"id":"evt_1","type":"invoice.paid","data":{"amount":4200}}`)
	ts     = int64(1754212345)
)

func TestSignedPayloadIsTimestampDotBody(t *testing.T) {
	got := string(signing.SignedPayload(ts, body))
	want := "1754212345." + string(body)
	if got != want {
		t.Fatalf("signed payload mismatch\n got: %q\nwant: %q", got, want)
	}
}

func TestSignAndVerifyRoundTrip(t *testing.T) {
	sig := signing.Sign(secret, ts, body)
	if !strings.HasPrefix(sig, "v1=") {
		t.Fatalf("signature must carry the scheme version, got %q", sig)
	}
	now := time.Unix(ts, 0)
	if err := signing.Verify(secret, sig, "1754212345", body, now, 5*time.Minute); err != nil {
		t.Fatalf("valid signature rejected: %v", err)
	}
}

// TestAlteringAnySinglePayloadByteInvalidates walks the payload and flips one bit
// in each byte, asserting every position is covered by the MAC.
func TestAlteringAnySinglePayloadByteInvalidates(t *testing.T) {
	sig := signing.Sign(secret, ts, body)
	now := time.Unix(ts, 0)

	for i := range body {
		tampered := make([]byte, len(body))
		copy(tampered, body)
		tampered[i] ^= 0x01

		err := signing.Verify(secret, sig, "1754212345", tampered, now, 5*time.Minute)
		if !errors.Is(err, signing.ErrMismatch) {
			t.Fatalf("byte %d: tampered payload accepted (err=%v)", i, err)
		}
	}
}

func TestAlteringTimestampInvalidates(t *testing.T) {
	sig := signing.Sign(secret, ts, body)
	now := time.Unix(ts, 0)

	// The timestamp is inside the MAC, so claiming a different one breaks it even
	// though the body is untouched.
	err := signing.Verify(secret, sig, "1754212346", body, now, 0)
	if !errors.Is(err, signing.ErrMismatch) {
		t.Fatalf("altered timestamp accepted, err=%v", err)
	}
}

func TestVerifyTableDriven(t *testing.T) {
	validSig := signing.Sign(secret, ts, body)
	now := time.Unix(ts, 0)

	tests := []struct {
		name      string
		secret    []byte
		sig       string
		tsHeader  string
		body      []byte
		now       time.Time
		tolerance time.Duration
		wantErr   error
	}{
		{"valid", secret, validSig, "1754212345", body, now, 5 * time.Minute, nil},
		{"missing signature", secret, "", "1754212345", body, now, 0, signing.ErrMissingSignature},
		{"no scheme separator", secret, "abcdef", "1754212345", body, now, 0, signing.ErrMalformed},
		{"non-hex signature", secret, "v1=zzzz", "1754212345", body, now, 0, signing.ErrMalformed},
		{"unknown scheme", secret, "v2=" + validSig[3:], "1754212345", body, now, 0, signing.ErrUnknownScheme},
		{"bad timestamp header", secret, validSig, "not-a-number", body, now, 0, signing.ErrBadTimestamp},
		{"wrong secret", []byte("different-secret-entirely-------"), validSig, "1754212345", body, now, 0, signing.ErrMismatch},
		{"empty body vs signed body", secret, validSig, "1754212345", []byte{}, now, 0, signing.ErrMismatch},
		{
			name: "authentic but replayed outside tolerance", secret: secret, sig: validSig,
			tsHeader: "1754212345", body: body,
			now:       time.Unix(ts, 0).Add(10 * time.Minute),
			tolerance: 5 * time.Minute, wantErr: signing.ErrStale,
		},
		{
			name: "clock skew inside tolerance is accepted", secret: secret, sig: validSig,
			tsHeader: "1754212345", body: body,
			now:       time.Unix(ts, 0).Add(-2 * time.Minute),
			tolerance: 5 * time.Minute, wantErr: nil,
		},
		{
			name: "tolerance zero disables the drift check", secret: secret, sig: validSig,
			tsHeader: "1754212345", body: body,
			now:       time.Unix(ts, 0).Add(30 * 24 * time.Hour),
			tolerance: 0, wantErr: nil,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := signing.Verify(tc.secret, tc.sig, tc.tsHeader, tc.body, tc.now, tc.tolerance)
			if tc.wantErr == nil {
				if err != nil {
					t.Fatalf("want nil, got %v", err)
				}
				return
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("want %v, got %v", tc.wantErr, err)
			}
		})
	}
}

func TestSignatureIsDeterministic(t *testing.T) {
	a := signing.Sign(secret, ts, body)
	b := signing.Sign(secret, ts, body)
	if a != b {
		t.Fatalf("HMAC must be deterministic; got %q and %q", a, b)
	}
}

// TestFieldBoundaryCannotBeShifted guards the concatenation itself: moving the
// separator between timestamp and body must not produce the same MAC.
func TestFieldBoundaryCannotBeShifted(t *testing.T) {
	sigA := signing.Sign(secret, 1, []byte("23.body"))
	sigB := signing.Sign(secret, 123, []byte("body"))
	if sigA == sigB {
		t.Fatal("timestamp/body boundary is ambiguous: distinct inputs produced one MAC")
	}
}

func BenchmarkSign(b *testing.B) {
	for i := 0; i < b.N; i++ {
		_ = signing.Sign(secret, ts, body)
	}
}

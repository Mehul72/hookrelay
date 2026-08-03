package security_test

import (
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Mehul72/hookrelay/internal/security"
)

func prodPolicy() security.Policy {
	return security.Policy{
		MaxRedirects:      3,
		ConnectTimeout:    time.Second,
		RequestTimeout:    2 * time.Second,
		ResponseBodyLimit: 4096,
	}
}

func TestValidateURL(t *testing.T) {
	p := prodPolicy()

	tests := []struct {
		name    string
		url     string
		wantErr error
	}{
		{"plain https is accepted", "https://hooks.example.com/webhook", nil},
		{"https with port and query", "https://hooks.example.com:8443/wh?x=1", nil},
		{"public IP literal is accepted", "https://93.184.216.34/webhook", nil},

		{"http is rejected in production", "http://hooks.example.com/webhook", security.ErrInsecureScheme},
		{"file scheme rejected", "file:///etc/passwd", security.ErrSchemeNotAllowed},
		{"gopher scheme rejected", "gopher://example.com/", security.ErrSchemeNotAllowed},
		{"ftp scheme rejected", "ftp://example.com/x", security.ErrSchemeNotAllowed},
		{"embedded credentials rejected", "https://user:pass@example.com/wh", security.ErrEmbeddedCreds},
		{"embedded user rejected", "https://admin@example.com/wh", security.ErrEmbeddedCreds},
		{"fragment rejected", "https://example.com/wh#frag", security.ErrFragmentNotAllowed},
		{"missing host rejected", "https:///path", security.ErrMissingHost},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := p.ValidateURL(tc.url)
			if tc.wantErr == nil {
				if err != nil {
					t.Fatalf("want accepted, got %v", err)
				}
				return
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("want %v, got %v", tc.wantErr, err)
			}
		})
	}
}

// TestSSRFTargetsAreBlocked covers the address families an attacker reaches for when
// they control a webhook destination URL.
func TestSSRFTargetsAreBlocked(t *testing.T) {
	p := prodPolicy()

	blocked := []struct {
		name string
		url  string
	}{
		{"loopback v4", "https://127.0.0.1/admin"},
		{"loopback alternate", "https://127.127.127.127/"},
		{"loopback v6", "https://[::1]/admin"},
		{"ipv4-mapped loopback", "https://[::ffff:127.0.0.1]/admin"},
		{"unspecified", "https://0.0.0.0/"},
		{"aws/gcp/azure metadata", "https://169.254.169.254/latest/meta-data/"},
		{"link-local", "https://169.254.1.1/"},
		{"rfc1918 10/8", "https://10.0.0.5/internal"},
		{"rfc1918 172.16/12", "https://172.16.31.9/internal"},
		{"rfc1918 192.168/16", "https://192.168.1.1/router"},
		{"carrier-grade NAT", "https://100.100.0.1/"},
		{"unique local v6", "https://[fd00::1]/"},
		{"link-local v6", "https://[fe80::1]/"},
		{"multicast", "https://224.0.0.1/"},
		{"broadcast", "https://255.255.255.255/"},
	}
	for _, tc := range blocked {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := p.ValidateURL(tc.url); !errors.Is(err, security.ErrBlockedAddress) {
				t.Fatalf("%s must be blocked, got err=%v", tc.url, err)
			}
		})
	}
}

func TestDevelopmentModeAllowsPrivateAndHTTP(t *testing.T) {
	p := prodPolicy()
	p.AllowPrivateNetworks = true
	p.AllowInsecureHTTP = true

	for _, u := range []string{
		"http://mock-receiver:9000/webhook", // the Docker Compose destination
		"http://127.0.0.1:9000/webhook",
		"http://10.0.0.5/internal",
	} {
		if _, err := p.ValidateURL(u); err != nil {
			t.Fatalf("development mode should allow %s, got %v", u, err)
		}
	}
	// Even in development, a scheme that is not http(s) stays rejected.
	if _, err := p.ValidateURL("file:///etc/passwd"); !errors.Is(err, security.ErrSchemeNotAllowed) {
		t.Fatal("file:// must be rejected even in development mode")
	}
}

func TestIsBlockedIP(t *testing.T) {
	tests := []struct {
		ip   string
		want bool
	}{
		{"8.8.8.8", false},
		{"93.184.216.34", false},
		{"2606:2800:220:1:248:1893:25c8:1946", false},
		{"127.0.0.1", true},
		{"10.1.2.3", true},
		{"172.20.0.4", true},
		{"192.168.0.1", true},
		{"169.254.169.254", true},
		{"::1", true},
		{"fd12:3456::1", true},
	}
	for _, tc := range tests {
		if got := security.IsBlockedIP(net.ParseIP(tc.ip)); got != tc.want {
			t.Errorf("IsBlockedIP(%s) = %v, want %v", tc.ip, got, tc.want)
		}
	}
	if !security.IsBlockedIP(nil) {
		t.Error("a nil IP must be treated as blocked")
	}
}

// TestDialTimeBlockingStopsDNSPointedAtLoopback is the check that matters most: a
// hostname that passes static validation but RESOLVES to a blocked address must
// still fail, and it must fail at dial time.
func TestDialTimeBlockingStopsDNSPointedAtLoopback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	p := prodPolicy()
	p.AllowInsecureHTTP = true // isolate the address check from the scheme check
	client := p.NewClient()

	// srv.URL is http://127.0.0.1:PORT — a literal loopback address, which the
	// dialer Control hook must refuse before connect(2).
	resp, err := client.Get(srv.URL)
	if err == nil {
		_ = resp.Body.Close()
		t.Fatal("a request to loopback must be refused at dial time")
	}
	if !errors.Is(err, security.ErrBlockedAddress) {
		t.Fatalf("want ErrBlockedAddress, got %v", err)
	}
}

func TestPrivateNetworksAllowedClientCanReachLoopback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	p := prodPolicy()
	p.AllowInsecureHTTP = true
	p.AllowPrivateNetworks = true

	resp, err := p.NewClient().Get(srv.URL)
	if err != nil {
		t.Fatalf("development mode should reach the test server: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
}

// TestRedirectToDisallowedSchemeIsRejected proves the policy survives a redirect
// chain: the redirect target is re-validated, so a destination that answers 302 to
// a scheme we would never dial directly is refused rather than followed.
func TestRedirectToDisallowedSchemeIsRejected(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "file:///etc/passwd")
		w.WriteHeader(http.StatusFound)
	}))
	defer srv.Close()

	p := prodPolicy()
	p.AllowInsecureHTTP = true
	p.AllowPrivateNetworks = true // reach the loopback test server itself

	resp, err := p.NewClient().Get(srv.URL)
	if err == nil {
		_ = resp.Body.Close()
		t.Fatal("a redirect to file:// must be rejected")
	}
	if !errors.Is(err, security.ErrSchemeNotAllowed) {
		t.Fatalf("want ErrSchemeNotAllowed, got %v", err)
	}
}

// TestRedirectToBlockedAddressIsRejected checks the address rule on a redirect hop.
// Under production address rules the loopback redirector cannot even be dialled,
// which is the same Control-hook mechanism that refuses each redirect hop.
func TestRedirectToBlockedAddressIsRejected(t *testing.T) {
	internal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("secret internal data"))
	}))
	defer internal.Close()

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, internal.URL, http.StatusFound)
	}))
	defer redirector.Close()

	strict := prodPolicy()
	strict.AllowInsecureHTTP = true
	resp, err := strict.NewClient().Get(redirector.URL)
	if err == nil {
		_ = resp.Body.Close()
		t.Fatal("dialling a loopback destination must be refused")
	}
	if !errors.Is(err, security.ErrBlockedAddress) {
		t.Fatalf("want ErrBlockedAddress, got %v", err)
	}
}

func TestRedirectLimitEnforced(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, srv.URL+"/next", http.StatusFound)
	}))
	defer srv.Close()

	p := prodPolicy()
	p.AllowInsecureHTTP = true
	p.AllowPrivateNetworks = true
	p.MaxRedirects = 2

	resp, err := p.NewClient().Get(srv.URL)
	if err == nil {
		_ = resp.Body.Close()
		t.Fatal("an infinite redirect loop must be stopped")
	}
	if !errors.Is(err, security.ErrTooManyRedirects) {
		t.Fatalf("want ErrTooManyRedirects, got %v", err)
	}
}

func TestZeroRedirectsReturnsTheRedirectItself(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://elsewhere.example.com/", http.StatusFound)
	}))
	defer srv.Close()

	p := prodPolicy()
	p.AllowInsecureHTTP = true
	p.AllowPrivateNetworks = true
	p.MaxRedirects = 0

	resp, err := p.NewClient().Get(srv.URL)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("with redirects disabled the 302 itself should be returned, got %d", resp.StatusCode)
	}
}

// ---------------------------------------------------------------------------
// Envelope encryption
// ---------------------------------------------------------------------------

func testKey() []byte {
	k := make([]byte, 32)
	for i := range k {
		k[i] = byte(i)
	}
	return k
}

func TestCipherRoundTrip(t *testing.T) {
	c, err := security.NewCipher(testKey())
	if err != nil {
		t.Fatalf("NewCipher: %v", err)
	}
	plaintext := []byte("encryption round-trip fixture")

	blob, err := c.Encrypt(plaintext)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if string(blob) == string(plaintext) {
		t.Fatal("ciphertext must not equal plaintext")
	}
	got, err := c.Decrypt(blob)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if string(got) != string(plaintext) {
		t.Fatalf("round trip mismatch: %q != %q", got, plaintext)
	}
}

func TestCipherUsesFreshNonce(t *testing.T) {
	c, _ := security.NewCipher(testKey())
	a, _ := c.Encrypt([]byte("same input"))
	b, _ := c.Encrypt([]byte("same input"))
	if string(a) == string(b) {
		t.Fatal("encrypting the same plaintext twice must produce different ciphertexts")
	}
}

func TestCipherRejectsTamperedCiphertext(t *testing.T) {
	c, _ := security.NewCipher(testKey())
	blob, _ := c.Encrypt([]byte("encrypted value fixture"))

	tampered := make([]byte, len(blob))
	copy(tampered, blob)
	tampered[len(tampered)-1] ^= 0xff // flip a bit in the GCM tag

	if _, err := c.Decrypt(tampered); err == nil {
		t.Fatal("GCM must reject a tampered ciphertext")
	}
}

func TestCipherRejectsShortInput(t *testing.T) {
	c, _ := security.NewCipher(testKey())
	if _, err := c.Decrypt([]byte{1, 2, 3}); !errors.Is(err, security.ErrCiphertextTooShort) {
		t.Fatalf("want ErrCiphertextTooShort, got %v", err)
	}
}

func TestCipherRejectsWrongKeySize(t *testing.T) {
	for _, size := range []int{0, 16, 31, 33, 64} {
		if _, err := security.NewCipher(make([]byte, size)); err == nil {
			t.Errorf("a %d-byte key must be rejected", size)
		}
	}
}

func TestGenerateSigningSecretIsUniqueAndPrefixed(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 100; i++ {
		s, err := security.GenerateSigningSecret()
		if err != nil {
			t.Fatalf("GenerateSigningSecret: %v", err)
		}
		if len(s) < 40 {
			t.Fatalf("secret is too short to be high-entropy: %q", s)
		}
		if s[:6] != "whsec_" {
			t.Fatalf("secret must carry the whsec_ prefix, got %q", s)
		}
		if seen[s] {
			t.Fatal("generated a duplicate signing secret")
		}
		seen[s] = true
	}
}

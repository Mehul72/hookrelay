package security

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"syscall"
	"time"
)

// Policy captures the transport-security rules applied to untrusted destination URLs.
//
// The defaults are the production settings; the two Allow* switches exist only so
// the Docker Compose demo can reach the mock receiver on a private network over
// plain HTTP. config.Validate rejects both when HOOKRELAY_ENV=production.
type Policy struct {
	// AllowPrivateNetworks permits loopback, RFC1918, link-local, unique-local and
	// cloud-metadata destinations. Development only.
	AllowPrivateNetworks bool
	// AllowInsecureHTTP permits the http:// scheme. Development only.
	AllowInsecureHTTP bool
	// MaxRedirects bounds redirect following. 0 disables redirects entirely.
	MaxRedirects int
	// ConnectTimeout bounds TCP connect (and TLS handshake) separately from the
	// overall request, so a destination that accepts connections and then stalls
	// cannot hold a worker for the full request timeout during dial.
	ConnectTimeout time.Duration
	// RequestTimeout bounds the whole request including reading the body.
	RequestTimeout time.Duration
	// ResponseBodyLimit bounds how many bytes are read from a response.
	ResponseBodyLimit int64
}

// URL validation errors. They are deliberately specific so the API can tell a
// tenant exactly why their endpoint was rejected.
var (
	ErrSchemeNotAllowed   = errors.New("url scheme not allowed")
	ErrInsecureScheme     = errors.New("http:// destinations are not permitted; use https://")
	ErrEmbeddedCreds      = errors.New("url must not contain embedded credentials")
	ErrMissingHost        = errors.New("url must contain a host")
	ErrBlockedAddress     = errors.New("destination resolves to a blocked address")
	ErrTooManyRedirects   = errors.New("too many redirects")
	ErrFragmentNotAllowed = errors.New("url must not contain a fragment")
)

// blockedIPv4Nets are the IPv4 ranges a webhook destination may never resolve to in
// production. The cloud metadata endpoints (169.254.169.254 and the GCP/Alibaba
// aliases) live inside 169.254.0.0/16 and are covered by the link-local entry, but
// it is listed explicitly because it is the single most valuable SSRF target.
var blockedIPv4Nets = []string{
	"0.0.0.0/8",          // "this" network
	"10.0.0.0/8",         // RFC1918 private
	"100.64.0.0/10",      // RFC6598 carrier-grade NAT
	"127.0.0.0/8",        // loopback
	"169.254.0.0/16",     // link-local, includes 169.254.169.254 cloud metadata
	"172.16.0.0/12",      // RFC1918 private
	"192.0.0.0/24",       // IETF protocol assignments
	"192.0.2.0/24",       // TEST-NET-1
	"192.168.0.0/16",     // RFC1918 private
	"198.18.0.0/15",      // benchmarking
	"198.51.100.0/24",    // TEST-NET-2
	"203.0.113.0/24",     // TEST-NET-3
	"224.0.0.0/4",        // multicast
	"240.0.0.0/4",        // reserved
	"255.255.255.255/32", // broadcast
}

var blockedIPv6Nets = []string{
	"::/128",       // unspecified
	"::1/128",      // loopback
	"64:ff9b::/96", // NAT64, can be used to reach IPv4 loopback
	"100::/64",     // discard-only
	"fc00::/7",     // unique local
	"fe80::/10",    // link-local
	"ff00::/8",     // multicast
}

var blockedNets = func() []*net.IPNet {
	out := make([]*net.IPNet, 0, len(blockedIPv4Nets)+len(blockedIPv6Nets))
	for _, cidr := range append(append([]string{}, blockedIPv4Nets...), blockedIPv6Nets...) {
		_, n, err := net.ParseCIDR(cidr)
		if err != nil {
			panic("security: bad built-in CIDR " + cidr + ": " + err.Error())
		}
		out = append(out, n)
	}
	return out
}()

// IsBlockedIP reports whether ip is in a range destinations may never reach.
//
// The address is normalised to its 4-byte form first when it is IPv4. net.ParseIP
// returns a 16-byte IPv4-in-IPv6 value for a dotted-quad literal, so without this
// step every IPv4 address — including public ones — would match ::ffff:0:0/96. The
// same normalisation is what closes the ::ffff:127.0.0.1 bypass: a v4-mapped
// loopback literal collapses to 127.0.0.1 and matches 127.0.0.0/8.
func IsBlockedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	for _, n := range blockedNets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// ValidateURL applies every static rule that can be checked without DNS: scheme,
// embedded credentials, host presence, and — when the host is already a literal IP —
// the address blocklist.
//
// Hostnames that need resolving are NOT resolved here. Checking DNS at registration
// time and again at delivery time would be two different answers; the authoritative
// check is the dial-time Control hook in Transport, which inspects the address the
// kernel is actually about to connect to.
func (p Policy) ValidateURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("parse url: %w", err)
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !p.AllowInsecureHTTP {
			return nil, ErrInsecureScheme
		}
	default:
		return nil, fmt.Errorf("%w: %q", ErrSchemeNotAllowed, u.Scheme)
	}
	// http://user:pass@host smuggles credentials into logs and can confuse parsers
	// on the receiving side into treating the userinfo as the host.
	if u.User != nil {
		return nil, ErrEmbeddedCreds
	}
	if u.Fragment != "" || strings.Contains(raw, "#") {
		return nil, ErrFragmentNotAllowed
	}
	host := u.Hostname()
	if host == "" {
		return nil, ErrMissingHost
	}
	if ip := net.ParseIP(host); ip != nil && !p.AllowPrivateNetworks && IsBlockedIP(ip) {
		return nil, fmt.Errorf("%w: %s", ErrBlockedAddress, ip)
	}
	return u, nil
}

// NewClient builds an *http.Client that enforces the policy at every layer.
//
// The critical piece is Dialer.Control. It runs after DNS resolution and after the
// socket is created but before connect(2), and it sees the exact address the kernel
// will dial. Validating there — rather than resolving the hostname ourselves and
// then handing the name to the dialer — closes the gap where a hostname resolves to
// a safe address during validation and a blocked one during the real connection.
//
// It does NOT close the DNS-rebinding window completely: between this check and the
// connect there is no further resolution, but a redirect chain gets a fresh dial and
// therefore a fresh check. See Known Limitations in the README.
func (p Policy) NewClient() *http.Client {
	dialer := &net.Dialer{
		Timeout:   p.ConnectTimeout,
		KeepAlive: 30 * time.Second,
		Control: func(network, address string, _ syscall.RawConn) error {
			if p.AllowPrivateNetworks {
				return nil
			}
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return fmt.Errorf("%w: unparseable address %q", ErrBlockedAddress, address)
			}
			ip := net.ParseIP(host)
			if IsBlockedIP(ip) {
				return fmt.Errorf("%w: %s", ErrBlockedAddress, host)
			}
			return nil
		},
	}
	transport := &http.Transport{
		DialContext:           dialer.DialContext,
		TLSHandshakeTimeout:   p.ConnectTimeout,
		ResponseHeaderTimeout: p.RequestTimeout,
		ExpectContinueTimeout: 1 * time.Second,
		MaxIdleConns:          256,
		MaxIdleConnsPerHost:   32,
		IdleConnTimeout:       90 * time.Second,
		ForceAttemptHTTP2:     true,
		// Destinations are untrusted third parties; a compressed response would let
		// them spend our CPU decompressing far more bytes than the body limit allows.
		DisableCompression: true,
	}
	return &http.Client{
		Transport: transport,
		Timeout:   p.RequestTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if p.MaxRedirects <= 0 {
				return http.ErrUseLastResponse
			}
			if len(via) > p.MaxRedirects {
				return fmt.Errorf("%w: %d", ErrTooManyRedirects, len(via))
			}
			// The redirect target is a brand-new untrusted URL: re-run scheme and
			// credential validation. Its address is re-checked by Control on dial.
			if _, err := p.ValidateURL(req.URL.String()); err != nil {
				return fmt.Errorf("redirect to %s rejected: %w", req.URL.Redacted(), err)
			}
			return nil
		},
	}
}

// DialCheckContext is exported for tests: it applies the dial-time address rule to a
// resolved host:port without opening a socket.
func (p Policy) DialCheckContext(_ context.Context, address string) error {
	if p.AllowPrivateNetworks {
		return nil
	}
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("%w: unparseable address %q", ErrBlockedAddress, address)
	}
	if IsBlockedIP(net.ParseIP(host)) {
		return fmt.Errorf("%w: %s", ErrBlockedAddress, host)
	}
	return nil
}

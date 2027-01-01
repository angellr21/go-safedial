// Package safedial provides a zero-dependency, SSRF-hardened net.Dialer and
// localhost HTTP/HTTPS CONNECT egress proxy for Go services, AI agents, MCP
// servers, webhook dispatchers, and headless browsers.
//
// Unlike check-then-dial URL validators that are vulnerable to DNS rebinding
// (TOCTOU), Dialer resolves DNS exactly once, verifies that EVERY returned IP
// address is globally routable unicast public space, and dials the validated IP
// directly while restricting networks and destination ports.
package safedial

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

var (
	// ErrInvalidURL indicates a malformed URL, unsupported scheme, or embedded credentials.
	ErrInvalidURL = errors.New("safedial: invalid URL")
	// ErrBlockedHost indicates a host, IP range, network, or port blocked by SSRF policy.
	ErrBlockedHost = errors.New("safedial: host blocked by SSRF policy")
)

var defaultBlockedHostnames = map[string]struct{}{
	"localhost":                {},
	"localhost.localdomain":    {},
	"metadata.google.internal": {},
	"metadata":                 {},
	"169.254.169.254":          {},
	"0.0.0.0":                  {},
	"::1":                      {},
}

var defaultBlockedSuffixes = []string{
	".local",
	".internal",
	".localhost",
	".lan",
	".home.arpa",
}

var (
	cgnatPrefix   = netip.MustParsePrefix("100.64.0.0/10")
	nat64Prefix   = netip.MustParsePrefix("64:ff9b::/96")
	nat64Local    = netip.MustParsePrefix("64:ff9b:1::/48")
	ipv4Doc1      = netip.MustParsePrefix("192.0.0.0/24")
	ipv4Doc2      = netip.MustParsePrefix("192.0.2.0/24")
	ipv4Bench     = netip.MustParsePrefix("198.18.0.0/15")
	ipv4Doc3      = netip.MustParsePrefix("198.51.100.0/24")
	ipv4Doc4      = netip.MustParsePrefix("203.0.113.0/24")
	ipv6Doc       = netip.MustParsePrefix("2001:db8::/32")
	ipv6Discard   = netip.MustParsePrefix("100::/64")
	ipv6SixToFour = netip.MustParsePrefix("2002::/16") // RFC 3056 6to4 (embeds IPv4)
	ipv6Teredo    = netip.MustParsePrefix("2001::/32") // RFC 4380 Teredo (embeds IPv4)
)

// LookupFunc resolves a hostname to IP addresses. Overridable via WithLookup for
// deterministic tests or custom resolvers.
type LookupFunc func(ctx context.Context, host string) ([]netip.Addr, error)

// Option configures a Dialer.
type Option func(*Dialer)

// Dialer enforces SSRF-safe DNS resolution and IP-pinned dialing.
type Dialer struct {
	allowedPorts    map[string]struct{}
	allowedNetworks map[string]struct{}
	lookup          LookupFunc
	lookupTimeout   time.Duration
	dialTimeout     time.Duration
	keepAlive       time.Duration
	maxRedirects    int
	blockedCIDRs    []netip.Prefix
}

// New constructs a Dialer with secure defaults:
//   - Allowed ports: 80, 443
//   - Allowed networks: tcp, tcp4, tcp6
//   - Lookup timeout: 5s, Dial timeout: 10s, KeepAlive: 30s
//   - Max HTTP redirects: 5 (every hop validated via DialContext)
func New(opts ...Option) *Dialer {
	d := &Dialer{
		allowedPorts: map[string]struct{}{
			"80":  {},
			"443": {},
		},
		allowedNetworks: map[string]struct{}{
			"tcp":  {},
			"tcp4": {},
			"tcp6": {},
		},
		lookupTimeout: 5 * time.Second,
		dialTimeout:   10 * time.Second,
		keepAlive:     30 * time.Second,
		maxRedirects:  5,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(d)
		}
	}
	if d.lookup == nil {
		d.lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	return d
}

// WithAllowedPorts replaces the set of allowed destination ports (default: 80, 443).
func WithAllowedPorts(ports ...string) Option {
	return func(d *Dialer) {
		m := make(map[string]struct{}, len(ports))
		for _, p := range ports {
			p = strings.TrimSpace(p)
			if p != "" {
				m[p] = struct{}{}
			}
		}
		d.allowedPorts = m
	}
}

// WithAllowedNetworks replaces the set of allowed networks (default: tcp, tcp4, tcp6).
func WithAllowedNetworks(networks ...string) Option {
	return func(d *Dialer) {
		m := make(map[string]struct{}, len(networks))
		for _, n := range networks {
			n = strings.ToLower(strings.TrimSpace(n))
			if n != "" {
				m[n] = struct{}{}
			}
		}
		d.allowedNetworks = m
	}
}

// WithBlockedCIDRs adds caller-supplied CIDR ranges (for example a corporate
// VPN range or an internal partner subnet) to the ranges the Dialer refuses,
// on top of the built-in non-public ranges. A prefix with host bits set is
// masked to its network address, an IPv4-mapped IPv6 prefix is treated as the
// IPv4 range it names, and an invalid prefix is ignored. Calling it more
// than once appends.
func WithBlockedCIDRs(prefixes ...netip.Prefix) Option {
	return func(d *Dialer) {
		for _, prefix := range prefixes {
			if normalized, ok := normalizePrefix(prefix); ok {
				d.blockedCIDRs = append(d.blockedCIDRs, normalized)
			}
		}
	}
}

func normalizePrefix(prefix netip.Prefix) (netip.Prefix, bool) {
	if !prefix.IsValid() {
		return netip.Prefix{}, false
	}
	if addr := prefix.Addr(); addr.Is4In6() {
		if prefix.Bits() < 96 {
			return netip.Prefix{}, false
		}
		prefix = netip.PrefixFrom(addr.Unmap(), prefix.Bits()-96)
	}
	return prefix.Masked(), true
}

// blockedByCustomCIDR reports the first caller-supplied range containing
// addr, if any.
func (d *Dialer) blockedByCustomCIDR(addr netip.Addr) (netip.Prefix, bool) {
	addr = addr.Unmap()
	for _, prefix := range d.blockedCIDRs {
		if prefix.Contains(addr) {
			return prefix, true
		}
	}
	return netip.Prefix{}, false
}

// WithLookup sets a custom DNS lookup function (useful for deterministic tests).
func WithLookup(fn LookupFunc) Option {
	return func(d *Dialer) {
		d.lookup = fn
	}
}

// WithLookupTimeout sets the DNS lookup timeout (default: 5s).
func WithLookupTimeout(timeout time.Duration) Option {
	return func(d *Dialer) {
		if timeout > 0 {
			d.lookupTimeout = timeout
		}
	}
}

// WithDialTimeout sets the TCP dial timeout (default: 10s).
func WithDialTimeout(timeout time.Duration) Option {
	return func(d *Dialer) {
		if timeout > 0 {
			d.dialTimeout = timeout
		}
	}
}

// WithKeepAlive sets the TCP keep-alive interval (default: 30s).
func WithKeepAlive(keepAlive time.Duration) Option {
	return func(d *Dialer) {
		d.keepAlive = keepAlive
	}
}

// WithMaxRedirects sets the maximum HTTP redirects allowed by Client() (default: 5).
func WithMaxRedirects(n int) Option {
	return func(d *Dialer) {
		if n >= 0 {
			d.maxRedirects = n
		}
	}
}

var defaultDialer = New()

// DialContext dials addr using the default SSRF-safe Dialer (ports 80/443, TCP only).
func DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return defaultDialer.DialContext(ctx, network, addr)
}

// NewHTTPClient returns an *http.Client backed by the default SSRF-safe Dialer.
func NewHTTPClient(timeout time.Duration, opts ...Option) *http.Client {
	return New(opts...).Client(timeout)
}

// DialContext resolves DNS once, verifies EVERY returned IP is globally public,
// and dials the validated IP directly — preventing DNS rebinding (TOCTOU) and
// redirect-based SSRF.
func (d *Dialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	netKey := strings.ToLower(strings.TrimSpace(network))
	if _, ok := d.allowedNetworks[netKey]; !ok {
		return nil, fmt.Errorf("%w: network %q not allowed", ErrBlockedHost, network)
	}

	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid address %q", ErrInvalidURL, addr)
	}
	if _, ok := d.allowedPorts[port]; !ok {
		return nil, fmt.Errorf("%w: port %q not allowed", ErrBlockedHost, port)
	}

	validIPs, err := d.resolvePublicHost(ctx, host)
	if err != nil {
		return nil, err
	}

	nd := &net.Dialer{
		Timeout:   d.dialTimeout,
		KeepAlive: d.keepAlive,
	}
	var lastErr error
	for _, ip := range validIPs {
		target := net.JoinHostPort(ip.String(), port)
		conn, dErr := nd.DialContext(ctx, network, target)
		if dErr == nil {
			return conn, nil
		}
		lastErr = dErr
	}
	if lastErr == nil {
		lastErr = errors.New("safedial: no dialable public IPs")
	}
	return nil, lastErr
}

func (d *Dialer) resolvePublicHost(ctx context.Context, host string) ([]netip.Addr, error) {
	cleanHost := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if cleanHost == "" {
		return nil, fmt.Errorf("%w: empty host", ErrBlockedHost)
	}
	if _, blocked := defaultBlockedHostnames[cleanHost]; blocked {
		return nil, fmt.Errorf("%w: %s", ErrBlockedHost, cleanHost)
	}
	for _, sfx := range defaultBlockedSuffixes {
		if strings.HasSuffix(cleanHost, sfx) {
			return nil, fmt.Errorf("%w: %s", ErrBlockedHost, cleanHost)
		}
	}

	if literalIP, parseErr := netip.ParseAddr(cleanHost); parseErr == nil {
		if !IsPublicAddr(literalIP) {
			return nil, fmt.Errorf("%w: non-public IP %s", ErrBlockedHost, literalIP.String())
		}
		if prefix, blocked := d.blockedByCustomCIDR(literalIP); blocked {
			return nil, fmt.Errorf("%w: IP %s is in blocked range %s", ErrBlockedHost, literalIP.Unmap().String(), prefix.String())
		}
		return []netip.Addr{literalIP.Unmap()}, nil
	}

	if !strings.Contains(cleanHost, ".") {
		return nil, fmt.Errorf("%w: single-label hostname %q", ErrBlockedHost, cleanHost)
	}

	lookupCtx, cancel := context.WithTimeout(ctx, d.lookupTimeout)
	defer cancel()
	addrs, lErr := d.lookup(lookupCtx, cleanHost)
	if lErr != nil || len(addrs) == 0 {
		return nil, fmt.Errorf("%w: dns lookup failed for %s", ErrBlockedHost, cleanHost)
	}

	validIPs := make([]netip.Addr, 0, len(addrs))
	for _, ip := range addrs {
		if !IsPublicAddr(ip) {
			return nil, fmt.Errorf("%w: %s resolved to non-public IP %s", ErrBlockedHost, cleanHost, ip.String())
		}
		if prefix, blocked := d.blockedByCustomCIDR(ip); blocked {
			return nil, fmt.Errorf("%w: %s resolved to IP %s in blocked range %s", ErrBlockedHost, cleanHost, ip.Unmap().String(), prefix.String())
		}
		validIPs = append(validIPs, ip.Unmap())
	}
	return validIPs, nil
}

// Transport builds an *http.Transport bound strictly to this Dialer with Proxy
// disabled so environment variables (HTTP_PROXY/HTTPS_PROXY) cannot bypass SSRF checks.
func (d *Dialer) Transport() *http.Transport {
	return &http.Transport{
		DialContext:           d.DialContext,
		Proxy:                 nil,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          32,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
}

// Client builds an *http.Client using Transport() and enforcing scheme & hop limits
// on HTTP redirects (while DialContext enforces IP-pinning on every redirect target).
func (d *Dialer) Client(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout:   timeout,
		Transport: d.Transport(),
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > d.maxRedirects {
				return fmt.Errorf("%w: stopped after %d redirects", ErrBlockedHost, d.maxRedirects)
			}
			if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
				return fmt.Errorf("%w: redirect to unsupported scheme %q", ErrInvalidURL, req.URL.Scheme)
			}
			if req.URL.User != nil {
				return fmt.Errorf("%w: redirect contains embedded credentials", ErrInvalidURL)
			}
			return nil
		},
	}
}

// ValidateURL normalizes and verifies that rawURL points to a public http(s) host
// using the default resolver. Use Dialer.DialContext when actually performing the
// connection so DNS resolution is pinned against TOCTOU rebinding.
func ValidateURL(ctx context.Context, rawURL string, opts ...Option) (string, error) {
	return ValidateURLWithLookup(ctx, rawURL, defaultDialer.lookup, opts...)
}

// ValidateURLWithLookup performs SSRF URL validation using a custom resolver.
// Options such as WithBlockedCIDRs apply to the validation exactly as they
// would to a Dialer built with them.
func ValidateURLWithLookup(ctx context.Context, rawURL string, lookup LookupFunc, opts ...Option) (string, error) {
	clean := strings.TrimSpace(rawURL)
	if clean == "" {
		return "", fmt.Errorf("%w: empty url", ErrInvalidURL)
	}
	if !strings.Contains(clean, "://") {
		clean = "https://" + clean
	}

	u, err := url.Parse(clean)
	if err != nil || u.Hostname() == "" {
		return "", fmt.Errorf("%w: unable to parse host", ErrInvalidURL)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("%w: unsupported scheme %q", ErrInvalidURL, u.Scheme)
	}
	if u.User != nil {
		return "", fmt.Errorf("%w: embedded credentials are not allowed", ErrInvalidURL)
	}

	d := New(append([]Option{WithLookup(lookup)}, opts...)...)
	if port := u.Port(); port != "" {
		if _, ok := d.allowedPorts[port]; !ok {
			return "", fmt.Errorf("%w: port %q not allowed", ErrBlockedHost, port)
		}
	}

	if _, err := d.resolvePublicHost(ctx, u.Hostname()); err != nil {
		return "", err
	}
	return u.String(), nil
}

// IsPublicAddr returns true only for globally routable unicast public IP addresses.
// It rejects loopback, RFC1918 private, IPv4-mapped IPv6 private/loopback, CGNAT
// (100.64.0.0/10), NAT64 (64:ff9b::/96, 64:ff9b:1::/48), 6to4 (2002::/16), Teredo
// (2001::/32), link-local/cloud metadata (169.254.0.0/16), multicast, unspecified,
// documentation, discard, benchmarking, and reserved >=240.0.0.0/4 space.
func IsPublicAddr(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsValid() || !addr.IsGlobalUnicast() {
		return false
	}
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return false
	}
	if cgnatPrefix.Contains(addr) || nat64Prefix.Contains(addr) || nat64Local.Contains(addr) ||
		ipv6Doc.Contains(addr) || ipv6Discard.Contains(addr) ||
		ipv6SixToFour.Contains(addr) || ipv6Teredo.Contains(addr) {
		return false
	}
	if addr.Is4() {
		if ipv4Doc1.Contains(addr) || ipv4Doc2.Contains(addr) || ipv4Bench.Contains(addr) ||
			ipv4Doc3.Contains(addr) || ipv4Doc4.Contains(addr) {
			return false
		}
		b := addr.As4()
		if b[0] == 0 || b[0] >= 240 {
			return false
		}
	}
	return true
}

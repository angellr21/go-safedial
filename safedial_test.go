package safedial

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

func TestIsPublicAddr(t *testing.T) {
	tests := []struct {
		ip   string
		want bool
	}{
		{"93.184.216.34", true},
		{"1.1.1.1", true},
		{"8.8.8.8", true},
		{"2606:4700:4700::1111", true},
		{"127.0.0.1", false},
		{"10.0.0.1", false},
		{"172.16.0.1", false},
		{"192.168.1.1", false},
		{"169.254.169.254", false},
		{"100.64.0.1", false},
		{"100.127.255.254", false},
		{"0.0.0.0", false},
		{"0.1.2.3", false},
		{"192.0.0.1", false},
		{"192.0.2.1", false},
		{"198.18.0.1", false},
		{"198.51.100.1", false},
		{"203.0.113.1", false},
		{"224.0.0.1", false},
		{"240.0.0.1", false},
		{"255.255.255.255", false},
		{"::1", false},
		{"::", false},
		{"fc00::1", false},
		{"fe80::1", false},
		{"ff02::1", false},
		{"::ffff:127.0.0.1", false},
		{"::ffff:10.0.0.5", false},
		{"::ffff:169.254.169.254", false},
		{"64:ff9b::127.0.0.1", false},
		{"64:ff9b:1::10.0.0.1", false},
		{"2001:db8::1", false},
		{"100::1", false},
		{"2002:7f00:1::", false},
		{"2002:a9fe:a9fe::", false},
		{"2001:0000:4136:e378::1", false},
	}

	for _, tc := range tests {
		t.Run(tc.ip, func(t *testing.T) {
			addr := netip.MustParseAddr(tc.ip)
			if got := IsPublicAddr(addr); got != tc.want {
				t.Fatalf("IsPublicAddr(%s) = %v, want %v", tc.ip, got, tc.want)
			}
		})
	}
}

func TestValidateURLWithLookup(t *testing.T) {
	stubLookup := func(ctx context.Context, host string) ([]netip.Addr, error) {
		switch host {
		case "private-alias.example.com":
			return []netip.Addr{netip.MustParseAddr("10.0.0.15")}, nil
		case "ipv6-loopback-alias.example.com":
			return []netip.Addr{netip.MustParseAddr("::1")}, nil
		case "mixed-poison.example.com":
			// Multi-A record mixing a public IP and an internal IP MUST fail.
			return []netip.Addr{
				netip.MustParseAddr("93.184.216.34"),
				netip.MustParseAddr("169.254.169.254"),
			}, nil
		default:
			return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
		}
	}

	tests := []struct {
		name    string
		raw     string
		wantErr error
	}{
		{name: "valid https", raw: "https://example.com/hook", wantErr: nil},
		{name: "implicit https", raw: "example.com/pricing", wantErr: nil},
		{name: "blocks empty", raw: "   ", wantErr: ErrInvalidURL},
		{name: "blocks localhost", raw: "http://localhost:8080", wantErr: ErrBlockedHost},
		{name: "blocks loopback ip", raw: "http://127.0.0.1/admin", wantErr: ErrBlockedHost},
		{name: "blocks ipv6 loopback", raw: "http://[::1]:443/api", wantErr: ErrBlockedHost},
		{name: "blocks ipv4-mapped ipv6 loopback", raw: "http://[::ffff:127.0.0.1]/", wantErr: ErrBlockedHost},
		{name: "blocks cgnat", raw: "http://100.64.0.1/", wantErr: ErrBlockedHost},
		{name: "blocks nat64", raw: "http://[64:ff9b::127.0.0.1]/", wantErr: ErrBlockedHost},
		{name: "blocks 6to4 loopback", raw: "http://[2002:7f00:1::]/", wantErr: ErrBlockedHost},
		{name: "blocks teredo", raw: "http://[2001::1]/", wantErr: ErrBlockedHost},
		{name: "blocks unspecified", raw: "http://0.0.0.0/", wantErr: ErrBlockedHost},
		{name: "blocks aws metadata", raw: "http://169.254.169.254/latest/meta-data", wantErr: ErrBlockedHost},
		{name: "blocks gcp metadata", raw: "http://metadata.google.internal/", wantErr: ErrBlockedHost},
		{name: "blocks .local suffix", raw: "https://printer.local/", wantErr: ErrBlockedHost},
		{name: "blocks .home.arpa suffix", raw: "https://router.home.arpa/", wantErr: ErrBlockedHost},
		{name: "blocks single-label hostname", raw: "http://redis/", wantErr: ErrBlockedHost},
		{name: "blocks non-80-443 port", raw: "https://example.com:8443/api", wantErr: ErrBlockedHost},
		{name: "blocks private dns rebind", raw: "https://private-alias.example.com", wantErr: ErrBlockedHost},
		{name: "blocks ipv6 loopback dns rebind", raw: "https://ipv6-loopback-alias.example.com", wantErr: ErrBlockedHost},
		{name: "blocks mixed public+private multi-A", raw: "https://mixed-poison.example.com", wantErr: ErrBlockedHost},
		{name: "blocks file scheme", raw: "file:///etc/passwd", wantErr: ErrInvalidURL},
		{name: "blocks credentials", raw: "https://user:pass@example.com", wantErr: ErrInvalidURL},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ValidateURLWithLookup(context.Background(), tc.raw, stubLookup)
			if tc.wantErr == nil {
				if err != nil {
					t.Fatalf("expected nil error, got %v", err)
				}
				if got == "" {
					t.Fatalf("expected normalized URL")
				}
				return
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("expected error %v, got %v", tc.wantErr, err)
			}
		})
	}
}

func TestDialContextRestrictions(t *testing.T) {
	stubLookup := func(ctx context.Context, host string) ([]netip.Addr, error) {
		if host == "poison.example.com" {
			return []netip.Addr{
				netip.MustParseAddr("1.1.1.1"),
				netip.MustParseAddr("127.0.0.1"),
			}, nil
		}
		return []netip.Addr{netip.MustParseAddr("10.1.2.3")}, nil
	}

	d := New(WithLookup(stubLookup))

	if _, err := d.DialContext(context.Background(), "udp", "1.1.1.1:443"); !errors.Is(err, ErrBlockedHost) {
		t.Fatalf("expected udp network to be blocked, got %v", err)
	}
	if _, err := d.DialContext(context.Background(), "tcp", "1.1.1.1:25"); !errors.Is(err, ErrBlockedHost) {
		t.Fatalf("expected port 25 to be blocked, got %v", err)
	}
	if _, err := d.DialContext(context.Background(), "tcp", "127.0.0.1:80"); !errors.Is(err, ErrBlockedHost) {
		t.Fatalf("expected loopback IP to be blocked, got %v", err)
	}
	if _, err := d.DialContext(context.Background(), "tcp", "poison.example.com:443"); !errors.Is(err, ErrBlockedHost) {
		t.Fatalf("expected mixed public+loopback DNS response to be blocked, got %v", err)
	}
	if _, err := d.DialContext(context.Background(), "tcp", "missing-port"); !errors.Is(err, ErrInvalidURL) {
		t.Fatalf("expected invalid address error, got %v", err)
	}
}

func TestHTTPClientBlocksLoopbackTarget(t *testing.T) {
	victim := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("INTERNAL_SECRET"))
	}))
	defer victim.Close()

	// Even if an operator permits the ephemeral test port, loopback IP MUST still be blocked.
	client := NewHTTPClient(2*time.Second, WithAllowedPorts("80", "443", victim.URL[len("http://127.0.0.1:"):]))
	resp, err := client.Get(victim.URL)
	if err == nil {
		resp.Body.Close()
		t.Fatalf("expected SSRF request to loopback httptest server to fail")
	}
	if !errors.Is(err, ErrBlockedHost) {
		t.Fatalf("expected ErrBlockedHost, got %v", err)
	}
}

func TestWithBlockedCIDRs(t *testing.T) {
	lookup := func(ctx context.Context, host string) ([]netip.Addr, error) {
		switch host {
		case "partner.example.com":
			return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
		case "mixed.example.com":
			return []netip.Addr{
				netip.MustParseAddr("1.1.1.1"),
				netip.MustParseAddr("93.184.216.34"),
			}, nil
		case "v6.example.com":
			return []netip.Addr{netip.MustParseAddr("2606:4700:4700::1111")}, nil
		default:
			return []netip.Addr{netip.MustParseAddr("1.1.1.1")}, nil
		}
	}

	tests := []struct {
		name    string
		blocked []netip.Prefix
		raw     string
		wantErr bool
	}{
		{
			name:    "dns answer inside a blocked range",
			blocked: []netip.Prefix{netip.MustParsePrefix("93.184.216.0/24")},
			raw:     "https://partner.example.com/hook",
			wantErr: true,
		},
		{
			name:    "one dns answer inside a blocked range poisons the rest",
			blocked: []netip.Prefix{netip.MustParsePrefix("93.184.216.0/24")},
			raw:     "https://mixed.example.com/hook",
			wantErr: true,
		},
		{
			name:    "literal ip inside a blocked range",
			blocked: []netip.Prefix{netip.MustParsePrefix("93.184.216.0/24")},
			raw:     "https://93.184.216.34/hook",
			wantErr: true,
		},
		{
			name:    "host bits in the prefix are masked",
			blocked: []netip.Prefix{netip.MustParsePrefix("93.184.216.34/24")},
			raw:     "https://93.184.216.35/hook",
			wantErr: true,
		},
		{
			name:    "ipv4-mapped prefix blocks the ipv4 range it names",
			blocked: []netip.Prefix{netip.MustParsePrefix("::ffff:93.184.216.0/120")},
			raw:     "https://partner.example.com/hook",
			wantErr: true,
		},
		{
			name:    "ipv6 dns answer inside a blocked range",
			blocked: []netip.Prefix{netip.MustParsePrefix("2606:4700:4700::/48")},
			raw:     "https://v6.example.com/hook",
			wantErr: true,
		},
		{
			name:    "address outside every blocked range still validates",
			blocked: []netip.Prefix{netip.MustParsePrefix("93.184.216.0/24")},
			raw:     "https://example.com/hook",
			wantErr: false,
		},
		{
			name:    "invalid prefix is ignored",
			blocked: []netip.Prefix{{}},
			raw:     "https://partner.example.com/hook",
			wantErr: false,
		},
		{
			name:    "no custom ranges keeps the default policy",
			raw:     "https://partner.example.com/hook",
			wantErr: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ValidateURLWithLookup(context.Background(), tc.raw, lookup, WithBlockedCIDRs(tc.blocked...))
			if tc.wantErr && !errors.Is(err, ErrBlockedHost) {
				t.Fatalf("expected ErrBlockedHost, got %v", err)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("expected nil error, got %v", err)
			}
		})
	}
}

func TestDialContextBlockedCIDRs(t *testing.T) {
	lookup := func(ctx context.Context, host string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
	}
	d := New(WithLookup(lookup), WithBlockedCIDRs(netip.MustParsePrefix("93.184.216.0/24")))

	for _, addr := range []string{"partner.example.com:443", "93.184.216.34:443"} {
		if _, err := d.DialContext(context.Background(), "tcp", addr); !errors.Is(err, ErrBlockedHost) {
			t.Fatalf("DialContext(%s): expected ErrBlockedHost, got %v", addr, err)
		}
	}
}

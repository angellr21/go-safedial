package safedial

import (
	"bufio"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestEgressProxyBlocksLoopbackHTTP(t *testing.T) {
	victim := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("INTERNAL_SECRET"))
	}))
	defer victim.Close()

	srv, ln, err := StartEgressProxy("127.0.0.1:0")
	if err != nil {
		t.Fatalf("StartEgressProxy: %v", err)
	}
	defer srv.Close()

	proxyURL, _ := url.Parse("http://" + ln.Addr().String())
	client := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			Proxy: http.ProxyURL(proxyURL),
		},
	}

	resp, err := client.Get(victim.URL + "/secret")
	if err != nil {
		t.Fatalf("proxy request error: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden blocking loopback victim, got %d", resp.StatusCode)
	}
}

func TestEgressProxyBlocksConnectTargets(t *testing.T) {
	srv, ln, err := StartEgressProxy("127.0.0.1:0")
	if err != nil {
		t.Fatalf("StartEgressProxy: %v", err)
	}
	defer srv.Close()

	cases := []struct {
		name   string
		target string
	}{
		{name: "loopback_443", target: "127.0.0.1:443"},
		{name: "metadata_80", target: "169.254.169.254:80"},
		{name: "smtp_port_25", target: "93.184.216.34:25"},
		{name: "ipv6_loopback", target: "[::1]:443"},
		{name: "ipv6_6to4_loopback", target: "[2002:7f00:1::]:443"},
		{name: "ipv6_teredo", target: "[2001::1]:443"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			conn, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
			if err != nil {
				t.Fatalf("dial proxy: %v", err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(2 * time.Second))

			req := "CONNECT " + tc.target + " HTTP/1.1\r\nHost: " + tc.target + "\r\n\r\n"
			if _, err := conn.Write([]byte(req)); err != nil {
				t.Fatalf("write CONNECT: %v", err)
			}
			statusLine, err := bufio.NewReader(conn).ReadString('\n')
			if err != nil {
				t.Fatalf("read status: %v", err)
			}
			if !strings.Contains(statusLine, "403") {
				t.Fatalf("expected 403 Forbidden for CONNECT %s, got %q", tc.target, statusLine)
			}
		})
	}
}

func TestStartEgressProxyRejectsNonLoopbackBind(t *testing.T) {
	for _, bad := range []string{"0.0.0.0:0", "192.168.1.5:8080", "not-an-addr"} {
		if srv, _, err := StartEgressProxy(bad); err == nil {
			_ = srv.Close()
			t.Fatalf("expected non-loopback bind %q to fail", bad)
		}
	}
}

func TestStripHopByHopHeaders(t *testing.T) {
	h := http.Header{}
	h.Set("Connection", "Keep-Alive, X-Hop-Secret")
	h.Set("Keep-Alive", "timeout=5")
	h.Set("X-Hop-Secret", "drop-me")
	h.Set("Proxy-Authorization", "Basic abc")
	h.Set("Proxy-Connection", "keep-alive")
	h.Set("Transfer-Encoding", "chunked")
	h.Set("Upgrade", "websocket")
	h.Set("Content-Type", "application/json")
	h.Set("X-Keep-Me", "ok")

	stripHopByHopHeaders(h)

	for _, dropped := range []string{"Connection", "Keep-Alive", "X-Hop-Secret", "Proxy-Authorization", "Proxy-Connection", "Transfer-Encoding", "Upgrade"} {
		if got := h.Get(dropped); got != "" {
			t.Fatalf("expected hop-by-hop header %q to be stripped, got %q", dropped, got)
		}
	}
	if h.Get("Content-Type") != "application/json" || h.Get("X-Keep-Me") != "ok" {
		t.Fatalf("unexpectedly stripped end-to-end header: %v", h)
	}
}

func TestIdleTimeoutConnExpires(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()

	wrapped := &idleTimeoutConn{Conn: a, timeout: 40 * time.Millisecond}
	buf := make([]byte, 8)
	start := time.Now()
	_, err := wrapped.Read(buf)
	if err == nil {
		t.Fatalf("expected read timeout error on idle pipe")
	}
	if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
		t.Fatalf("expected net.Error timeout, got %T: %v", err, err)
	}
	if time.Since(start) > time.Second {
		t.Fatalf("idle read deadline took too long: %s", time.Since(start))
	}
}

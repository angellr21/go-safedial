package safedial

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

var hopByHopHeaders = []string{
	"Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Proxy-Connection",
	"Te",
	"Trailers",
	"Transfer-Encoding",
	"Upgrade",
}

// NewEgressProxy builds an HTTP + HTTPS CONNECT proxy http.Handler backed by an
// SSRF-hardened Dialer. Bind it strictly to localhost (see StartEgressProxy) to
// isolate headless browsers (Playwright, Chromium, Lighthouse) or AI agent tools
// against 301/302/307 redirects to loopback/RFC1918/metadata and DNS rebinding.
func NewEgressProxy(opts ...Option) http.Handler {
	d := New(opts...)
	transport := d.Transport()
	transport.ForceAttemptHTTP2 = false

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			handleConnectTunnel(w, r, d)
			return
		}
		if r.URL.Scheme != "http" && r.URL.Scheme != "https" {
			http.Error(w, "blocked by safedial egress proxy: unsupported scheme", http.StatusForbidden)
			return
		}

		outReq := r.Clone(r.Context())
		outReq.RequestURI = ""
		for _, h := range hopByHopHeaders {
			outReq.Header.Del(h)
		}

		resp, err := transport.RoundTrip(outReq)
		if err != nil {
			status := http.StatusBadGateway
			if errors.Is(err, ErrBlockedHost) || errors.Is(err, ErrInvalidURL) {
				status = http.StatusForbidden
			}
			http.Error(w, "egress blocked: "+err.Error(), status)
			return
		}
		defer resp.Body.Close()

		for k, vals := range resp.Header {
			for _, v := range vals {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	})
}

func handleConnectTunnel(w http.ResponseWriter, r *http.Request, d *Dialer) {
	targetAddr := r.Host
	if _, _, err := net.SplitHostPort(targetAddr); err != nil {
		targetAddr = net.JoinHostPort(strings.Trim(targetAddr, "[]"), "443")
	}

	upstream, err := d.DialContext(r.Context(), "tcp", targetAddr)
	if err != nil {
		status := http.StatusBadGateway
		if errors.Is(err, ErrBlockedHost) || errors.Is(err, ErrInvalidURL) {
			status = http.StatusForbidden
		}
		http.Error(w, "connect blocked: "+err.Error(), status)
		return
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		_ = upstream.Close()
		http.Error(w, "hijacking unsupported", http.StatusInternalServerError)
		return
	}
	clientConn, _, err := hj.Hijack()
	if err != nil {
		_ = upstream.Close()
		return
	}

	if _, err := clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		_ = upstream.Close()
		_ = clientConn.Close()
		return
	}

	var wg sync.WaitGroup
	wg.Add(2)
	pipe := func(dst, src net.Conn) {
		defer wg.Done()
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}
	go pipe(upstream, clientConn)
	go pipe(clientConn, upstream)

	wg.Wait()
	_ = upstream.Close()
	_ = clientConn.Close()
}

// StartEgressProxy binds an SSRF-hardened HTTP/CONNECT egress proxy strictly to a
// loopback address (e.g. "127.0.0.1:0" or "[::1]:0") and starts serving in the
// background. Non-loopback bind addresses are rejected to prevent open-proxy exposure.
func StartEgressProxy(listenAddr string, opts ...Option) (*http.Server, net.Listener, error) {
	host, _, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return nil, nil, fmt.Errorf("safedial: invalid listen address %q: %w", listenAddr, err)
	}
	cleanHost := strings.ToLower(strings.TrimSpace(host))
	if cleanHost != "localhost" {
		ip, parseErr := netip.ParseAddr(cleanHost)
		if parseErr != nil || !ip.IsLoopback() {
			return nil, nil, fmt.Errorf("safedial: egress proxy must bind strictly to loopback, got %q", listenAddr)
		}
	}

	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, nil, err
	}
	srv := &http.Server{
		Handler:           NewEgressProxy(opts...),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		_ = srv.Serve(ln)
	}()
	return srv, ln, nil
}

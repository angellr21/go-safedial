package main

import (
	"context"
	"fmt"
	"log"
	"os/signal"
	"syscall"
	"time"

	"github.com/angellr21/go-safedial"
)

func main() {
	// Bind strictly to loopback so headless Chromium / Playwright can use
	// --proxy-server=http://127.0.0.1:<port> without ever reaching localhost,
	// RFC1918 networks, or cloud metadata via 302 redirects or DNS rebinding.
	srv, ln, err := safedial.StartEgressProxy("127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}

	fmt.Printf("SSRF egress proxy listening on http://%s\n", ln.Addr().String())
	fmt.Printf("Pass to Chromium/Playwright: --proxy-server=http://%s\n", ln.Addr().String())

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	<-ctx.Done()

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdownCtx)
}

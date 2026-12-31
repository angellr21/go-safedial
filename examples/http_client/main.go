package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"time"

	"github.com/angellr21/go-safedial"
)

func main() {
	// Zero-TOCTOU HTTP client: resolves DNS once, blocks private/loopback/metadata/CGNAT/NAT64,
	// disables proxy env vars, and dials the validated IP directly on ports 80/443.
	client := safedial.NewHTTPClient(10 * time.Second)

	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://example.com", nil)
	if err != nil {
		log.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		log.Fatalf("blocked or failed: %v", err)
	}
	defer resp.Body.Close()

	fmt.Printf("Safe HTTP status: %d\n", resp.StatusCode)
}

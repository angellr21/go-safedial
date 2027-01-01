# go-safedial

[![Go Reference](https://pkg.go.dev/badge/github.com/angellr21/go-safedial.svg)](https://pkg.go.dev/github.com/angellr21/go-safedial)
[![CI](https://github.com/angellr21/go-safedial/actions/workflows/ci.yml/badge.svg)](https://github.com/angellr21/go-safedial/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Zero-dependency Go 1.24 SSRF-proof `DialContext` (IP-pinned, zero-TOCTOU DNS rebinding protection) and loopback `HTTP`/`HTTPS CONNECT` egress proxy** for AI agents, MCP servers, webhook dispatchers, and headless browsers (Playwright, Chromium, Lighthouse).

---

## Why `go-safedial`?

Most SSRF guards validate a URL *before* calling `http.Client.Do(req)`. That leaves two classic bypasses wide open:

1. **DNS Rebinding (TOCTOU):** The first DNS lookup returns a public IP (`93.184.216.34`), validation passes, and milliseconds later `http.Transport` resolves the domain a second time to `169.254.169.254` or `127.0.0.1`.
2. **Redirect & Browser Egress Bypasses:** A public URL responds with `302 Found → http://127.0.0.1:8091/admin` or loads subresources inside headless Chromium/Playwright.

`go-safedial` eliminates both at the transport layer using Go's `net/netip` standard library:

- **Single-lookup IP pinning:** Resolves DNS once, validates **every** returned IP (rejecting mixed public+private multi-A responses), and dials the validated IP directly.
- **Strict IP/host policy:** Blocks RFC1918, loopback (`127.0.0.0/8`, `::1`), IPv4-mapped IPv6 (`::ffff:127.0.0.1`), CGNAT (`100.64.0.0/10`), NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), cloud metadata (`169.254.169.254`, `metadata.google.internal`), link-local, multicast, documentation/benchmark blocks, single-label hosts, and internal suffixes (`.local`, `.internal`, `.lan`, `.home.arpa`).
- **Port & network allowlists:** Defaults strictly to TCP ports `80` and `443` (blocking SSH `22`, SMTP `25`, Redis `6379`, and UDP/QUIC) with `Proxy: nil` so `HTTP_PROXY` env vars cannot bypass checks.
- **Loopback HTTP/CONNECT Egress Proxy:** One-line `StartEgressProxy("127.0.0.1:0")` to isolate Playwright, Chromium, or external agent subprocesses while rejecting non-loopback bind addresses (`0.0.0.0`).

---

## Install

```bash
go get github.com/angellr21/go-safedial@latest
```

---

## Quickstart

### 1. Hardened HTTP Client (Webhooks, MCP Tools, Scrapers)

```go
package main

import (
	"fmt"
	"log"
	"time"

	"github.com/angellr21/go-safedial"
)

func main() {
	client := safedial.NewHTTPClient(10 * time.Second)
	resp, err := client.Get("https://example.com")
	if err != nil {
		log.Fatal(err)
	}
	defer resp.Body.Close()
	fmt.Println(resp.StatusCode)
}
```

### 2. Custom Dialer Options (Custom Ports or Test Stubs)

```go
dialer := safedial.New(
	safedial.WithAllowedPorts("80", "443", "8443"),
	safedial.WithMaxRedirects(3),
	safedial.WithDialTimeout(5*time.Second),
)

httpClient := dialer.Client(15 * time.Second)
```

To refuse extra ranges of your own (a corporate VPN, an internal partner
subnet) on top of the built-in non-public ranges, pass them as
`netip.Prefix` values: `safedial.WithBlockedCIDRs(netip.MustParsePrefix("93.184.216.0/24"))`.
The same option can be passed to `ValidateURL` and `ValidateURLWithLookup`.

### 3. Loopback Egress Proxy for Headless Browsers (Playwright / Chromium)

```go
srv, ln, err := safedial.StartEgressProxy("127.0.0.1:0")
if err != nil {
	log.Fatal(err)
}
defer srv.Close()

// Pass to Chromium / Playwright:
//   --proxy-server=http://<ln.Addr()>
//   --disable-quic
//   --force-webrtc-ip-handling-policy=disable_non_proxied_udp
```

See runnable examples in [`examples/http_client`](examples/http_client/main.go) and [`examples/browser_proxy`](examples/browser_proxy/main.go).

---

## Threat Model Coverage

| Vector | Behavior |
|---|---|
| Loopback (`127.0.0.1`, `::1`, `localhost`) | Blocked (`ErrBlockedHost` / HTTP `403` in proxy) |
| IPv4-mapped IPv6 (`::ffff:127.0.0.1`, `::ffff:10.0.0.1`) | Unmapped & blocked (`ErrBlockedHost`) |
| Cloud metadata (`169.254.169.254`, `metadata.google.internal`) | Blocked (`ErrBlockedHost`) |
| CGNAT (`100.64.0.0/10`) & NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`) | Blocked (`ErrBlockedHost`) |
| 6to4 (`2002::/16`) & Teredo (`2001::/32`) | Blocked (`ErrBlockedHost`) |
| Mixed public + private DNS A/AAAA response | Entire dial rejected (`ErrBlockedHost`) |
| Non-HTTP(S) schemes (`file://`, `gopher://`) & `user:pass@host` | Blocked (`ErrInvalidURL`) |
| Non-allowed ports (`:22`, `:25`, `:6379`) & `udp` | Blocked (`ErrBlockedHost`) |
| Accidental `0.0.0.0` proxy bind | Rejected by `StartEgressProxy` |
| Hop-by-hop headers & hung `CONNECT` tunnels | Stripped per RFC 9110 §7.6.1; 2m idle deadline + `CloseWrite` |

---

## Production Pedigree

Extracted from the production outbound web-probe and HMAC webhook dispatcher powering [ANGELLR21 Radar](https://angellr21.com/journal/angellr21-radar/).

## License

[MIT](LICENSE)

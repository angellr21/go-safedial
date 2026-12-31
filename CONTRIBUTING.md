# Contributing to `go-safedial`

Thank you for helping harden outbound network egress in Go!

## Guidelines
- Keep **zero external dependencies** (Go standard library only).
- Every behavioral change or edge-case IP range must include deterministic table-driven tests using `WithLookup` (never rely on live external DNS inside unit tests).
- Run both checks before opening a pull request:
  ```bash
  go vet ./...
  go test -race -v ./...
  go build ./examples/...
  ```

## Pull Request Process
1. Fork the repository and create a descriptive branch (`feat/...`, `fix/...`, `docs/...`).
2. Add tests covering the new behavior or bypass vector.
3. Open a pull request explaining the threat vector or use case addressed.
4. Collaborative PRs with `Co-authored-by:` trailers are always welcome.

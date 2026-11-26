# Contributing to authfy

Contributions are welcome! Please read before opening a pull request.

## Prerequisites

- **Go 1.27+** (see `go.mod`)
- **Docker** (recommended for tests, not necessary)

## Development Workflow

1. Fork the default branch and keep all pull requests focused on a single change.
2. Format files with `gofmt`:
   ```bash
   gofmt -s -w .
   ```
3. Run static analysis and race-enabled unit tests:
   ```bash
   go vet ./...
   go test -race -v ./...
   ```
4. If your change affects the ntfy protocol, CLI flags, or PAM flow, be sure to run the E2E suite:
   ```bash
   docker run -d --rm --name authfy-ntfy-e2e -p 127.0.0.1:2586:80 binwiederhier/ntfy:latest serve
   AUTHFY_E2E_URL=http://127.0.0.1:2586 go test -race -v -run TestE2E ./cmd/authfy
   docker stop authfy-ntfy-e2e
   ```

## Guidelines

- Keep `authfy` free of third-party dependencies.
- Preserve fail-closed behavior in authentication paths unless a better option is presented.
- Add unit tests for new functionality and bug fixes.
- Use RFC 2606 reserved domains (e.g., `ntfy.example.com`) and dummy credentials in tests and documentation. We do not want to leak our secrets.

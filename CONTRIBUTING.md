# Contributing to TiredVPN

## Reporting Issues

- Use [GitHub Issues](https://github.com/tiredvpn/tiredvpn/issues) for bugs and feature requests
- Include: OS, Go version, steps to reproduce, expected vs actual behavior
- For security issues, see [SECURITY.md](SECURITY.md)

## Development Setup

```bash
git clone https://github.com/tiredvpn/tiredvpn.git
cd tiredvpn
go build ./cmd/tiredvpn/
make test
```

Requires Go 1.26+.

## Pull Requests

1. Fork the repository
2. Create a feature branch (`git checkout -b feat/my-feature`)
3. Write tests for new functionality
4. Ensure `make test` passes
5. Run `gofmt -s -w .` before committing
6. Submit a PR with a clear description

## Checking a release

Before tagging, update `VERSION`, `client.Version`, `server.Version` and
`appVersion` in `deploy/helm/tiredvpn/Chart.yaml`. For a stable release, move
its notes from `Unreleased` to a dated `## [X.Y.Z]` section in `CHANGELOG.md`.
CI increments the chart's own `version` only after a stable release.

Run the release check with the intended tag (replace `v1.11.10` below).
Use the tag directly: reading it from `VERSION` would miss a stale version.

```bash
TIREDVPN_RELEASE_TAG=v1.11.10 go test -count=1 ./internal/buildinfo
```

## Code Style

- Follow standard Go conventions
- Use `gofmt` for formatting
- Keep functions focused and testable
- Write meaningful commit messages: `feat:`, `fix:`, `refactor:`, `test:`, `docs:`

## Code of Conduct

By participating, you agree to abide by our [Code of Conduct](CODE_OF_CONDUCT.md).

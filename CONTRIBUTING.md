# Contributing

Thanks for taking the time to improve rastor.

## Prerequisites

- Go 1.27 or newer.
- Optional: `gitleaks` (secrets), `govulncheck` (Go symbol reachability) and a
  PostgreSQL instance for the store/API tests.

## Development workflow

```bash
make test          # unit tests (integration tests skip without a database)
make race          # tests with the race detector
make cover         # coverage report
make vet           # go vet
make fmt           # gofmt -w .
make build         # binary in bin/ with the version injected
```

Integration tests (storage and HTTP API) run when `TEST_DATABASE_URL` is set:

```bash
TEST_DATABASE_URL=postgres://user:pass@localhost:5432/appsec_engine_test?sslmode=disable make test
```

The CI pipeline runs the full suite against a PostgreSQL service, with the race
detector and a coverage gate.

## Code conventions

- All code, comments, commit messages and documentation are in English.
- Each change keeps the package boundaries documented in `docs/ARCHITECTURE.md`.
- New scanners return findings through `internal/model`; they never write
  reports themselves.
- Findings must be deterministic: sort by a stable key and derive fingerprints
  from identity, never from timestamps or map iteration order.
- Scanners must be honest: a failed lookup fails the scan instead of reporting
  "no findings"; unknown reachability is `null`, not `false`.

## Tests

- Every package with logic has unit tests; prefer table-driven tests.
- Add a fixture or fuzz seed when touching a parser.
- Run `go test -race ./...` before opening a pull request.

## Commit style

Commits use the stage prefix that matches the change, for example:

```
Stage 12: JS/TS symbol-level reachability with a curated dataset

- bullet points describing behavior
```

Keep the message focused on what changed and why; the repository history is
part of the documentation.

## Data contributions

The JS/TS symbol dataset lives in `internal/vulnsymbols/data.json`. New entries
must name the advisory, the affected package and the exported symbols (leave
`symbols` empty only when the vulnerability affects every use of the package).
Include the advisory source in `source`.

## License and trademark

The engine is MIT licensed. By submitting a pull request you agree that your
contribution is licensed under the MIT License; there is no separate CLA.

The MIT License does not grant rights to the Rastor name or logo. Read
[TRADEMARK.md](TRADEMARK.md) before using the name in a product, package or
domain.

This repository is the open engine, not the hosted control plane. Accounts,
organizations, billing, queues, sandbox orchestration, dashboards and enterprise
policy packs belong to the commercial product. See
[docs/OPEN-CORE.md](docs/OPEN-CORE.md) for the boundary. If a change only makes
sense for the hosted service, it probably belongs outside this repository.

## Reporting security issues

See `SECURITY.md`. Do not report vulnerabilities in a public issue.

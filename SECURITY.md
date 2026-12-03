# Security policy

## Reporting a vulnerability

Do not open a public issue for security problems. Send a private report to the
maintainers (replace this address before publishing the project):

    security@appsecuy.example

Include the version (`appsec-engine version`), the platform, a minimal
reproduction and the impact you expect. You will receive an acknowledgement as
soon as possible; this is a best-effort process run by the maintainers.

## Scope

The engine analyzes untrusted repositories. The following are in scope:

- Code execution, path traversal or denial of service while parsing manifests,
  source files, lockfiles, advisories or API payloads.
- Leakage of secret material: findings, reports, logs and caches must never
  contain the matched secret value (only rule, file and line).
- Persistence flaws: SQL injection, authorization bypass or cross-target data
  exposure in the HTTP API.
- Supply-chain issues in the engine's own dependencies.

## What the engine never does

- It does not upload source code. Only package coordinates (ecosystem, name,
  version) and CVE identifiers are sent to OSV, FIRST and CISA.
- It does not store secret values. Gitleaks findings are structurally redacted.
- It does not execute scanned code. `govulncheck` performs static analysis and
  may download Go modules, which is documented behavior.

## Supported versions

The `main` branch and the latest release receive fixes. The project is in the
0.x series, so the API and the JSON schema may change between minor releases.

## Dependencies

The engine keeps a deliberately small dependency surface. Release artifacts are
built from source in CI with `CGO_ENABLED=0`; checksums are published with every
release.

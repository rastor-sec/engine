# CI integration

The engine is designed to be a gate: it exits with status 1 when a policy
blocks the scan, so a CI step fails without extra glue.

## GitHub Action

```yaml
name: AppSec
on: pull_request

permissions:
  contents: read
  security-events: write   # required for SARIF upload

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - uses: rastor-sec/engine@v0.8.0
        with:
          path: .
          policy: .rastor.yml
          sarif-file: appsec-results.sarif
          upload-sarif: 'true'
```

Inputs:

| Input | Default | Description |
|---|---|---|
| `path` | `.` | Repository path to scan |
| `policy` | - | Policy file; the step fails when the gate fails |
| `baseline` | - | Previous JSON report; only new findings can fail the gate |
| `sarif-file` | `appsec-results.sarif` | SARIF output path |
| `upload-sarif` | `true` | Upload results to GitHub code scanning |
| `version` | `latest` | Release tag to install |
| `exclude` | - | Comma-separated relative path prefixes to skip |
| `install-tools` | `true` | Install pinned Gitleaks and govulncheck |
| `gitleaks-version` | `v8.30.1` | Gitleaks version to install |
| `govulncheck-version` | `v1.10.0` | govulncheck version to install |

The Action installs Rastor and, by default, pinned Gitleaks and govulncheck
through `go install` with Go 1.27; the Go checksum database verifies the
modules. Set `install-tools: 'false'` for an SCA-only job. The SARIF upload runs
with `if: always()`, so code scanning still receives results when the policy gate
fails.

## Pull request mode with a baseline

Store a report on the main branch, then gate only on findings introduced by the
pull request:

```yaml
# On main: publish a baseline report.
- run: rastor scan --path . --format json --out appsec-baseline.json
- uses: actions/upload-artifact@v4
  with:
    name: appsec-baseline
    path: appsec-baseline.json

# On pull_request: download the baseline and gate only on new findings.
- uses: actions/download-artifact@v4
  with:
    name: appsec-baseline
- uses: rastor-sec/engine@v0.8.0
  with:
    path: .
    policy: .rastor.yml
    baseline: appsec-baseline.json
```

Findings are matched by fingerprint, so refactors and line shifts do not create
noise. The JSON report includes a `diff` section with `new`, `resolved` and
`persistent` fingerprints.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Scan completed; the policy passed (or no policy was used) |
| 1 | Scan failed (network, parser, tool error) or the policy gate failed |

CI summary lines are printed on stderr: dependencies, findings by severity,
diff counters and the policy outcome.

## Suppressions

Accepted risks are declared in the policy with a mandatory reason and an
optional expiry date. An expired suppression stops hiding the finding:

```yaml
version: 1
fail_on: [critical]
fail_on_reachable: [high]
reachable_evidence: module     # symbol, module (default) or import
ignore:
  - fingerprint: "210491f4..."   # from the findings output
    reason: "Accepted risk, tracked in JIRA-123"
    expires_at: "2027-01-31"
```

## Optional tools in CI

- `gitleaks`: install it (for example with `gitleaks/gitleaks-action`) and set
  `GITLEAKS_PATH`; otherwise the scan reports an explicit warning.
- `govulncheck`: install it with `go install golang.org/x/vuln/cmd/govulncheck@latest`;
  the engine runs it automatically on Go modules.
- PostgreSQL: only needed for `rastor serve`, not for CLI scans.

## Docker

The image ships only the engine binary. Mount the repository and, optionally, a
Gitleaks binary:

```bash
docker run --rm \
  -v "$PWD:/src:ro" \
  -v "$PWD/out:/out" \
  ghcr.io/rastor-sec/engine:latest \
  scan --path /src --format json --out /out/report.json
```

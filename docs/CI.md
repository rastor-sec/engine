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
      - uses: actions/checkout@v5

      - uses: rastor-sec/engine@v0.10.0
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
- uses: rastor-sec/engine@v0.10.0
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
| 0 | Scan completed with complete inventory coverage; the policy passed (or no policy was used) |
| 1 | The policy gate blocked the scan |
| 2 | Invalid CLI usage (unknown command, bad flag, unsupported format) |
| 3 | Inventory coverage is incomplete and `--allow-incomplete` was not passed |
| 4 | Runtime failure: OSV/network, parser, external tool, I/O or storage error |

Incomplete coverage takes precedence over a policy failure: if the inventory is
incomplete and the gate also fails, the process exits 3 because the finding set
itself is not trustworthy. `--allow-incomplete` turns 3 into 0, but a policy
failure still exits 1.

An incomplete inventory — no manifests, an unparseable lockfile, a skipped file
or unresolved declared versions — fails the run even when there are zero
findings. The artifact is still written and `coverage.reasons` explains what was
missing. Negative reachability conclusions are downgraded to `unknown` when
source coverage is incomplete; that condition is reported in
`coverage.reachability_reasons` but does not change the exit code by itself.

CI summary lines are printed on stderr: dependencies, findings by severity,
coverage, diff counters and the policy outcome.

## Report contract

Every report produced with `--format json` starts with two version fields:

```json
{
  "schema_version": 1,
  "engine_version": "0.10.0",
  "inventory": { "coverage": { "complete": true, "inventory_complete": true } },
  "findings": []
}
```

- `schema_version` identifies the JSON contract. Additive fields do not bump it;
  removing a field or changing its meaning does. Consumers must ignore unknown
  fields and reject a schema newer than they support (the CLI already does this
  for `--baseline` and `--compare`).
- `engine_version` identifies the binary that produced the report. It is the
  injected release version, the module version for `go install`, or `dev` for a
  local build. Persist it with the scan so support can reproduce behavior.

The API stores both fields and returns them in scan summaries. The persisted
scan keeps the full finding payload, coverage, dependency scopes and SBOM edges;
`engine_version` and `schema_version` are part of the scan record.

## Consuming a scan from a service

Exit code 0 and HTTP 201/200 are not, by themselves, proof of a clean scan.
Always inspect the coverage block:

1. Treat `coverage.inventory_complete == false` as **incomplete**, not clean.
2. Render `coverage.reasons` and `coverage.reachability_reasons` to the user.
3. Do not suppress findings based on a negative reachability state when
   `coverage.reachability_complete` is false; the engine has already downgraded
   those conclusions to `unknown`.
4. Pass `--allow-incomplete` only when the caller explicitly accepts a partial
   scan, and keep the incomplete badge in the product.
5. Persist `schema_version`, `engine_version` and the complete report.

`POST /v1/scans` returns `complete`, `coverage`, `schema_version` and
`engine_version` next to `stats`, so a control plane does not need to parse the
artifact. The API is single-tenant by design; see [SAAS.md](SAAS.md) before
exposing it to customers.

## Shared OSV cache

`OSV_CACHE_DIR` points the OSV lookup cache at a directory that can be shared by
workers; when unset it defaults to `<RASTOR_WORK_DIR>/osv-cache`. Cached data is
public OSV output keyed by PURL, never customer source or findings. Entries are
written atomically and expire according to `OSV_CACHE_TTL`; a corrupt or
unreadable entry is a cache miss, not a false clean result.

A shared cache is an optimization, not a trust boundary. If workers run for
different tenants, mount the cache read-only or let a trusted refresher own the
writes: a tenant that can write arbitrary empty entries could hide findings.
The engine ignores write failures, so a read-only mount works without
configuration changes.

## Sandboxing external tools

`gitleaks` and `govulncheck` are external binaries. In a hosted environment they
must run inside the same ephemeral sandbox as the scan, with no customer
credentials and restricted network access. `govulncheck` may download Go modules
and `gitleaks` reads the checked-out tree; neither is a multi-tenant boundary.
See [SAAS.md](SAAS.md) for a deployment checklist. `--no-secrets` and
`--no-govulncheck` disable the optional tools when a sandbox cannot support
them.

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

This command is a convenience for a trusted local checkout, not a multi-tenant
sandbox. For untrusted repositories apply the isolation and egress rules in
[SAAS.md](SAAS.md).

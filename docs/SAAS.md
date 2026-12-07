# Running Rastor as a hosted service

Rastor the engine and Rastor the SaaS are different products. The engine is a
single-tenant analysis worker; the SaaS is the control plane around it. This
document describes the boundary and the minimum isolation a hosted deployment
needs before it can scan repositories it does not own.

The engine does not implement accounts, organizations, RBAC, billing, queues or
tenant isolation. That is deliberate: keeping those concerns out of the MIT
engine keeps the scanning contract small and auditable. See
[OPEN-CORE.md](OPEN-CORE.md) for the product boundary.

## Do not expose `rastor serve` to customers

The HTTP API is an internal service:

- it authenticates every `/v1` route with one shared bearer token;
- it has no organization or tenant concept;
- any caller with the token can read any scan by ID;
- scans are synchronous and can run for up to 15 minutes;
- the scan input is a server-side path inside `RASTOR_SCAN_ROOT`.

That is acceptable behind a control plane that already authenticated the user
and selected the repository. It is not a public multi-tenant API. If the engine
must be reachable directly, run one instance per tenant or put a real
authorization layer in front of it.

## Recommended architecture

```
control plane (accounts, repos, policy, UI)
        │
        ▼
job queue ──► sandbox worker (one scan, one tenant, one commit)
                    │
                    ├─ clone / checkout read-only
                    ├─ rastor scan --format json --allow-incomplete
                    ├─ persist report.json
                    └─ destroy the sandbox
        │
        ▼
report store (tenant-scoped) ──► dashboard, PR checks, exports
```

The worker is stateless and single-tenant. It should not know that a SaaS
exists; it receives a repository reference and returns an artifact.

### Worker sequence

1. Clone the repository at a pinned commit into an ephemeral workspace. Do not
   mount the control plane's filesystem or Docker socket.
2. Run the engine with an explicit exclusion list and resource limits:

   ```bash
   rastor scan \
     --path /src \
     --format json \
     --out /out/report.json \
     --allow-incomplete \
     --exclude .git,vendor,node_modules
   ```

   `--allow-incomplete` lets the worker persist an honest partial report even
   when coverage is incomplete. The control plane decides whether that report
   may be shown as a completed scan; it must never turn it into "clean".
   Without the flag, an incomplete inventory exits 3 and no report consumer can
   mistake it for success.
3. Read `schema_version`, `engine_version`, `inventory.coverage` and
   `findings` from the JSON.
4. Store the artifact under the tenant and project, then destroy the workspace.

For a PR gate, the worker can omit `--allow-incomplete` and map exit code 3 to
an "incomplete scan" check. For a background inventory, use
`--allow-incomplete` and keep the incomplete badge in the UI.

## Isolation requirements

Treat every repository as hostile. The engine parses files and runs optional
external tools; it is not a sandbox.

- One container or microVM per scan, with a fresh filesystem.
- Run as a non-root user, read-only root filesystem, and no host mounts except
  the repository (read-only) and the output directory.
- Drop all Linux capabilities, set `no-new-privileges`, and apply a seccomp and
  AppArmor profile.
- Limit CPU, memory, process count, open files and wall-clock time. The engine's
  `SCAN_TIMEOUT`, `TOOL_TIMEOUT`, `MAX_FILE_BYTES` and `MAX_SOURCE_FILES` are
  application limits, not a substitute for cgroup limits.
- Deny access to the cloud metadata endpoint (`169.254.169.254`), the Docker
  socket, the control plane network and other tenants' volumes.
- No customer credentials in the sandbox. The engine never needs them.
- Destroy the sandbox after the artifact is copied out. Do not reuse a
  workspace between tenants.

### Network egress

The engine talks to OSV, FIRST EPSS and the CISA KEV feed. If `govulncheck` is
enabled, it may download Go modules from the Go module proxy; if `gitleaks` is
enabled, it only reads the local tree.

Use an egress proxy with an allowlist and log denied destinations. When a
sandbox cannot reach the network, run with `--no-govulncheck` and rely on the
shared OSV cache plus a trusted refresher. `--no-secrets` disables Gitleaks.

## Shared OSV cache

`OSV_CACHE_DIR` may point at a shared volume because it stores only public OSV
responses keyed by PURL. `OSV_CACHE_TTL` controls freshness. Writes are atomic,
and a missing, corrupt or read-only cache degrades to a network lookup.

Do not mount that volume writable inside a tenant sandbox. A tenant that can
write arbitrary empty entries could hide findings for another tenant. Let a
trusted refresher own the cache, mount it read-only in workers, or give each
tenant its own cache namespace.

## Coverage is a product state

Every native JSON report has `inventory.coverage`:

```json
{
  "complete": false,
  "inventory_complete": false,
  "reachability_complete": true,
  "manifests_discovered": 1,
  "manifests_failed": 0,
  "reasons": ["requirements.txt: 3 requirements have no pinned version"]
}
```

The product must model at least three states:

| State | Condition | UI treatment |
|---|---|---|
| Complete | `coverage.inventory_complete` and `coverage.reachability_complete` | Findings and "no findings" are trustworthy |
| Inventory incomplete | `coverage.inventory_complete == false` | "Partial scan"; show every reason |
| Analysis incomplete | inventory complete, `coverage.reachability_complete == false` | Findings are valid; negative reachability is `unknown` |

A scan with zero findings and an incomplete inventory is **not clean**. Do not
use green, "passed", "0 vulnerabilities" or a check mark for it.

## Versioning and rollout

- Pin an engine version per environment. Store `engine_version` and
  `schema_version` with every scan.
- `schema_version` is additive-stable: new fields may appear, but a consumer
  must reject a schema newer than it supports. The CLI refuses a newer schema
  for `--baseline` and `--compare`.
- Run a canary scan after an engine upgrade and compare coverage and finding
  counts before rolling out.
- Keep old engine binaries available long enough to reproduce support cases.

## Operations checklist

Before the first paying pilot:

- [ ] Organizations, users, roles and per-tenant API keys live in the control
      plane, not in the engine.
- [ ] Every scan runs in an ephemeral, network-restricted sandbox.
- [ ] The queue has retries, cancellation, concurrency limits and dead-letter
      handling.
- [ ] The UI distinguishes complete, inventory-incomplete and
      reachability-incomplete scans.
- [ ] The engine version and report schema are pinned and persisted.
- [ ] The shared OSV cache is read-only for workers and has a TTL.
- [ ] Egress is allowlisted and logged.
- [ ] Reports, logs and workspaces have a retention policy; secret values never
      enter logs.
- [ ] There is a support runbook for OSV failures, coverage gaps and disputed
      findings.
- [ ] There are terms, a privacy policy, a DPA and a security contact.
- [ ] Two or three design partners have run it on real repositories.

## What not to promise yet

- Self-serve signup with arbitrary repositories.
- Enterprise SSO, SOC 2 and a contractual SLA.
- "Complete coverage" of every ecosystem.
- A clean bill of health for an audit.
- Automatic fixes or pull requests.
- Multi-tenant isolation inside the engine's own API.

The defensible product is narrower: reachability and explainable prioritization
for teams whose stack the engine actually covers, delivered with honest
coverage.

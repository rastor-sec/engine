# Open core and product boundary

Rastor uses an **open-core** model:

- the engine is MIT licensed and useful on its own;
- the hosted product, the control plane and the commercial operation are
  separate;
- the Rastor name and logo are not granted by the MIT license (see
  [TRADEMARK.md](../TRADEMARK.md)).

This is a product decision, not a legal document. It exists so contributors and
customers know what is open, what is not, and where new code belongs.

## What is open source

The MIT license covers the engine in this repository, including:

- manifest discovery and lockfile parsing;
- OSV matching, CVSS scoring, EPSS and KEV enrichment;
- reachability analysis and the curated npm symbol dataset currently published;
- secrets scanning integration;
- policy evaluation, baselines and diffs;
- JSON, SARIF and CycloneDX writers;
- the CLI, the single-tenant HTTP API, the PostgreSQL store and migrations;
- tests, fixtures, fuzzing and documentation.

You can read it, modify it, self-host it, embed it in a commercial service and
redistribute it under the MIT terms. You must keep the copyright and permission
notice.

## What is not in the engine

The following belongs to the hosted product and should not be added to this
repository:

- organizations, users, roles, invitations, SSO and per-tenant API keys;
- billing, plans, quotas, usage metering and trials;
- the job queue, worker orchestration, retries and concurrency limits;
- sandbox provisioning, network policy and per-tenant isolation;
- the dashboard, triage workflow, assignment, comments and suppression UI;
- GitHub App installation, webhooks and PR check runs;
- enterprise policy packs, custom datasets and premium support;
- SLAs, status pages, backups, incident response and compliance evidence.

The engine can run behind all of those. It should not know they exist.

## Principles

1. **The engine must remain useful alone.** No artificial limit, disabled
   scanner or missing export exists only to force an upgrade. A developer with a
   laptop and a repository gets the real analysis.
2. **The boundary is tenancy, not quality.** The SaaS adds accounts, isolation,
   workflow and operations. It does not get a better parser for the same
   ecosystem.
3. **Security fixes stay open.** A vulnerability in the engine is fixed in the
   MIT code and released publicly.
4. **The contract is documented.** `schema_version`, exit codes, coverage
   semantics and the JSON fields are part of the public integration surface.
5. **Data has provenance.** Curated advisories name their source and review
   confidence. Assisted entries never suppress a finding. See
   [DATASET.md](DATASET.md).
6. **No retroactive relicensing.** Code published under MIT remains available
   under MIT. A future component may choose a different license, but that does
   not revoke the rights already granted.

## Contributions

By submitting a pull request you agree that your contribution is licensed under
the MIT License, like the rest of the engine. There is no separate CLA.

Do not contribute code you cannot license, customer data, secrets or material
from a proprietary control plane. If a change only makes sense for the hosted
product, it probably belongs outside this repository. See
[CONTRIBUTING.md](../CONTRIBUTING.md).

## Can I host Rastor?

Yes. The MIT license permits offering the engine as a service, including a
commercial one. If you do:

- keep the MIT copyright and permission notice;
- do not use the Rastor name or logo in a way that suggests endorsement or that
  your fork is the official Rastor service;
- do not imply that the Rastor maintainers provide support, warranties or an
  SLA for your deployment;
- comply with the licenses of the engine's dependencies and with applicable
  law.

The maintainers' advantage is the product, the brand, the operation and the
support — not a license restriction on the engine.

## Trademark

The MIT license grants copyright and patent permissions; it does not grant
trademark rights. Forks must use a different name and remove the Rastor logo.
Truthful references such as "built on the Rastor engine" are allowed. Read
[TRADEMARK.md](../TRADEMARK.md) before using the name in a product, domain or
conference talk.

## Commercial features

Features that need a commercial license should live in a separate repository or
module with an explicit license. Examples: a control plane, an enterprise
policy pack, a proprietary dataset, a dashboard or a billing integration. They
may import the public engine; the public engine must not import them.

## Questions

Open an issue for a boundary question before writing a large change. It is
cheaper to decide where a feature belongs than to move it later.

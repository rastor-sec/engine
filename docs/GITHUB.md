# Repository copy for GitHub

Ready-to-paste assets for the `rastor-sec/engine` repository.

## About (description)

Recommended (About field, under 350 characters):

> Supply-chain security engine with symbol-level reachability for Go and JS/TS,
> OSV + real CVSS v3.1, EPSS/KEV prioritization, secrets, CycloneDX SBOM, SARIF
> and CI policy gates. CLI, GitHub Action and HTTP API.

Shorter alternative:

> Find the dependencies that actually put you at risk: OSV + CVSS,
> symbol-level reachability (Go, JS/TS), EPSS/KEV and CI gates.

One-liner for talks and social bios:

> Rastor — the safe path through your supply chain.

## Website

Use the documentation site or the repository pages:

    https://rastor-sec.dev

If the domain is not registered yet, leave the field empty; do not point it to a
placeholder.

## Topics

    appsec
    supply-chain-security
    software-composition-analysis
    vulnerability-scanner
    reachability-analysis
    sbom
    cyclonedx
    sarif
    osv
    cvss
    epss
    cisa-kev
    gitleaks
    govulncheck
    devsecops
    security-tools
    go
    javascript
    typescript
    github-action

## Social preview

Upload `docs/assets/social-preview.png` (1280x640) in **Settings → General →
Social preview**. Suggested alt text:

> Rastor — the safe path through your supply chain. Supply-chain analysis with
> symbol-level reachability, EPSS/KEV prioritization and CI policy gates.

## Organization avatar

Upload `docs/assets/logo.png` (310x310) as the `rastor-sec` organization avatar.
GitHub crops avatars to a circle; the mark is centered and safe.

The canonical brand files live in the landing repository under
`rastro-sec/rastro-sec.github.io/assets`. Copy `logo.svg`, `logo.png` and
`social-preview.png` here when the brand changes; the old generator was removed
so it cannot overwrite the new mark.

## Repository settings checklist

- [ ] Create the `rastor-sec` organization and the `engine` repository.
- [ ] Set the About description and the 20 topics above.
- [ ] Upload the social preview image.
- [ ] Enable Discussions and Issues.
- [ ] Publish the security policy (`SECURITY.md`) and the contributing guide.
- [ ] Protect `main`: require the CI workflow, no force pushes.
- [ ] Enable Dependabot alerts and security updates.
- [ ] Publish the `v0.10.0` release using the text in
      `docs/release-notes/v0.10.0.md`.
- [ ] Verify the release assets (six archives plus `checksums.txt`) and the
      `ghcr.io/rastor-sec/engine` image.
- [ ] Optionally list the action in the GitHub Marketplace (the manifest already
      declares name, description and branding).

## Release title

    v0.10.0 — versioned reports, honest coverage and hosted hardening

## Repository name

`engine` keeps the URL short (`rastor-sec/engine`) while the product name is
Rastor. The binary, Docker image and Action are `rastor`.

## If the organization name changes

Replace `rastor-sec` with the chosen handle in:

- `go.mod` (module path) and every Go import;
- `README.md`, `docs/*`, `action.yml`, `.github/workflows/*`;
- `CHANGELOG.md` release links.

`make test` and the self-scan (`rastor scan --path . --policy .rastor.yml`)
verify the change.

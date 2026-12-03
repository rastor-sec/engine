// Package model defines the engine's domain types.
//
// The package is intentionally dependency-free: it contains no I/O and no
// imports from other engine packages, which makes it safe to use from the CLI,
// the future HTTP API, and tests alike.
package model

import "time"

// Ecosystem identifies the package ecosystem a dependency belongs to.
type Ecosystem string

const (
	EcosystemNPM  Ecosystem = "npm"
	EcosystemGo   Ecosystem = "Go"
	EcosystemPyPI Ecosystem = "PyPI"
)

// Dependency is a resolved package of the analyzed project.
type Dependency struct {
	Ecosystem Ecosystem `json:"ecosystem"`
	Name      string    `json:"name"`
	Version   string    `json:"version"`
	// Direct is true when the dependency is declared by the project itself.
	Direct bool `json:"direct"`
	// FilePath is the manifest the dependency was extracted from, relative to
	// the scanned root.
	FilePath string `json:"file_path"`
	// PURL is the package URL (pkg:ecosystem/name@version) used as the stable
	// supply-chain identifier.
	PURL string `json:"purl"`
}

// PackageRef identifies the package a finding refers to.
type PackageRef struct {
	Ecosystem Ecosystem `json:"ecosystem"`
	Name      string    `json:"name"`
	Version   string    `json:"version"`
	PURL      string    `json:"purl"`
}

// Source identifies the scanner that produced a finding.
type Source string

const (
	// SourceSCA is the software composition analysis scanner (OSV-based).
	SourceSCA Source = "sca"
	// SourceSecrets is the secret scanning scanner (Gitleaks-based).
	SourceSecrets Source = "secrets"
)

// FindingType classifies a finding.
type FindingType string

const (
	TypeVulnerableDependency FindingType = "vulnerable_dependency"
	TypeExposedSecret        FindingType = "exposed_secret"
)

// Finding is a normalized security finding.
//
// Every finding carries its provenance (scanner and tool version), a stable
// fingerprint for deduplication across scans, and redacted evidence. Secret
// values never enter the model.
type Finding struct {
	// Fingerprint is a stable, deterministic identifier of the finding's
	// identity (vulnerability + package, or rule + file).
	Fingerprint string      `json:"fingerprint"`
	Source      Source      `json:"source"`
	Type        FindingType `json:"type"`
	Title       string      `json:"title"`
	Description string      `json:"description"`
	Severity    Severity    `json:"severity"`
	// Priority is a 0-100 score combining severity, reachability and exposure.
	Priority int `json:"priority"`
	// ExternalRefs are external identifiers (CVE, GHSA, rule IDs).
	ExternalRefs []string `json:"external_refs,omitempty"`
	// CVSSScore is the computed CVSS base score, when a vector is available.
	CVSSScore *float64 `json:"cvss_score,omitempty"`
	// CVSSVector is the original CVSS v3.1 vector.
	CVSSVector string `json:"cvss_vector,omitempty"`
	// FixVersion is the first fixed version, when known.
	FixVersion string `json:"fix_version,omitempty"`
	// ToolVersion is the version of the scanner/tool that produced the finding.
	ToolVersion string `json:"tool_version,omitempty"`
	// Package is set for SCA findings.
	Package *PackageRef `json:"package,omitempty"`
	// Reachable reports whether the vulnerable code is imported by the
	// project: true/false, nil when unknown.
	Reachable *bool `json:"reachable,omitempty"`
	// EPSS is the exploit prediction score (0-1) for the finding's CVE.
	EPSS *float64 `json:"epss,omitempty"`
	// KEV reports whether the CVE is listed in the CISA Known Exploited
	// Vulnerabilities catalog.
	KEV bool `json:"kev,omitempty"`
	// Evidence is redacted, reproducible context (file, line, rule).
	Evidence map[string]any `json:"evidence,omitempty"`
}

// Inventory is the result of a repository inventory scan.
type Inventory struct {
	Path         string       `json:"path"`
	GeneratedAt  time.Time    `json:"generated_at"`
	Manifests    []string     `json:"manifests"`
	Dependencies []Dependency `json:"dependencies"`
	// Edges are dependency-to-dependency links (dependent -> dependency) by
	// PURL, reconstructed from lockfiles when the format exposes them.
	Edges []DependencyEdge `json:"edges,omitempty"`
}

// DependencyEdge links a dependent package to one of its dependencies.
type DependencyEdge struct {
	From string `json:"from"`
	To   string `json:"to"`
}

// EcosystemCount returns the number of dependencies per ecosystem.
func (inv Inventory) EcosystemCount() map[Ecosystem]int {
	counts := make(map[Ecosystem]int, len(inv.Dependencies))
	for _, d := range inv.Dependencies {
		counts[d.Ecosystem]++
	}
	return counts
}

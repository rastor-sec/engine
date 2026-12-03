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

// ReachabilityEvidence describes how strongly a vulnerable dependency is
// reachable from the project's code. It is stronger than a boolean: `symbol`
// means the affected function is used, `module` means the package is imported
// and the advisory affects the whole module, `import` means only the import was
// observed, and the negative values record why no reachability was found.
type ReachabilityEvidence string

const (
	// ReachabilityUnknown means no source analysis covered this finding.
	ReachabilityUnknown ReachabilityEvidence = "unknown"
	// ReachabilityNotImported means the package is inventoried but never
	// imported by the inspected sources.
	ReachabilityNotImported ReachabilityEvidence = "not_imported"
	// ReachabilityNotUsed means the package is imported but the curated
	// advisory's affected symbols are not used.
	ReachabilityNotUsed ReachabilityEvidence = "not_used"
	// ReachabilityImport means the package is imported, without symbol
	// evidence for this advisory.
	ReachabilityImport ReachabilityEvidence = "import"
	// ReachabilityModule means the advisory affects the whole package and the
	// package is imported (or govulncheck returned a module-level hit).
	ReachabilityModule ReachabilityEvidence = "module"
	// ReachabilitySymbol means the affected symbol is used (or govulncheck
	// confirmed the call path).
	ReachabilitySymbol ReachabilityEvidence = "symbol"
)

// Rank orders the evidence from weakest to strongest. Negative values rank
// below unknown-positive levels and are never positive evidence.
func (r ReachabilityEvidence) Rank() int {
	switch r {
	case ReachabilitySymbol:
		return 4
	case ReachabilityModule:
		return 3
	case ReachabilityImport:
		return 2
	case ReachabilityNotUsed, ReachabilityNotImported:
		return 1
	default:
		return 0
	}
}

// Positive reports whether the evidence says the vulnerable code may run.
func (r ReachabilityEvidence) Positive() bool {
	return r == ReachabilityImport || r == ReachabilityModule || r == ReachabilitySymbol
}

// Satisfies reports whether the evidence meets a policy's minimum level
// (symbol, module or import). Negative and unknown levels never satisfy it.
func (r ReachabilityEvidence) Satisfies(min ReachabilityEvidence) bool {
	if min == "" {
		min = ReachabilityModule
	}
	return r.Positive() && r.Rank() >= min.Rank()
}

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
	// Reachability is the evidence level behind Reachable: symbol, module,
	// import, not_used, not_imported or unknown.
	Reachability ReachabilityEvidence `json:"reachability,omitempty"`
	// Reachable reports whether the vulnerable code is imported by the
	// project: true/false, nil when unknown. Reachability carries the level.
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

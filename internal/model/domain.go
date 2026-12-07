// Package model defines the engine's domain types.
//
// The package is intentionally dependency-free: it contains no I/O and no
// imports from other engine packages, which makes it safe to use from the CLI,
// the future HTTP API, and tests alike.
package model

import (
	"strings"
	"time"
)

// Ecosystem identifies the package ecosystem a dependency belongs to.
type Ecosystem string

const (
	EcosystemNPM  Ecosystem = "npm"
	EcosystemGo   Ecosystem = "Go"
	EcosystemPyPI Ecosystem = "PyPI"
)

// DependencyScope classifies why a dependency is installed. The zero value is
// unknown: lockfiles do not always distinguish production from development for
// transitive packages.
type DependencyScope string

const (
	ScopeUnknown     DependencyScope = "unknown"
	ScopeProduction  DependencyScope = "production"
	ScopeDevelopment DependencyScope = "development"
)

// IsDev reports whether the dependency is known to be development-only.
func (s DependencyScope) IsDev() bool { return s == ScopeDevelopment }

// IsProduction reports whether the dependency is known to ship at runtime.
func (s DependencyScope) IsProduction() bool { return s == ScopeProduction }

// MergeScope combines two classifications. Production wins over development,
// and a known scope wins over unknown. Two empty values stay empty so JSON
// reports do not claim knowledge that was never established.
func MergeScope(a, b DependencyScope) DependencyScope {
	if a == ScopeProduction || b == ScopeProduction {
		return ScopeProduction
	}
	if a == ScopeDevelopment || b == ScopeDevelopment {
		return ScopeDevelopment
	}
	if a == "" {
		return b
	}
	if b == "" {
		return a
	}
	return ScopeUnknown
}

// Dependency is a resolved package of the analyzed project.
type Dependency struct {
	Ecosystem Ecosystem `json:"ecosystem"`
	Name      string    `json:"name"`
	Version   string    `json:"version"`
	// Direct is true when the dependency is declared by the project itself.
	Direct bool `json:"direct"`
	// Scope is production, development or unknown. Development dependencies are
	// down-weighted but never hidden.
	Scope DependencyScope `json:"scope,omitempty"`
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

// ReachabilityState is the human-facing conclusion of reachability analysis.
// It is deliberately coarser than ReachabilityEvidence: an import or a module
// match is only probable evidence, while a confirmed call path or a
// human-curated symbol match is confirmed.
type ReachabilityState string

const (
	// ReachabilityConfirmed means a call path or a human-curated symbol match
	// proves the vulnerable code can execute.
	ReachabilityConfirmed ReachabilityState = "confirmed"
	// ReachabilityProbable means the package is imported or the advisory is
	// module-wide, but no symbol-level call proof exists.
	ReachabilityProbable ReachabilityState = "probable"
	// ReachabilityNotReachable means complete coverage found no import or no
	// use of the affected symbol.
	ReachabilityNotReachable ReachabilityState = "not_reachable"
	// ReachabilityUnknownState means the evidence is missing or the analysis
	// coverage was incomplete.
	ReachabilityUnknownState ReachabilityState = "unknown"
)

// Confidence is the strength of a reachability conclusion.
type Confidence string

const (
	ConfidenceHigh   Confidence = "high"
	ConfidenceMedium Confidence = "medium"
	ConfidenceLow    Confidence = "low"
)

// PriorityFactor is one explainable input to a finding's priority score.
type PriorityFactor struct {
	// Factor is a stable machine-readable name (severity, direct_dependency,
	// dev_dependency, reachability, fix_available, kev, epss).
	Factor string `json:"factor"`
	// Impact is the human-readable effect ("+10%", "floor 95", "0%").
	Impact string `json:"impact"`
	// Detail explains why the factor applied.
	Detail string `json:"detail,omitempty"`
}

// PriorityExplanation renders factors as a short human sentence.
func PriorityExplanation(factors []PriorityFactor) string {
	parts := make([]string, 0, len(factors))
	for _, factor := range factors {
		part := factor.Factor + " " + factor.Impact
		if factor.Detail != "" {
			part += " (" + factor.Detail + ")"
		}
		parts = append(parts, part)
	}
	return strings.Join(parts, "; ")
}

// Coverage records how much of the repository was actually analyzed. A report
// with incomplete coverage must never be presented as "clean": the absence of
// findings may simply mean the vulnerable manifest was not parsed.
type Coverage struct {
	// Complete is true only when both inventory and reachability coverage are
	// complete.
	Complete bool `json:"complete"`
	// InventoryComplete is false when manifests were missing, failed to parse
	// or could not be fully inventoried.
	InventoryComplete bool `json:"inventory_complete"`
	// ReachabilityComplete is false when no source was inspected or a file
	// limit was reached.
	ReachabilityComplete bool `json:"reachability_complete"`

	ManifestsDiscovered int `json:"manifests_discovered"`
	ManifestsParsed     int `json:"manifests_parsed"`
	ManifestsFailed     int `json:"manifests_failed"`
	ManifestsSkipped    int `json:"manifests_skipped"`
	Dependencies        int `json:"dependencies"`
	DirectDependencies  int `json:"direct_dependencies"`

	SourceFilesInspected  int            `json:"source_files_inspected"`
	SourceFilesSkipped    int            `json:"source_files_skipped"`
	SourceFilesByLanguage map[string]int `json:"source_files_by_language,omitempty"`
	LimitsReached         []string       `json:"limits_reached,omitempty"`

	// Reasons explain inventory-level incompleteness.
	Reasons []string `json:"reasons,omitempty"`
	// ReachabilityReasons explain source-level incompleteness.
	ReachabilityReasons []string `json:"reachability_reasons,omitempty"`
}

// AddReason records an inventory-level coverage limitation.
func (c *Coverage) AddReason(reason string) {
	c.Reasons = appendUnique(c.Reasons, reason)
}

// AddReachabilityReason records a source-analysis coverage limitation.
func (c *Coverage) AddReachabilityReason(reason string) {
	c.ReachabilityReasons = appendUnique(c.ReachabilityReasons, reason)
}

// AddLimit records that a configured analysis limit was reached.
func (c *Coverage) AddLimit(limit string) {
	c.LimitsReached = appendUnique(c.LimitsReached, limit)
}

// Finalize recomputes the derived completeness flags.
func (c *Coverage) Finalize() {
	c.InventoryComplete = c.ManifestsDiscovered > 0 && c.ManifestsFailed == 0 &&
		c.ManifestsSkipped == 0 && len(c.Reasons) == 0
	c.ReachabilityComplete = len(c.ReachabilityReasons) == 0
	c.Complete = c.InventoryComplete && c.ReachabilityComplete
}

func appendUnique(values []string, value string) []string {
	for _, existing := range values {
		if existing == value {
			return values
		}
	}
	return append(values, value)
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
	// Direct reports whether the vulnerable package is declared by the project
	// itself (as opposed to pulled in transitively).
	Direct bool `json:"direct"`
	// DependencyScope is production, development or unknown. It is copied from
	// the dependency so the score and its explanation are reproducible from the
	// report alone.
	DependencyScope DependencyScope `json:"dependency_scope,omitempty"`
	// Reachability is the evidence level behind Reachable: symbol, module,
	// import, not_used, not_imported or unknown.
	Reachability ReachabilityEvidence `json:"reachability,omitempty"`
	// ReachabilityState is the coarser, human-facing conclusion: confirmed,
	// probable, not_reachable or unknown.
	ReachabilityState ReachabilityState `json:"reachability_state,omitempty"`
	// ReachabilityConfidence is the strength of the reachability conclusion.
	ReachabilityConfidence Confidence `json:"reachability_confidence,omitempty"`
	// Reachable reports whether the vulnerable code is imported by the
	// project: true/false, nil when unknown. Reachability carries the level.
	Reachable *bool `json:"reachable,omitempty"`
	// PriorityFactors explains the priority score.
	PriorityFactors []PriorityFactor `json:"priority_factors,omitempty"`
	// PriorityExplanation is a human-readable rendering of PriorityFactors.
	PriorityExplanation string `json:"priority_explanation,omitempty"`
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
	// Coverage records which manifests and sources were actually analyzed.
	Coverage Coverage `json:"coverage"`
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

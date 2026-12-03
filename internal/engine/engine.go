// Package engine orchestrates the analysis pipeline.
//
// A scan is: inventory the workspace, match dependencies against OSV, normalize
// findings, and produce a report. The orchestration is deliberately
// deterministic and side-effect free apart from the OSV cache directory.
package engine

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/appsecuy/engine/internal/config"
	"github.com/appsecuy/engine/internal/manifests"
	"github.com/appsecuy/engine/internal/model"
	"github.com/appsecuy/engine/internal/osv"
	"github.com/appsecuy/engine/internal/policy"
	"github.com/appsecuy/engine/internal/reachability"
	"github.com/appsecuy/engine/internal/secrets"
	"github.com/appsecuy/engine/internal/threatintel"
)

// Report is the complete result of a scan.
type Report struct {
	Inventory model.Inventory `json:"inventory"`
	Findings  []model.Finding `json:"findings"`
	Warnings  []string        `json:"warnings,omitempty"`
	Stats     Stats           `json:"stats"`
	// Diff is set when the report is compared with a previous scan.
	Diff *Diff `json:"diff,omitempty"`
	// Policy is set when the report is evaluated against a policy file.
	Policy *policy.Result `json:"policy,omitempty"`
}

// ProgressEvent is emitted while a scan advances.
type ProgressEvent struct {
	// Phase identifies the pipeline stage (inventory, sca, secrets, reachability, done).
	Phase   string `json:"phase"`
	Message string `json:"message"`
}

// ScanOptions configures a scan.
type ScanOptions struct {
	// Path is the repository root.
	Path string
	// Excludes are relative path prefixes skipped during discovery.
	Excludes []string
	// OnProgress receives pipeline events; it may be nil.
	OnProgress func(ProgressEvent)
}

// Stats summarizes a scan.
type Stats struct {
	Dependencies int            `json:"dependencies"`
	Findings     int            `json:"findings"`
	BySeverity   map[string]int `json:"by_severity"`
	BySource     map[string]int `json:"by_source"`
	// Reachable counts findings whose vulnerable package is imported by the code.
	Reachable int `json:"reachable_findings"`
	// KEVFindings counts findings listed in the CISA KEV catalog.
	KEVFindings int `json:"kev_findings"`
	// EPSSHigh counts findings with an EPSS score of at least 0.5.
	EPSSHigh   int   `json:"epss_high"`
	DurationMS int64 `json:"duration_ms"`
	// OSVQueries counts the packages queried, including cache hits.
	OSVQueries int `json:"osv_queries"`
}

// Engine runs scans.
type Engine struct {
	cfg     config.Config
	osv     *osv.Client
	secrets *secrets.Scanner
	reach   *reachability.Analyzer
	threat  *threatintel.Enricher
}

// New creates an engine with the given configuration. The OSV client uses a
// file cache under the configured work directory.
func New(cfg config.Config) *Engine {
	return NewWithCache(cfg, osv.NewFileCache(cfg.WorkDir+"/osv-cache", cfg.OSVCacheTTL))
}

// NewWithCache creates an engine with an explicit OSV cache. Passing a nil
// cache disables caching.
func NewWithCache(cfg config.Config, cache osv.Cache) *Engine {
	engine := &Engine{
		cfg:     cfg,
		osv:     osv.New(cfg.OSVAPIBaseURL, nil, cfg.OSVBatchSize, cache),
		secrets: secrets.New(cfg.GitleaksPath, cfg.ToolTimeout),
		reach:   reachability.New(cfg.MaxSourceFiles, cfg.MaxFileBytes),
	}
	if cfg.ThreatIntelEnabled {
		engine.threat = threatintel.New(cfg.EPSSAPIBaseURL, cfg.KEVFeedURL,
			cfg.WorkDir+"/threatintel", cfg.ThreatIntelTTL)
	}
	return engine
}

// Scan analyzes the repository rooted at root. excludes are relative path
// prefixes skipped during manifest discovery.
func (e *Engine) Scan(ctx context.Context, root string, excludes []string) (Report, error) {
	return e.ScanWithOptions(ctx, ScanOptions{Path: root, Excludes: excludes})
}

// ScanWithOptions runs the full pipeline with progress reporting.
//
// Inventory runs first (everything else depends on it), then the three
// independent stages — vulnerability matching, secret scanning and
// reachability — run concurrently.
func (e *Engine) ScanWithOptions(ctx context.Context, opts ScanOptions) (Report, error) {
	start := time.Now()
	progress := func(phase, message string) {
		if opts.OnProgress != nil {
			opts.OnProgress(ProgressEvent{Phase: phase, Message: message})
		}
	}

	progress("inventory", "discovering manifests")
	inventory, manifestWarnings, err := manifests.Analyze(opts.Path, opts.Excludes, e.cfg.MaxFileBytes)
	if err != nil {
		return Report{}, fmt.Errorf("inventory: %w", err)
	}
	warnings := make([]string, 0, len(manifestWarnings))
	for _, w := range manifestWarnings {
		warnings = append(warnings, fmt.Sprintf("%s: %s", w.Path, w.Err))
	}
	progress("inventory", fmt.Sprintf("%d dependencies in %d manifests", len(inventory.Dependencies), len(inventory.Manifests)))

	var (
		wg           sync.WaitGroup
		vulns        map[string][]osv.Vulnerability
		secretSet    []model.Finding
		reachable    map[string]*bool
		osvErr       error
		secretsErr   error
		reachableErr error
		mu           sync.Mutex
	)
	progress("sca", "querying OSV")
	wg.Add(1)
	go func() {
		defer wg.Done()
		v, err := e.osv.Query(ctx, inventory.Dependencies)
		mu.Lock()
		vulns, osvErr = v, err
		mu.Unlock()
	}()

	if e.cfg.SecretsEnabled && e.secrets.Available() {
		progress("secrets", "running gitleaks")
		wg.Add(1)
		go func() {
			defer wg.Done()
			sf, err := e.secrets.Run(ctx, opts.Path)
			mu.Lock()
			secretSet, secretsErr = sf, err
			mu.Unlock()
		}()
	} else if e.cfg.SecretsEnabled {
		warnings = append(warnings, fmt.Sprintf("secrets scanning skipped: gitleaks binary not found at %q", e.cfg.GitleaksPath))
	}

	progress("reachability", "inspecting imports")
	wg.Add(1)
	go func() {
		defer wg.Done()
		r, err := e.reach.Analyze(opts.Path, inventory.Dependencies)
		mu.Lock()
		reachable, reachableErr = r, err
		mu.Unlock()
	}()
	wg.Wait()

	if osvErr != nil {
		// A failed vulnerability lookup must fail the scan: an empty finding set
		// is indistinguishable from "you are clean", which would be a lie.
		return Report{}, fmt.Errorf("vulnerability lookup: %w", osvErr)
	}
	if secretsErr != nil {
		return Report{}, fmt.Errorf("secrets: %w", secretsErr)
	}
	if reachableErr != nil {
		return Report{}, fmt.Errorf("reachability: %w", reachableErr)
	}

	var findings []model.Finding
	directByPURL := make(map[string]bool, len(inventory.Dependencies))
	for _, dep := range inventory.Dependencies {
		directByPURL[dep.PURL] = dep.Direct
		for _, v := range vulns[dep.PURL] {
			findings = append(findings, buildFinding(dep, v))
		}
	}
	findings = append(findings, secretSet...)

	reachableCount := 0
	for i := range findings {
		if findings[i].Package == nil {
			continue
		}
		r, ok := reachable[findings[i].Package.PURL]
		if !ok {
			continue
		}
		findings[i].Reachable = r
		findings[i].Priority = priority(findings[i].Severity, directByPURL[findings[i].Package.PURL], r)
		if r != nil && *r {
			reachableCount++
		}
	}

	// Exploit intelligence (EPSS/KEV): best-effort, never fails the scan.
	if e.threat != nil {
		progress("threatintel", "enriching with EPSS/KEV")
		warnings = append(warnings, e.threat.Enrich(ctx, findings)...)
	}

	kevCount, epssHigh := 0, 0
	for i := range findings {
		if findings[i].KEV {
			kevCount++
		}
		if findings[i].EPSS != nil && *findings[i].EPSS >= 0.5 {
			epssHigh++
		}
	}
	sortFindings(findings)
	progress("done", fmt.Sprintf("%d findings", len(findings)))

	return Report{
		Inventory: inventory,
		Findings:  findings,
		Warnings:  warnings,
		Stats: Stats{
			Dependencies: len(inventory.Dependencies),
			Findings:     len(findings),
			BySeverity:   countSeverity(findings),
			BySource:     countSource(findings),
			Reachable:    reachableCount,
			KEVFindings:  kevCount,
			EPSSHigh:     epssHigh,
			DurationMS:   time.Since(start).Milliseconds(),
			OSVQueries:   len(inventory.Dependencies),
		},
	}, nil
}

// buildFinding converts an OSV vulnerability for a dependency into a finding.
func buildFinding(dep model.Dependency, v osv.Vulnerability) model.Finding {
	evidence := map[string]any{
		"package":   dep.Name,
		"version":   dep.Version,
		"ecosystem": string(dep.Ecosystem),
		"file":      dep.FilePath,
	}
	if v.FixedVersion != "" {
		evidence["fixed_version"] = v.FixedVersion
	}
	return model.Finding{
		Fingerprint:  model.Fingerprint("sca", dep.PURL, v.ID),
		Source:       model.SourceSCA,
		Type:         model.TypeVulnerableDependency,
		Title:        fmt.Sprintf("%s in %s %s", v.ID, dep.Name, dep.Version),
		Description:  truncate(firstNonEmpty(v.Summary, v.Details), 600),
		Severity:     v.Severity,
		Priority:     priority(v.Severity, dep.Direct, nil),
		ExternalRefs: externalRefs(v),
		CVSSScore:    v.CVSSScore,
		CVSSVector:   v.CVSSVector,
		FixVersion:   v.FixedVersion,
		ToolVersion:  "osv",
		Package: &model.PackageRef{
			Ecosystem: dep.Ecosystem,
			Name:      dep.Name,
			Version:   dep.Version,
			PURL:      dep.PURL,
		},
		Evidence: evidence,
	}
}

// priority scores findings 0-100. Reachability refines the base heuristic:
// imported code is escalated, unused packages are down-weighted.
func priority(sev model.Severity, direct bool, reachable *bool) int {
	base := map[model.Severity]int{
		model.SeverityCritical: 100,
		model.SeverityHigh:     80,
		model.SeverityMedium:   55,
		model.SeverityLow:      30,
		model.SeverityInfo:     10,
	}[sev]
	if direct {
		base = base * 110 / 100
	}
	if reachable != nil {
		if *reachable {
			base = base * 115 / 100
		} else {
			base = base * 75 / 100
		}
	}
	if base > 100 {
		base = 100
	}
	if base < 1 {
		base = 1
	}
	return base
}

// externalRefs returns the vulnerability ID followed by its aliases, with the
// canonical CVE first when present.
func externalRefs(v osv.Vulnerability) []string {
	refs := make([]string, 0, len(v.Aliases)+1)
	add := func(id string) {
		if id == "" {
			return
		}
		for _, existing := range refs {
			if existing == id {
				return
			}
		}
		refs = append(refs, id)
	}
	for _, alias := range v.Aliases {
		if strings.HasPrefix(alias, "CVE-") {
			add(alias)
		}
	}
	add(v.ID)
	for _, alias := range v.Aliases {
		add(alias)
	}
	return refs
}

func sortFindings(findings []model.Finding) {
	sort.Slice(findings, func(i, j int) bool {
		a, b := findings[i], findings[j]
		if a.Severity.Rank() != b.Severity.Rank() {
			return a.Severity.Rank() > b.Severity.Rank()
		}
		if a.Priority != b.Priority {
			return a.Priority > b.Priority
		}
		return a.Title < b.Title
	})
}

func countSeverity(findings []model.Finding) map[string]int {
	counts := make(map[string]int, len(findings))
	for _, f := range findings {
		counts[string(f.Severity)]++
	}
	return counts
}

func countSource(findings []model.Finding) map[string]int {
	counts := make(map[string]int, 2)
	for _, f := range findings {
		counts[string(f.Source)]++
	}
	return counts
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}

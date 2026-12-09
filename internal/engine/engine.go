// Package engine orchestrates the analysis pipeline.
//
// A scan is: inventory the workspace, match dependencies against OSV, normalize
// findings, and produce a report. The orchestration is deliberately
// deterministic and side-effect free apart from the OSV cache directory.
package engine

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/rastor-sec/engine/internal/config"
	"github.com/rastor-sec/engine/internal/govulncheck"
	"github.com/rastor-sec/engine/internal/jssymbols"
	"github.com/rastor-sec/engine/internal/manifests"
	"github.com/rastor-sec/engine/internal/model"
	"github.com/rastor-sec/engine/internal/osv"
	"github.com/rastor-sec/engine/internal/policy"
	"github.com/rastor-sec/engine/internal/reachability"
	"github.com/rastor-sec/engine/internal/secrets"
	"github.com/rastor-sec/engine/internal/threatintel"
	"github.com/rastor-sec/engine/internal/vulnsymbols"
)

// ReportSchemaVersion is the version of the JSON report contract. Bump it when
// a field is removed or its meaning changes; additive fields do not require a
// bump because readers ignore unknown members.
const ReportSchemaVersion = 1

// Report is the complete result of a scan.
type Report struct {
	// SchemaVersion identifies the JSON contract consumed by the CLI, the API
	// and external integrations.
	SchemaVersion int `json:"schema_version"`
	// EngineVersion is the version of the engine that produced the report.
	EngineVersion string `json:"engine_version"`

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
	// EngineVersion is recorded in the report so consumers can correlate a
	// scan with the binary that produced it. It may be empty for library use.
	EngineVersion string
	// OnProgress receives pipeline events; it may be nil.
	OnProgress func(ProgressEvent)
}

// Stats summarizes a scan.
type Stats struct {
	Dependencies int            `json:"dependencies"`
	Findings     int            `json:"findings"`
	BySeverity   map[string]int `json:"by_severity"`
	BySource     map[string]int `json:"by_source"`
	// Reachable counts findings with positive reachability evidence (symbol,
	// module or import).
	Reachable int `json:"reachable_findings"`
	// Reachability counts findings by evidence level (symbol, module, import,
	// not_used, not_imported, unknown).
	Reachability map[string]int `json:"reachability"`
	// ReachabilityStates counts findings by conclusion (confirmed, probable,
	// not_reachable, unknown).
	ReachabilityStates map[string]int `json:"reachability_states"`
	// KEVFindings counts findings listed in the CISA KEV catalog.
	KEVFindings int `json:"kev_findings"`
	// EPSSHigh counts findings with an EPSS score of at least 0.5.
	EPSSHigh int `json:"epss_high"`
	// SymbolFindings counts findings refined by the curated vulnerable-symbol
	// dataset (JS/TS symbol-level reachability).
	SymbolFindings int `json:"symbol_findings"`
	// CuratedAdvisories and CuratedPackages report the dataset coverage used
	// by this scan.
	CuratedAdvisories int   `json:"curated_advisories"`
	CuratedPackages   int   `json:"curated_packages"`
	DurationMS        int64 `json:"duration_ms"`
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
	vc      *govulncheck.Scanner
	js      *jssymbols.Analyzer
}

// New creates an engine with the given configuration. The OSV client uses a
// file cache under OSV_CACHE_DIR or, when unset, under the configured work
// directory. OSV responses are public data, so the cache may be shared between
// workers; the rest of the work directory is per-scan state.
func New(cfg config.Config) *Engine {
	cacheDir := cfg.OSVCacheDir
	if cacheDir == "" {
		cacheDir = filepath.Join(cfg.WorkDir, "osv-cache")
	}
	return NewWithCache(cfg, osv.NewFileCache(cacheDir, cfg.OSVCacheTTL))
}

// NewWithCache creates an engine with an explicit OSV cache. Passing a nil
// cache disables caching.
func NewWithCache(cfg config.Config, cache osv.Cache) *Engine {
	engine := &Engine{
		cfg:     cfg,
		osv:     osv.New(cfg.OSVAPIBaseURL, nil, cfg.OSVBatchSize, cache),
		secrets: secrets.New(cfg.GitleaksPath, cfg.ToolTimeout),
		reach:   reachability.New(cfg.MaxSourceFiles, cfg.MaxFileBytes),
		vc:      govulncheck.New(cfg.GovulncheckPath, cfg.ToolTimeout),
		js:      jssymbols.New(cfg.MaxSourceFiles, cfg.MaxFileBytes),
	}
	// Scanned sources may be read-only: reports go to the engine work dir.
	engine.secrets.WorkDir = filepath.Join(cfg.WorkDir, "gitleaks")
	if cfg.ThreatIntelEnabled {
		engine.threat = threatintel.New(cfg.EPSSAPIBaseURL, cfg.KEVFeedURL,
			filepath.Join(cfg.WorkDir, "threatintel"), cfg.ThreatIntelTTL)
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
		wg            sync.WaitGroup
		vulns         map[string][]osv.Vulnerability
		secretSet     []model.Finding
		reachable     map[string]*bool
		reachCoverage reachability.Coverage
		symbolHits    []govulncheck.Finding
		jsUsages      map[string]*jssymbols.Usage
		osvErr        error
		secretsErr    error
		reachableErr  error
		symbolErr     error
		jsErr         error
		mu            sync.Mutex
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
			sf, err := e.secrets.Run(ctx, opts.Path, opts.Excludes)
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
		r, coverage, err := e.reach.AnalyzeWithCoverage(opts.Path, inventory.Dependencies, opts.Excludes)
		mu.Lock()
		reachable, reachCoverage, reachableErr = r, coverage, err
		mu.Unlock()
	}()

	// Symbol-level reachability for Go is provided by govulncheck when the
	// tool is installed. Monorepos can hold several Go modules below the scan
	// root, so each discovered module is analyzed separately.
	moduleDirs := goModuleDirs(opts.Path, inventory.Manifests)
	govulncheckEnabled := e.cfg.GovulncheckEnabled && e.vc.Available() && len(moduleDirs) > 0
	if govulncheckEnabled {
		progress("govulncheck", "checking symbol reachability")
		wg.Add(1)
		go func() {
			defer wg.Done()
			var hits []govulncheck.Finding
			var errs []string
			for _, dir := range moduleDirs {
				moduleHits, err := e.vc.Run(ctx, dir)
				if err != nil {
					rel, relErr := filepath.Rel(opts.Path, dir)
					if relErr != nil || rel == "." {
						rel = dir
					}
					errs = append(errs, fmt.Sprintf("%s: %v", rel, err))
					continue
				}
				hits = append(hits, moduleHits...)
			}
			mu.Lock()
			symbolHits = hits
			if len(errs) > 0 {
				symbolErr = fmt.Errorf("%s", strings.Join(errs, "; "))
			}
			mu.Unlock()
		}()
	} else if e.cfg.GovulncheckEnabled && len(moduleDirs) > 0 {
		warnings = append(warnings, fmt.Sprintf("symbol reachability skipped: govulncheck binary not found at %q", e.cfg.GovulncheckPath))
	}

	// JS/TS symbol usage: which packages and symbols the project references.
	if e.cfg.JSSymbolsEnabled {
		progress("jssymbols", "extracting JS/TS symbols")
		wg.Add(1)
		go func() {
			defer wg.Done()
			u, err := e.js.Analyze(opts.Path, opts.Excludes)
			mu.Lock()
			jsUsages, jsErr = u, err
			mu.Unlock()
		}()
	}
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

	// Merge source coverage into the inventory so the report says exactly how
	// much code was inspected and why a negative reachability conclusion may be
	// unavailable.
	inventory.Coverage.SourceFilesInspected = reachCoverage.FilesInspected
	inventory.Coverage.SourceFilesSkipped = reachCoverage.FilesSkipped
	inventory.Coverage.SourceFilesByLanguage = reachCoverage.ByLanguage
	for _, reason := range reachCoverage.Reasons {
		inventory.Coverage.AddReachabilityReason(reason)
	}
	if reachCoverage.LimitReached {
		inventory.Coverage.AddLimit("source files")
	}
	unqueryable := 0
	for _, dep := range inventory.Dependencies {
		if !osv.Queryable(dep) {
			unqueryable++
		}
	}
	if unqueryable > 0 {
		inventory.Coverage.AddReason(fmt.Sprintf("%d dependencies have non-registry versions and were not queried", unqueryable))
	}
	if govulncheckEnabled && symbolErr != nil {
		warnings = append(warnings, fmt.Sprintf("govulncheck incomplete: %v", symbolErr))
		inventory.Coverage.AddReachabilityReason("govulncheck could not analyze every Go module")
	}
	inventory.Coverage.Finalize()
	reachabilityComplete := inventory.Coverage.ReachabilityComplete
	if !inventory.Coverage.InventoryComplete {
		warnings = append(warnings, fmt.Sprintf(
			"inventory incomplete: %d of %d manifests parsed (%d failed, %d skipped); findings may be missing",
			inventory.Coverage.ManifestsParsed, inventory.Coverage.ManifestsDiscovered,
			inventory.Coverage.ManifestsFailed, inventory.Coverage.ManifestsSkipped))
	}

	var findings []model.Finding
	byKey := make(map[string]int, len(inventory.Dependencies))
	for _, dep := range inventory.Dependencies {
		for _, v := range vulns[dep.PURL] {
			f := buildFinding(dep, v)
			key := dedupeKey(f)
			if idx, ok := byKey[key]; ok {
				findings[idx] = mergeFindings(findings[idx], f)
				continue
			}
			byKey[key] = len(findings)
			findings = append(findings, f)
		}
	}
	findings = append(findings, secretSet...)

	reachableCount := 0
	for i := range findings {
		if findings[i].Package == nil {
			continue
		}
		r, ok := reachable[findings[i].Package.PURL]
		if !ok || r == nil {
			continue
		}
		level := model.ReachabilityNotImported
		if *r {
			level = model.ReachabilityImport
		}
		setReachability(&findings[i], level, "", "", reachabilityComplete)
	}

	// Symbol-level reachability (best-effort): govulncheck proves that the
	// vulnerable function is actually called from an entry point. Hits from
	// modules that did analyze successfully are kept even when another module
	// failed; the warning and coverage reason above record the limitation.
	if govulncheckEnabled {
		matched := applySymbolReachability(findings, symbolHits)
		var added int
		findings, added = addUnmatchedGovulncheck(findings, symbolHits)
		progress("govulncheck", fmt.Sprintf("%d hits, %d confirmed, %d findings added", len(symbolHits), matched, added))
	}

	// JS/TS usage evidence: record which symbols of each npm package are used.
	jsRefined := 0
	if e.cfg.JSSymbolsEnabled {
		if jsErr != nil {
			warnings = append(warnings, fmt.Sprintf("JS/TS symbol analysis unavailable: %v", jsErr))
		} else {
			jsRefined = applyJSSymbols(findings, jsUsages, reachabilityComplete)
			progress("jssymbols", fmt.Sprintf("%d packages imported, %d findings refined", len(jsUsages), jsRefined))
		}
	}

	// Exploit intelligence (EPSS/KEV): best-effort, never fails the scan.
	if e.threat != nil {
		progress("threatintel", "enriching with EPSS/KEV")
		warnings = append(warnings, e.threat.Enrich(ctx, findings)...)
		// Recompute every SCA score so KEV and EPSS appear as explainable
		// factors instead of an opaque in-place adjustment.
		for i := range findings {
			if findings[i].Source == model.SourceSCA {
				applyPriority(&findings[i])
			}
		}
	}

	kevCount, epssHigh, symbolFindings := 0, 0, 0
	reachableCount = 0
	reachability := countReachability(findings)
	reachabilityStates := countReachabilityStates(findings)
	for i := range findings {
		if isReachable(findings[i]) {
			reachableCount++
		}
		if findings[i].KEV {
			kevCount++
		}
		if findings[i].EPSS != nil && *findings[i].EPSS >= 0.5 {
			epssHigh++
		}
		if findings[i].Evidence != nil && findings[i].Evidence["symbol_source"] == "curated" {
			symbolFindings++
		}
	}
	sortFindings(findings)
	// Recount reachable findings after every evidence pass: govulncheck and
	// JS symbol analysis can promote or demote findings after the import loop.
	reachableCount = 0
	for i := range findings {
		if findings[i].Reachability.Positive() {
			reachableCount++
		}
	}
	progress("done", fmt.Sprintf("%d findings", len(findings)))

	curatedAdvisories, curatedPackages, _ := vulnsymbols.Coverage()
	return Report{
		SchemaVersion: ReportSchemaVersion,
		EngineVersion: opts.EngineVersion,
		Inventory:     inventory,
		Findings:      findings,
		Warnings:      warnings,
		Stats: Stats{
			Dependencies:       len(inventory.Dependencies),
			Findings:           len(findings),
			BySeverity:         countSeverity(findings),
			BySource:           countSource(findings),
			Reachable:          reachableCount,
			Reachability:       reachability,
			ReachabilityStates: reachabilityStates,
			KEVFindings:        kevCount,
			EPSSHigh:           epssHigh,
			SymbolFindings:     symbolFindings,
			CuratedAdvisories:  curatedAdvisories,
			CuratedPackages:    curatedPackages,
			DurationMS:         time.Since(start).Milliseconds(),
			OSVQueries:         len(inventory.Dependencies),
		},
	}, nil
}

// dedupeKey identifies a finding by package plus its canonical vulnerability
// identifier. OSV can return multiple records for the same issue (for example a
// GHSA entry and a Go-specific GO entry sharing a CVE); they must collapse into
// one finding.
func dedupeKey(f model.Finding) string {
	ref := ""
	for _, r := range f.ExternalRefs {
		if strings.HasPrefix(r, "CVE-") {
			ref = r
			break
		}
	}
	if ref == "" && len(f.ExternalRefs) > 0 {
		ref = f.ExternalRefs[0]
	}
	if f.Package == nil {
		return f.Fingerprint
	}
	return f.Package.PURL + "|" + ref
}

// mergeFindings merges a duplicate record into an existing finding, keeping the
// strongest severity, priority, CVSS data and the union of identifiers.
func mergeFindings(existing, duplicate model.Finding) model.Finding {
	for _, ref := range duplicate.ExternalRefs {
		if !slices.Contains(existing.ExternalRefs, ref) {
			existing.ExternalRefs = append(existing.ExternalRefs, ref)
		}
	}
	if duplicate.Severity.Rank() > existing.Severity.Rank() {
		existing.Severity = duplicate.Severity
	}
	if duplicate.Priority > existing.Priority {
		existing.Priority = duplicate.Priority
	}
	if existing.CVSSScore == nil && duplicate.CVSSScore != nil {
		existing.CVSSScore = duplicate.CVSSScore
		existing.CVSSVector = duplicate.CVSSVector
	}
	if existing.FixVersion == "" && duplicate.FixVersion != "" {
		existing.FixVersion = duplicate.FixVersion
	}
	if len(duplicate.Description) > len(existing.Description) {
		existing.Description = duplicate.Description
	}
	for key, value := range duplicate.Evidence {
		if _, ok := existing.Evidence[key]; !ok {
			if existing.Evidence == nil {
				existing.Evidence = map[string]any{}
			}
			existing.Evidence[key] = value
		}
	}
	// The merged severity, fix and references changed the inputs of the
	// score; keep the explanation in sync even when threat intel is disabled.
	applyPriority(&existing)
	return existing
}

// buildFinding converts an OSV vulnerability for a dependency into a finding.
func buildFinding(dep model.Dependency, v osv.Vulnerability) model.Finding {
	fixVersion := v.FixVersionFor(dep.Ecosystem, dep.Name, dep.Version)
	evidence := map[string]any{
		"package":   dep.Name,
		"version":   dep.Version,
		"ecosystem": string(dep.Ecosystem),
		"file":      dep.FilePath,
	}
	if fixVersion != "" {
		evidence["fixed_version"] = fixVersion
	}
	f := model.Finding{
		Fingerprint:       model.Fingerprint("sca", dep.PURL, v.ID),
		Source:            model.SourceSCA,
		Type:              model.TypeVulnerableDependency,
		Title:             fmt.Sprintf("%s in %s %s", v.ID, dep.Name, dep.Version),
		Description:       truncate(firstNonEmpty(v.Summary, v.Details), 600),
		Severity:          v.Severity,
		Reachability:      model.ReachabilityUnknown,
		ReachabilityState: model.ReachabilityUnknownState,
		ExternalRefs:      externalRefs(v),
		CVSSScore:         v.CVSSScore,
		CVSSVector:        v.CVSSVector,
		FixVersion:        fixVersion,
		ToolVersion:       "osv",
		Direct:            dep.Direct,
		DependencyScope:   dep.Scope,
		Package: &model.PackageRef{
			Ecosystem: dep.Ecosystem,
			Name:      dep.Name,
			Version:   dep.Version,
			PURL:      dep.PURL,
		},
		Evidence: evidence,
	}
	applyPriority(&f)
	return f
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

// countReachability counts findings by evidence level, defaulting to unknown
// for findings that predate the field or carry no package.
func countReachability(findings []model.Finding) map[string]int {
	counts := make(map[string]int, 6)
	for _, f := range findings {
		if f.Package == nil {
			continue
		}
		level := f.Reachability
		if level == "" {
			switch {
			case f.Reachable == nil:
				level = model.ReachabilityUnknown
			case *f.Reachable:
				level = model.ReachabilityImport
			default:
				level = model.ReachabilityNotImported
			}
		}
		counts[string(level)]++
	}
	return counts
}

// countReachabilityStates counts findings by the human-facing conclusion,
// deriving it from the evidence for findings that predate the field.
func countReachabilityStates(findings []model.Finding) map[string]int {
	counts := make(map[string]int, 4)
	for _, f := range findings {
		if f.Package == nil {
			continue
		}
		state := f.ReachabilityState
		if state == "" {
			level := f.Reachability
			if level == "" {
				// Legacy reports only carry the boolean.
				switch {
				case f.Reachable == nil:
					level = model.ReachabilityUnknown
				case *f.Reachable:
					level = model.ReachabilityImport
				default:
					level = model.ReachabilityNotImported
				}
			}
			state, _ = defaultConclusion(level, false)
		}
		counts[string(state)]++
	}
	return counts
}

// isReachable reports whether a finding has positive reachability evidence,
// falling back to the legacy boolean for findings without the evidence field.
func isReachable(f model.Finding) bool {
	if f.Reachability != "" {
		return f.Reachability.Positive()
	}
	return f.Reachable != nil && *f.Reachable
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

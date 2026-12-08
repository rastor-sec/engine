// Package main implements the rastor CLI.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/rastor-sec/engine/internal/api"
	"github.com/rastor-sec/engine/internal/config"
	"github.com/rastor-sec/engine/internal/engine"
	"github.com/rastor-sec/engine/internal/manifests"
	"github.com/rastor-sec/engine/internal/model"
	"github.com/rastor-sec/engine/internal/policy"
	"github.com/rastor-sec/engine/internal/report"
	"github.com/rastor-sec/engine/internal/store"
	"github.com/rastor-sec/engine/internal/vulnsymbols"
)

// version is the engine version, injectable at build time with -ldflags. The
// default is deliberately "dev" so a local build does not impersonate a
// release; buildVersion falls back to the module version recorded by
// `go install`.
var version = "dev"

// buildVersion returns the injected version or, for `go install`, the module
// version recorded in the binary's build info. The leading "v" is removed so
// reports use the same format as release ldflags.
func buildVersion() string {
	if version != "" && version != "dev" {
		return strings.TrimPrefix(version, "v")
	}
	if info, ok := debug.ReadBuildInfo(); ok {
		if v := info.Main.Version; v != "" && v != "(devel)" {
			return strings.TrimPrefix(v, "v")
		}
	}
	return "dev"
}

// CLI exit codes. They are part of the integration contract: a worker can
// distinguish a policy decision from an incomplete scan or a runtime failure
// without parsing stderr. Incomplete coverage takes precedence over a policy
// failure because the finding set itself is not trustworthy.
const (
	exitSuccess    = 0
	exitPolicy     = 1
	exitUsage      = 2
	exitIncomplete = 3
	exitRuntime    = 4
)

// errGateFailed signals that the policy gate rejected the scan.
var errGateFailed = errors.New("policy gate failed")

// errIncomplete signals that the scan could not cover the repository. It is
// distinct from a policy failure: the artifact is still written, but the scan
// must not be treated as clean.
var errIncomplete = errors.New("scan incomplete")

// errUsage signals invalid CLI input (not a scan result).
var errUsage = errors.New("invalid usage")

// exitCode maps an error to the documented CLI exit code.
func exitCode(err error) int {
	switch {
	case err == nil:
		return exitSuccess
	case errors.Is(err, errIncomplete):
		return exitIncomplete
	case errors.Is(err, errGateFailed):
		return exitPolicy
	case errors.Is(err, errUsage):
		return exitUsage
	default:
		return exitRuntime
	}
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	args := os.Args[1:]
	if len(args) == 0 {
		printUsage()
		os.Exit(exitUsage)
	}

	switch args[0] {
	case "version", "--version", "-v":
		fmt.Println(buildVersion())
	case "dataset":
		if err := runDataset(); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(exitRuntime)
		}
	case "scan":
		if err := runScan(ctx, args[1:]); err != nil {
			// Policy failures are already summarized by the scan summary; an
			// incomplete scan must say why it is not clean.
			if !errors.Is(err, errGateFailed) {
				fmt.Fprintln(os.Stderr, "error:", err)
			}
			os.Exit(exitCode(err))
		}
	case "serve":
		if err := runServe(ctx, args[1:]); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(exitRuntime)
		}
	case "help", "--help", "-h":
		printUsage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", args[0])
		printUsage()
		os.Exit(exitUsage)
	}
}

func printUsage() {
	fmt.Fprint(os.Stderr, `rastor — software supply-chain analysis engine

Usage:
  rastor scan      Analyze a repository (inventory + vulnerabilities + secrets)
  rastor dataset   Show curated advisory and symbol coverage
  rastor serve     Run the HTTP API (requires PostgreSQL)
  rastor version   Print the engine version
  rastor help      Show this help

Run "rastor scan --help" or "rastor serve --help" for options.

Scan exit codes: 0 success, 1 policy gate, 2 usage, 3 incomplete coverage,
4 runtime failure. Incomplete coverage takes precedence over a policy failure.
`)
}

// runScan runs the analysis pipeline and writes the requested artifact.
func runScan(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	path := fs.String("path", ".", "repository path to analyze")
	format := fs.String("format", "json", "output format: json | sarif | cyclonedx")
	out := fs.String("out", "", "output file (default: stdout)")
	quiet := fs.Bool("quiet", false, "suppress the summary on stderr")
	noCache := fs.Bool("no-cache", false, "bypass the OSV lookup cache")
	noSecrets := fs.Bool("no-secrets", false, "disable secret scanning with Gitleaks")
	noThreatIntel := fs.Bool("no-threat-intel", false, "disable EPSS/KEV enrichment")
	noGovulncheck := fs.Bool("no-govulncheck", false, "disable govulncheck symbol reachability")
	noJSSymbols := fs.Bool("no-js-symbols", false, "disable JS/TS symbol usage analysis")
	compare := fs.String("compare", "", "previous JSON report to diff against")
	baseline := fs.String("baseline", "", "previous JSON report; gate only on findings new since it")
	policyPath := fs.String("policy", "", "policy file (.rastor.yml); exits 1 when the gate fails")
	allowIncomplete := fs.Bool("allow-incomplete", false, "exit 0 even when the scan could not cover the repository")
	var excludes []string
	fs.Func("exclude", "relative path prefix to exclude (repeatable or comma-separated)", func(v string) error {
		for _, prefix := range strings.Split(v, ",") {
			prefix = strings.TrimSpace(prefix)
			if prefix != "" {
				excludes = append(excludes, prefix)
			}
		}
		return nil
	})
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "Usage: rastor scan --path <dir> [--format json|sarif|cyclonedx] [--out <file>] [--exclude <prefix>]... [--compare <report.json>] [--baseline <report.json>] [--policy <file>] [--allow-incomplete] [--no-cache] [--no-secrets] [--no-threat-intel] [--no-govulncheck] [--no-js-symbols] [--quiet]")
		fmt.Fprintln(os.Stderr, "Exit codes: 0 success, 1 policy gate, 2 usage, 3 incomplete coverage, 4 runtime failure.")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	cfg := config.Load()
	if *noSecrets {
		cfg.SecretsEnabled = false
	}
	if *noThreatIntel {
		cfg.ThreatIntelEnabled = false
	}
	if *noGovulncheck {
		cfg.GovulncheckEnabled = false
	}
	if *noJSSymbols {
		cfg.JSSymbolsEnabled = false
	}

	var artifact []byte
	var summary func() // prints the human summary on stderr
	gateFailed := false
	incomplete := false
	switch *format {
	case "json", "sarif":
		eng := engine.New(cfg)
		if *noCache {
			eng = engine.NewWithCache(cfg, nil)
		}
		result, err := eng.ScanWithOptions(ctx, engine.ScanOptions{
			Path:          *path,
			Excludes:      excludes,
			EngineVersion: buildVersion(),
			OnProgress: func(ev engine.ProgressEvent) {
				if !*quiet {
					fmt.Fprintf(os.Stderr, "[%s] %s\n", ev.Phase, ev.Message)
				}
			},
		})
		if err != nil {
			return err
		}
		if *compare != "" {
			previous, err := readReport(*compare)
			if err != nil {
				return fmt.Errorf("read previous report: %w", err)
			}
			diff := engine.DiffReports(previous, result)
			result.Diff = &diff
		}
		if *baseline != "" {
			previous, err := readReport(*baseline)
			if err != nil {
				return fmt.Errorf("read baseline report: %w", err)
			}
			diff := engine.DiffReports(previous, result)
			keep := make(map[string]bool, len(diff.New))
			for _, fp := range diff.New {
				keep[fp] = true
			}
			result = engine.FilterReport(result, keep)
			result.Diff = &diff
		}
		if *policyPath != "" {
			p, err := policy.Load(*policyPath)
			if err != nil {
				return err
			}
			evaluated := policy.Evaluate(p, result.Findings, time.Now())
			result.Policy = &evaluated
			if !evaluated.Passed {
				gateFailed = true
			}
		}
		if *format == "sarif" {
			artifact, err = report.SARIF(result.Findings, buildVersion())
			if err != nil {
				return fmt.Errorf("render sarif: %w", err)
			}
		} else {
			artifact, err = report.JSON(result)
			if err != nil {
				return fmt.Errorf("render json: %w", err)
			}
		}
		incomplete = !result.Inventory.Coverage.InventoryComplete
		summary = func() {
			printScanSummary(result.Stats, result.Inventory.Coverage, result.Warnings, result.Diff, result.Policy)
		}
	case "cyclonedx":
		inventory, warnings, err := manifests.Analyze(*path, excludes, cfg.MaxFileBytes)
		if err != nil {
			return err
		}
		// An SBOM-only run does not inspect source code. Say so instead of
		// letting the zero-value coverage claim reachability was analyzed.
		inventory.Coverage.AddReachabilityReason("reachability analysis not run for CycloneDX output")
		inventory.Coverage.Finalize()
		artifact, err = report.CycloneDX(inventory, report.Options{EngineVersion: buildVersion()})
		if err != nil {
			return fmt.Errorf("render cyclonedx: %w", err)
		}
		incomplete = !inventory.Coverage.InventoryComplete
		summary = func() {
			fmt.Fprintf(os.Stderr, "rastor %s\n", buildVersion())
			fmt.Fprintf(os.Stderr, "manifests:    %d\n", len(inventory.Manifests))
			fmt.Fprintf(os.Stderr, "dependencies: %d\n", len(inventory.Dependencies))
			printCoverage(inventory.Coverage)
			for _, w := range warnings {
				fmt.Fprintf(os.Stderr, "warning: %s: %s\n", w.Path, w.Err)
			}
		}
	default:
		return fmt.Errorf("%w: unsupported format %q (use json, sarif or cyclonedx)", errUsage, *format)
	}

	if *out == "" {
		if _, err := os.Stdout.Write(artifact); err != nil {
			return err
		}
		fmt.Fprintln(os.Stdout)
	} else if err := os.WriteFile(*out, artifact, 0o644); err != nil {
		return fmt.Errorf("write %s: %w", *out, err)
	}

	if !*quiet {
		summary()
	}
	if incomplete && !*allowIncomplete {
		return fmt.Errorf("%w: the artifact is valid but the repository was not fully analyzed; fix the coverage reasons or pass --allow-incomplete", errIncomplete)
	}
	if gateFailed {
		return fmt.Errorf("%w: see the policy summary", errGateFailed)
	}
	return nil
}

// printCoverage renders the honesty-critical coverage block.
func printCoverage(coverage model.Coverage) {
	inventoryStatus := "COMPLETE"
	if !coverage.InventoryComplete {
		inventoryStatus = "INCOMPLETE"
	}
	reachStatus := "COMPLETE"
	if !coverage.ReachabilityComplete {
		reachStatus = "INCOMPLETE"
	}
	fmt.Fprintf(os.Stderr, "coverage:    inventory %s, reachability %s\n", inventoryStatus, reachStatus)
	fmt.Fprintf(os.Stderr, "  manifests: %d parsed of %d (%d failed, %d skipped)\n",
		coverage.ManifestsParsed, coverage.ManifestsDiscovered, coverage.ManifestsFailed, coverage.ManifestsSkipped)
	fmt.Fprintf(os.Stderr, "  sources:   %d inspected (%d skipped)\n",
		coverage.SourceFilesInspected, coverage.SourceFilesSkipped)
	for _, reason := range coverage.Reasons {
		fmt.Fprintf(os.Stderr, "  inventory: %s\n", reason)
	}
	for _, reason := range coverage.ReachabilityReasons {
		fmt.Fprintf(os.Stderr, "  reachability: %s\n", reason)
	}
	for _, limit := range coverage.LimitsReached {
		fmt.Fprintf(os.Stderr, "  limit:     %s\n", limit)
	}
}

func printScanSummary(stats engine.Stats, coverage model.Coverage, warnings []string, diff *engine.Diff, pol *policy.Result) {
	fmt.Fprintf(os.Stderr, "rastor %s (report schema %d)\n", buildVersion(), engine.ReportSchemaVersion)
	fmt.Fprintf(os.Stderr, "dependencies: %d\n", stats.Dependencies)
	fmt.Fprintf(os.Stderr, "findings:     %d", stats.Findings)
	if stats.Reachable > 0 {
		parts := make([]string, 0, 3)
		for _, level := range []string{"symbol", "module", "import"} {
			if count := stats.Reachability[level]; count > 0 {
				parts = append(parts, fmt.Sprintf("%d %s", count, level))
			}
		}
		if len(parts) > 0 {
			fmt.Fprintf(os.Stderr, " (%d reachable: %s)", stats.Reachable, strings.Join(parts, ", "))
		} else {
			fmt.Fprintf(os.Stderr, " (%d reachable)", stats.Reachable)
		}
	}
	if stats.KEVFindings > 0 {
		fmt.Fprintf(os.Stderr, " (%d KEV)", stats.KEVFindings)
	}
	fmt.Fprintln(os.Stderr)
	printCoverage(coverage)
	severities := make([]string, 0, len(stats.BySeverity))
	for sev := range stats.BySeverity {
		severities = append(severities, sev)
	}
	sort.Slice(severities, func(i, j int) bool {
		return model.Severity(severities[i]).Rank() > model.Severity(severities[j]).Rank()
	})
	for _, sev := range severities {
		fmt.Fprintf(os.Stderr, "  %-8s %d\n", sev, stats.BySeverity[sev])
	}
	if len(stats.ReachabilityStates) > 0 {
		fmt.Fprintf(os.Stderr, "reachability: %d confirmed, %d probable, %d not reachable, %d unknown\n",
			stats.ReachabilityStates[string(model.ReachabilityConfirmed)],
			stats.ReachabilityStates[string(model.ReachabilityProbable)],
			stats.ReachabilityStates[string(model.ReachabilityNotReachable)],
			stats.ReachabilityStates[string(model.ReachabilityUnknownState)])
	}
	if diff != nil {
		fmt.Fprintf(os.Stderr, "diff: new %d, resolved %d, persistent %d\n",
			len(diff.New), len(diff.Resolved), len(diff.Persistent))
	}
	if pol != nil {
		status := "PASSED"
		if !pol.Passed {
			status = "FAILED"
		}
		fmt.Fprintf(os.Stderr, "policy: %s (blocking %d, ignored %d, expired %d)\n",
			status, len(pol.Blocking), len(pol.Ignored), len(pol.Expired))
	}
	for _, w := range warnings {
		fmt.Fprintf(os.Stderr, "warning: %s\n", w)
	}
}

// readReport loads a previously written JSON report for comparison.
func readReport(path string) (engine.Report, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return engine.Report{}, err
	}
	var report engine.Report
	if err := json.Unmarshal(data, &report); err != nil {
		return engine.Report{}, fmt.Errorf("invalid report: %w", err)
	}
	if report.SchemaVersion > engine.ReportSchemaVersion {
		return engine.Report{}, fmt.Errorf(
			"report schema %d is newer than this engine supports (%d); upgrade rastor",
			report.SchemaVersion, engine.ReportSchemaVersion)
	}
	return report, nil
}

// runServe starts the HTTP API backed by PostgreSQL.
// runDataset prints the curated vulnerable-symbol coverage.
func runDataset() error {
	entries, err := vulnsymbols.Load()
	if err != nil {
		return err
	}
	advisories, packages, err := vulnsymbols.Coverage()
	if err != nil {
		return err
	}
	fmt.Printf("%d advisories across %d packages\n", advisories, packages)
	for _, entry := range entries {
		symbols := strings.Join(entry.Symbols, ", ")
		if symbols == "" {
			symbols = "module-wide"
		}
		fmt.Printf("  %-16s %-14s %s\n", entry.Package, strings.Join(entry.Aliases, ","), symbols)
	}
	return nil
}

func runServe(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	addr := fs.String("addr", "", "listen address (default RASTOR_API_ADDR)")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "Usage: rastor serve [--addr :8080]")
		fmt.Fprintln(os.Stderr, "Environment: RASTOR_DATABASE_URL, RASTOR_API_ADDR, RASTOR_API_TOKEN,")
		fmt.Fprintln(os.Stderr, "             RASTOR_SCAN_ROOT, RASTOR_API_RATE_LIMIT, RASTOR_API_INSECURE")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg := config.Load()
	if *addr == "" {
		*addr = cfg.APIAddr
	}
	if cfg.APIToken == "" && !cfg.APIInsecure {
		return errors.New("RASTOR_API_TOKEN is required; set RASTOR_API_INSECURE=true only for local development")
	}
	scanRoot, err := filepath.Abs(cfg.APIScanRoot)
	if err != nil {
		return fmt.Errorf("scan root: %w", err)
	}
	if info, err := os.Stat(scanRoot); err != nil || !info.IsDir() {
		return fmt.Errorf("scan root %q is not a readable directory", scanRoot)
	}
	st, err := store.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return fmt.Errorf("storage: %w", err)
	}
	defer st.Close()

	handler := api.New(st, engine.New(cfg), buildVersion(), api.Options{
		Token:     cfg.APIToken,
		Insecure:  cfg.APIInsecure,
		ScanRoot:  scanRoot,
		RateLimit: cfg.APIRateLimit,
	})
	srv := &http.Server{
		Addr:              *addr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       60 * time.Second,
		// WriteTimeout is deliberately unset: scans run synchronously and can
		// take minutes.
	}
	errCh := make(chan error, 1)
	go func() { errCh <- srv.ListenAndServe() }()
	if cfg.APIInsecure && cfg.APIToken == "" {
		fmt.Fprintf(os.Stderr, "rastor %s listening on %s (INSECURE: no API token)\n", buildVersion(), *addr)
	} else {
		fmt.Fprintf(os.Stderr, "rastor %s listening on %s (scan root %s)\n", buildVersion(), *addr, scanRoot)
	}

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return srv.Shutdown(shutdownCtx)
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

package store

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/rastor-sec/engine/internal/engine"
	"github.com/rastor-sec/engine/internal/model"
)

// testStore opens the store against TEST_DATABASE_URL and truncates the schema.
// Tests are skipped when no database is configured.
func testStore(t *testing.T) *Store {
	t.Helper()
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	st, err := Open(ctx, url)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(st.Close)
	// Tests use unique targets; do not truncate shared tables, because the API
	// and store packages run in parallel against the same database.
	return st
}

func sampleReport(target string, fingerprints ...string) engine.Report {
	report := engine.Report{
		SchemaVersion: engine.ReportSchemaVersion,
		EngineVersion: "test",
		Inventory: model.Inventory{
			Path: target,
			Dependencies: []model.Dependency{
				{Ecosystem: model.EcosystemNPM, Name: "lodash", Version: "4.17.20", Direct: true,
					PURL: "pkg:npm/lodash@4.17.20"},
			},
			Edges: []model.DependencyEdge{{From: "pkg:npm/lodash@4.17.20", To: "pkg:npm/left-pad@1.3.0"}},
		},
		Warnings: []string{"sample warning"},
	}
	for _, fp := range fingerprints {
		reachable := true
		report.Findings = append(report.Findings, model.Finding{
			Fingerprint:            fp,
			Source:                 model.SourceSCA,
			Type:                   model.TypeVulnerableDependency,
			Title:                  "CVE-test in lodash",
			Severity:               model.SeverityHigh,
			Priority:               88,
			ExternalRefs:           []string{"CVE-test"},
			FixVersion:             "4.17.21",
			ToolVersion:            "osv",
			Direct:                 true,
			DependencyScope:        model.ScopeProduction,
			Reachability:           model.ReachabilitySymbol,
			ReachabilityState:      model.ReachabilityConfirmed,
			ReachabilityConfidence: model.ConfidenceHigh,
			PriorityExplanation:    "severity +80; reachability +15",
			Reachable:              &reachable,
			Package: &model.PackageRef{Ecosystem: model.EcosystemNPM, Name: "lodash",
				Version: "4.17.20", PURL: "pkg:npm/lodash@4.17.20"},
			Evidence: map[string]any{"file": "package-lock.json"},
		})
	}
	report.Inventory.Coverage = model.Coverage{
		Complete:             true,
		InventoryComplete:    true,
		ReachabilityComplete: true,
		ManifestsDiscovered:  1,
		ManifestsParsed:      1,
		Dependencies:         1,
		DirectDependencies:   1,
		SourceFilesInspected: 1,
	}
	report.Stats = engine.Stats{
		Dependencies:       1,
		Findings:           len(report.Findings),
		BySeverity:         map[string]int{"high": len(report.Findings)},
		BySource:           map[string]int{"sca": len(report.Findings)},
		Reachable:          len(report.Findings),
		Reachability:       map[string]int{"symbol": len(report.Findings)},
		ReachabilityStates: map[string]int{"confirmed": len(report.Findings)},
		DurationMS:         5,
	}
	return report
}

func TestSaveScanAndQuery(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()
	target := "repo-" + uuid.NewString()

	scanID, err := st.SaveScan(ctx, target, sampleReport(target, "fp-a", "fp-b"), "test")
	if err != nil {
		t.Fatalf("SaveScan: %v", err)
	}
	summaries, err := st.ListScans(ctx, target, 10)
	if err != nil {
		t.Fatalf("ListScans: %v", err)
	}
	if len(summaries) != 1 || summaries[0].ID != scanID {
		t.Fatalf("scans: %+v", summaries)
	}
	if summaries[0].Findings != 2 || summaries[0].Dependencies != 1 || summaries[0].Reachable != 2 {
		t.Errorf("summary counters: %+v", summaries[0])
	}
	if summaries[0].BySeverity["high"] != 2 {
		t.Errorf("by severity: %+v", summaries[0].BySeverity)
	}
	if summaries[0].Reachability["symbol"] != 2 {
		t.Errorf("reachability summary: %+v", summaries[0].Reachability)
	}
	if summaries[0].ReachabilityStates["confirmed"] != 2 {
		t.Errorf("reachability states summary: %+v", summaries[0].ReachabilityStates)
	}
	if !summaries[0].Coverage.InventoryComplete {
		t.Errorf("coverage summary: %+v", summaries[0].Coverage)
	}
	if summaries[0].SchemaVersion != engine.ReportSchemaVersion || summaries[0].EngineVersion != "test" {
		t.Errorf("versions: schema=%d engine=%q", summaries[0].SchemaVersion, summaries[0].EngineVersion)
	}

	summary, err := st.GetScan(ctx, scanID)
	if err != nil || summary.ID != scanID {
		t.Fatalf("GetScan: %+v %v", summary, err)
	}

	findings, err := st.ScanFindings(ctx, scanID)
	if err != nil || len(findings) != 2 {
		t.Fatalf("ScanFindings: %d %v", len(findings), err)
	}
	if findings[0].Package == nil || findings[0].Package.PURL != "pkg:npm/lodash@4.17.20" {
		t.Errorf("package roundtrip: %+v", findings[0].Package)
	}
	if findings[0].Reachability != model.ReachabilitySymbol {
		t.Errorf("reachability roundtrip: %q", findings[0].Reachability)
	}
	if findings[0].ReachabilityState != model.ReachabilityConfirmed ||
		findings[0].PriorityExplanation == "" || findings[0].DependencyScope != model.ScopeProduction {
		t.Errorf("finding payload roundtrip: %+v", findings[0])
	}

	deps, err := st.ScanDependencies(ctx, scanID)
	if err != nil || len(deps) != 1 || deps[0].Name != "lodash" {
		t.Fatalf("ScanDependencies: %+v %v", deps, err)
	}
	edges, err := st.ScanEdges(ctx, scanID)
	if err != nil || len(edges) != 1 || edges[0].To != "pkg:npm/left-pad@1.3.0" {
		t.Fatalf("ScanEdges: %+v %v", edges, err)
	}
}

func TestSaveScanConvergesFindings(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()
	target := "repo-" + uuid.NewString()

	for i := 0; i < 2; i++ {
		if _, err := st.SaveScan(ctx, target, sampleReport(target, "fp-a", "fp-b"), "test"); err != nil {
			t.Fatalf("SaveScan %d: %v", i, err)
		}
	}
	var count int
	if err := st.pool.QueryRow(ctx, `SELECT count(*) FROM findings WHERE target = $1`, target).Scan(&count); err != nil {
		t.Fatalf("count findings: %v", err)
	}
	if count != 2 {
		t.Fatalf("findings must be deduplicated by fingerprint, got %d", count)
	}
	var linked int
	if err := st.pool.QueryRow(ctx, `
		SELECT count(*) FROM scan_findings sf
		JOIN scans s ON s.id = sf.scan_id
		WHERE s.target = $1`, target).Scan(&linked); err != nil {
		t.Fatalf("count links: %v", err)
	}
	if linked != 4 {
		t.Fatalf("each scan must link its findings, got %d links", linked)
	}
}

func TestDiffScans(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()
	target := "repo-" + uuid.NewString()

	first, err := st.SaveScan(ctx, target, sampleReport(target, "fp-a", "fp-b"), "test")
	if err != nil {
		t.Fatal(err)
	}
	second, err := st.SaveScan(ctx, target, sampleReport(target, "fp-b", "fp-c"), "test")
	if err != nil {
		t.Fatal(err)
	}
	diff, err := st.Diff(ctx, first, second)
	if err != nil {
		t.Fatalf("Diff: %v", err)
	}
	if len(diff.New) != 1 || diff.New[0] != "fp-c" {
		t.Errorf("new: %+v", diff.New)
	}
	if len(diff.Resolved) != 1 || diff.Resolved[0] != "fp-a" {
		t.Errorf("resolved: %+v", diff.Resolved)
	}
	if len(diff.Persistent) != 1 || diff.Persistent[0] != "fp-b" {
		t.Errorf("persistent: %+v", diff.Persistent)
	}
}

func TestFindingsFilters(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()
	target := "repo-" + uuid.NewString()
	if _, err := st.SaveScan(ctx, target, sampleReport(target, "fp-a"), "test"); err != nil {
		t.Fatal(err)
	}
	all, err := st.Findings(ctx, target, "", "", 10)
	if err != nil || len(all) != 1 {
		t.Fatalf("all findings: %d %v", len(all), err)
	}
	high, err := st.Findings(ctx, target, "high", "", 10)
	if err != nil || len(high) != 1 {
		t.Fatalf("high findings: %d %v", len(high), err)
	}
	none, err := st.Findings(ctx, target, "critical", "", 10)
	if err != nil || len(none) != 0 {
		t.Fatalf("critical findings: %d %v", len(none), err)
	}
	secrets, err := st.Findings(ctx, target, "", "secrets", 10)
	if err != nil || len(secrets) != 0 {
		t.Fatalf("secret findings: %d %v", len(secrets), err)
	}
}

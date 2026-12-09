package engine

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/rastor-sec/engine/internal/govulncheck"
	"github.com/rastor-sec/engine/internal/model"
)

func goFinding(purl string) model.Finding {
	return model.Finding{
		Fingerprint:  "fp-1",
		Source:       model.SourceSCA,
		Type:         model.TypeVulnerableDependency,
		Title:        "GO-2026-0001 in github.com/go-chi/chi/v5",
		Severity:     model.SeverityHigh,
		Direct:       true,
		Priority:     88,
		ExternalRefs: []string{"CVE-2026-11111", "GHSA-aaaa-bbbb-cccc"},
		Package: &model.PackageRef{
			Ecosystem: model.EcosystemGo,
			Name:      "github.com/go-chi/chi/v5",
			Version:   "v5.5.0",
			PURL:      purl,
		},
		Evidence: map[string]any{"package": "github.com/go-chi/chi/v5"},
	}
}

func hit() govulncheck.Finding {
	return govulncheck.Finding{
		OSVID:    "GO-2026-0001",
		Aliases:  []string{"CVE-2026-11111"},
		Module:   "github.com/go-chi/chi/v5",
		Package:  "github.com/go-chi/chi/v5/middleware",
		Function: "middleware.Foo",
		CallPath: []string{"main", "middleware.Foo"},
	}
}

func TestApplySymbolReachability(t *testing.T) {
	purl := "pkg:golang/github.com/go-chi/chi/v5@v5.5.0"
	findings := []model.Finding{goFinding(purl)}

	matched := applySymbolReachability(findings, []govulncheck.Finding{hit()})
	if matched != 1 {
		t.Fatalf("matched: %d", matched)
	}
	f := findings[0]
	if f.Reachable == nil || !*f.Reachable {
		t.Fatal("finding must be marked reachable")
	}
	if f.Reachability != model.ReachabilitySymbol {
		t.Fatalf("evidence: %q", f.Reachability)
	}
	if f.Evidence["symbol"] != "middleware.Foo" {
		t.Errorf("symbol evidence: %+v", f.Evidence)
	}
	if f.Evidence["call_path"] != "main -> middleware.Foo" {
		t.Errorf("call path evidence: %+v", f.Evidence)
	}
	// high(80) * direct(1.10) * confirmed(1.15) = 101 -> capped 100.
	if f.Priority != 100 {
		t.Fatalf("priority: %d", f.Priority)
	}
	if f.ReachabilityState != model.ReachabilityConfirmed || f.ReachabilityConfidence != model.ConfidenceHigh {
		t.Fatalf("state: %q confidence: %q", f.ReachabilityState, f.ReachabilityConfidence)
	}
	if f.PriorityExplanation == "" || len(f.PriorityFactors) == 0 {
		t.Fatal("priority must be explainable")
	}
}

func TestAddUnmatchedGovulncheckStdlib(t *testing.T) {
	findings := []model.Finding{goFinding("pkg:golang/github.com/go-chi/chi/v5@v5.5.0")}
	hits := []govulncheck.Finding{
		// Matches the existing finding by alias: must not be duplicated.
		{OSVID: "GO-2026-0001", Aliases: []string{"CVE-2026-11111"}, Module: "github.com/go-chi/chi/v5", Function: "middleware.Foo", CallPath: []string{"main", "middleware.Foo"}},
		// Stdlib finding with no matching SCA record: must become a finding.
		{OSVID: "GO-2026-0003", Aliases: []string{"CVE-2026-22222"}, Summary: "Improper input validation in archive/zip", Module: "stdlib", Version: "v1.27.0", Function: "OpenReader", CallPath: []string{"main", "OpenReader"}},
	}
	out, added := addUnmatchedGovulncheck(findings, hits)
	if added != 1 || len(out) != 2 {
		t.Fatalf("added=%d out=%d", added, len(out))
	}
	addedFinding := out[1]
	if addedFinding.Package == nil || addedFinding.Package.Name != "stdlib" || addedFinding.Package.Version != "v1.27.0" || addedFinding.Package.PURL != "pkg:golang/stdlib@v1.27.0" {
		t.Fatalf("package: %+v", addedFinding.Package)
	}
	if addedFinding.Reachability != model.ReachabilitySymbol || addedFinding.Reachable == nil || !*addedFinding.Reachable {
		t.Fatalf("evidence: %+v", addedFinding)
	}
	if addedFinding.Evidence["symbol"] != "OpenReader" || addedFinding.Evidence["call_path"] != "main -> OpenReader" {
		t.Fatalf("evidence: %+v", addedFinding.Evidence)
	}
	if addedFinding.Severity != model.SeverityUnknown {
		t.Fatalf("missing CVSS must be labelled unknown, got %q", addedFinding.Severity)
	}
}

func TestAddUnmatchedGovulncheckRequiresSameModule(t *testing.T) {
	existing := goFinding("pkg:golang/github.com/go-chi/chi/v5@v5.5.0")
	existing.ExternalRefs = []string{"GO-2026-0001", "CVE-2026-11111"}
	other := govulncheck.Finding{
		OSVID:    "GO-2026-0001",
		Aliases:  []string{"CVE-2026-11111"},
		Module:   "github.com/other/module",
		Function: "Do",
		CallPath: []string{"main", "Do"},
	}
	out, added := addUnmatchedGovulncheck([]model.Finding{existing}, []govulncheck.Finding{other})
	if added != 1 || len(out) != 2 {
		t.Fatalf("a shared CVE alias in another module must not suppress the hit: added=%d out=%d", added, len(out))
	}
	if out[1].Package == nil || out[1].Package.Name != "github.com/other/module" {
		t.Fatalf("added finding package: %+v", out[1].Package)
	}
}

func TestGoModulePresentAcceptsWorkspace(t *testing.T) {
	root := t.TempDir()
	if goModulePresent(root) {
		t.Fatal("empty dir must not look like a Go workspace")
	}
	if err := os.WriteFile(filepath.Join(root, "go.work"), []byte("go 1.27\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if !goModulePresent(root) {
		t.Fatal("go.work must enable govulncheck")
	}
}

func TestGoModuleDirsFindsNestedModules(t *testing.T) {
	root := t.TempDir()
	manifests := []string{
		"backend/go.mod",
		"backend/go.sum",
		"services/api/go.mod",
		"README.md",
	}
	got := goModuleDirs(root, manifests)
	want := []string{
		filepath.Join(root, "backend"),
		filepath.Join(root, "services", "api"),
	}
	if !slices.Equal(got, want) {
		t.Fatalf("module dirs: got %v, want %v", got, want)
	}

	if err := os.WriteFile(filepath.Join(root, "go.work"), []byte("go 1.27\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got = goModuleDirs(root, manifests)
	if !slices.Equal(got, []string{root}) {
		t.Fatalf("go.work must be the single entry point, got %v", got)
	}
}

func TestApplySymbolReachabilityRequiresReferenceMatch(t *testing.T) {
	purl := "pkg:golang/github.com/go-chi/chi/v5@v5.5.0"
	findings := []model.Finding{goFinding(purl)}
	mismatch := hit()
	mismatch.Aliases = []string{"CVE-2026-99999"}
	mismatch.OSVID = "GO-2026-9999"
	if matched := applySymbolReachability(findings, []govulncheck.Finding{mismatch}); matched != 0 {
		t.Fatal("unrelated vulnerability must not annotate the finding")
	}
	if findings[0].Reachable != nil {
		t.Fatal("unreachable finding must stay unchanged")
	}
}

func TestApplySymbolReachabilitySkipsNonGo(t *testing.T) {
	f := goFinding("pkg:golang/github.com/go-chi/chi/v5@v5.5.0")
	f.Package = &model.PackageRef{Ecosystem: model.EcosystemNPM, Name: "lodash", Version: "4.17.20", PURL: "pkg:npm/lodash@4.17.20"}
	findings := []model.Finding{f}
	if matched := applySymbolReachability(findings, []govulncheck.Finding{hit()}); matched != 0 {
		t.Fatal("non-Go findings must not be annotated")
	}
}

func TestApplySymbolReachabilityModuleLevelHit(t *testing.T) {
	purl := "pkg:golang/github.com/go-chi/chi/v5@v5.5.0"
	findings := []model.Finding{goFinding(purl)}
	moduleHit := hit()
	moduleHit.Function = ""
	moduleHit.CallPath = nil

	if matched := applySymbolReachability(findings, []govulncheck.Finding{moduleHit}); matched != 1 {
		t.Fatalf("matched: %d", matched)
	}
	f := findings[0]
	if f.Reachability != model.ReachabilityModule {
		t.Fatalf("module-level hit evidence: %q", f.Reachability)
	}
	if f.Reachable == nil || !*f.Reachable {
		t.Fatal("module-level hit is still positive reachability")
	}
	if f.Evidence["module_reachable"] != true {
		t.Fatalf("module evidence: %+v", f.Evidence)
	}
	// high(80) * direct(1.10) * probable(1.05) = 92.
	if f.Priority != 92 {
		t.Fatalf("priority: %d", f.Priority)
	}
	if f.ReachabilityState != model.ReachabilityProbable || f.ReachabilityConfidence != model.ConfidenceMedium {
		t.Fatalf("state: %q confidence: %q", f.ReachabilityState, f.ReachabilityConfidence)
	}
}

func TestPriorityByEvidence(t *testing.T) {
	cases := []struct {
		evidence model.ReachabilityEvidence
		want     int
	}{
		{model.ReachabilityUnknown, 88},
		{model.ReachabilitySymbol, 100},
		{model.ReachabilityModule, 92},
		{model.ReachabilityImport, 92},
		{model.ReachabilityNotUsed, 52},
	}
	for _, tc := range cases {
		if got := priority(model.SeverityHigh, true, tc.evidence); got != tc.want {
			t.Errorf("%s: got %d, want %d", tc.evidence, got, tc.want)
		}
	}
}

func TestGoModulePresent(t *testing.T) {
	root := t.TempDir()
	if goModulePresent(root) {
		t.Fatal("empty directory is not a Go module")
	}
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module example\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if !goModulePresent(root) {
		t.Fatal("go.mod must be detected")
	}
}

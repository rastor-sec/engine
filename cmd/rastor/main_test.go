package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/rastor-sec/engine/internal/engine"
)

// fakeOSV answers the two-step OSV protocol for lodash 4.17.20.
func fakeOSV(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/querybatch", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Queries []struct {
				Package struct {
					Name string `json:"name"`
				} `json:"package"`
				Version string `json:"version"`
			} `json:"queries"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		results := make([]map[string]any, 0, len(req.Queries))
		for _, q := range req.Queries {
			var vulns []map[string]any
			if q.Package.Name == "lodash" && q.Version == "4.17.20" {
				vulns = []map[string]any{{"id": "GHSA-35jh-r3h4-6jhm", "modified": "2026-01-01T00:00:00Z"}}
			}
			results = append(results, map[string]any{"vulns": vulns})
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
	})
	mux.HandleFunc("GET /v1/vulns/{id}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":      "GHSA-35jh-r3h4-6jhm",
			"aliases": []string{"CVE-2021-23337"},
			"summary": "Command injection in lodash",
			"severity": []map[string]any{{
				"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H",
			}},
			"affected": []map[string]any{{"ranges": []map[string]any{{
				"events": []map[string]any{{"introduced": "0"}, {"fixed": "4.17.21"}},
			}}}},
		})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// setupEnv points the engine at the fake OSV server and disables network
// scanners so CLI tests stay hermetic.
func setupEnv(t *testing.T, osvURL string) {
	t.Helper()
	t.Setenv("OSV_API_BASE_URL", osvURL)
	t.Setenv("SECRETS_ENABLED", "false")
	t.Setenv("THREAT_INTEL_ENABLED", "false")
	t.Setenv("GOVULNCHECK_ENABLED", "false")
	t.Setenv("JS_SYMBOLS_ENABLED", "false")
	t.Setenv("RASTOR_WORK_DIR", t.TempDir())
}

// writeProject creates a minimal npm project with a vulnerable lodash.
func writeProject(t *testing.T, extraSource string) string {
	t.Helper()
	root := t.TempDir()
	write := func(rel, content string) {
		t.Helper()
		path := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("package.json", `{"dependencies": {"lodash": "^4.17.0"}}`)
	write("package-lock.json", `{"lockfileVersion": 3, "packages": {
		"node_modules/lodash": {"version": "4.17.20"},
		"node_modules/transitive": {"version": "1.0.0"}
	}}`)
	if extraSource != "" {
		write("src/app.js", extraSource)
	}
	return root
}

func TestRunScanJSON(t *testing.T) {
	srv := fakeOSV(t)
	setupEnv(t, srv.URL)
	root := writeProject(t, "")
	out := filepath.Join(t.TempDir(), "report.json")

	err := runScan(context.Background(), []string{
		"--path", root, "--format", "json", "--out", out, "--no-cache", "--quiet",
	})
	if err != nil {
		t.Fatalf("runScan: %v", err)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var report engine.Report
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatalf("invalid report: %v", err)
	}
	if report.Stats.Dependencies != 2 {
		t.Fatalf("dependencies: %d", report.Stats.Dependencies)
	}
	if report.SchemaVersion != engine.ReportSchemaVersion {
		t.Fatalf("schema version: %d", report.SchemaVersion)
	}
	if report.EngineVersion != buildVersion() {
		t.Fatalf("engine version: %q", report.EngineVersion)
	}
	if report.Stats.Findings != 1 {
		t.Fatalf("findings: %d", report.Stats.Findings)
	}
	if report.Findings[0].FixVersion != "4.17.21" {
		t.Fatalf("fix version: %q", report.Findings[0].FixVersion)
	}
}

func TestExitCodeContract(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want int
	}{
		{"success", nil, exitSuccess},
		{"policy", fmt.Errorf("%w: blocking findings", errGateFailed), exitPolicy},
		{"usage", fmt.Errorf("%w: bad flag", errUsage), exitUsage},
		{"incomplete", fmt.Errorf("%w: missing lockfile", errIncomplete), exitIncomplete},
		{"runtime", errors.New("network failed"), exitRuntime},
		{"incomplete wins over policy", fmt.Errorf("%w: %v", errIncomplete, errGateFailed), exitIncomplete},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := exitCode(tc.err); got != tc.want {
				t.Fatalf("exitCode(%v) = %d, want %d", tc.err, got, tc.want)
			}
		})
	}
}

func TestBuildVersionNormalizesInjectedVersion(t *testing.T) {
	previous := version
	t.Cleanup(func() { version = previous })
	for _, tc := range []struct{ injected, want string }{
		{"1.2.3", "1.2.3"},
		{"v1.2.3", "1.2.3"},
	} {
		version = tc.injected
		if got := buildVersion(); got != tc.want {
			t.Fatalf("buildVersion() with %q = %q, want %q", tc.injected, got, tc.want)
		}
	}
}

func TestReadReportRejectsNewerSchema(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report.json")
	data := fmt.Sprintf(`{"schema_version": %d}`, engine.ReportSchemaVersion+1)
	if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := readReport(path); err == nil {
		t.Fatal("a report from a newer schema must be rejected instead of misread")
	}
}

func TestRunScanCycloneDX(t *testing.T) {
	srv := fakeOSV(t)
	setupEnv(t, srv.URL)
	root := writeProject(t, "")
	out := filepath.Join(t.TempDir(), "sbom.json")

	if err := runScan(context.Background(), []string{
		"--path", root, "--format", "cyclonedx", "--out", out, "--quiet",
	}); err != nil {
		t.Fatalf("runScan: %v", err)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var bom struct {
		Format  string `json:"bomFormat"`
		Version string `json:"specVersion"`
	}
	if err := json.Unmarshal(data, &bom); err != nil {
		t.Fatalf("invalid SBOM: %v", err)
	}
	if bom.Format != "CycloneDX" || bom.Version != "1.5" {
		t.Fatalf("unexpected SBOM: %+v", bom)
	}
}

func TestRunScanFailsWhenNoManifests(t *testing.T) {
	srv := fakeOSV(t)
	setupEnv(t, srv.URL)
	root := t.TempDir()
	out := filepath.Join(t.TempDir(), "report.json")

	err := runScan(context.Background(), []string{
		"--path", root, "--format", "json", "--out", out, "--no-cache", "--quiet",
	})
	if !errors.Is(err, errIncomplete) {
		t.Fatalf("an empty repository must be reported as incomplete, got %v", err)
	}
	data, readErr := os.ReadFile(out)
	if readErr != nil {
		t.Fatalf("artifact must still be written: %v", readErr)
	}
	var report engine.Report
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatal(err)
	}
	if report.Inventory.Coverage.InventoryComplete {
		t.Fatal("coverage must say the inventory is incomplete")
	}
}

func TestRunScanAllowsIncompleteExplicitly(t *testing.T) {
	srv := fakeOSV(t)
	setupEnv(t, srv.URL)
	root := t.TempDir()
	out := filepath.Join(t.TempDir(), "report.json")

	if err := runScan(context.Background(), []string{
		"--path", root, "--format", "json", "--out", out, "--no-cache", "--quiet", "--allow-incomplete",
	}); err != nil {
		t.Fatalf("--allow-incomplete must permit the scan: %v", err)
	}
}

func TestRunScanFailsWhenDeclaredDependenciesHaveNoLockfile(t *testing.T) {
	srv := fakeOSV(t)
	setupEnv(t, srv.URL)
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "package.json"),
		[]byte(`{"dependencies": {"lodash": "^4.17.0"}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "report.json")

	err := runScan(context.Background(), []string{
		"--path", root, "--format", "json", "--out", out, "--no-cache", "--quiet",
	})
	if !errors.Is(err, errIncomplete) {
		t.Fatalf("unresolved declared dependencies must be incomplete, got %v", err)
	}
	data, _ := os.ReadFile(out)
	var report engine.Report
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatal(err)
	}
	if report.Inventory.Coverage.InventoryComplete {
		t.Fatal("coverage must be incomplete without a lockfile")
	}
}

func TestRunScanFailsWhenLockfileIsBroken(t *testing.T) {
	srv := fakeOSV(t)
	setupEnv(t, srv.URL)
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "package-lock.json"),
		[]byte(`{"lockfileVersion": 3, "packages": `), 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "report.json")

	err := runScan(context.Background(), []string{
		"--path", root, "--format", "json", "--out", out, "--no-cache", "--quiet",
	})
	if !errors.Is(err, errIncomplete) {
		t.Fatalf("a broken lockfile must be incomplete, got %v", err)
	}
}

func TestRunScanInvalidFormat(t *testing.T) {
	if err := runScan(context.Background(), []string{"--path", ".", "--format", "xml"}); err == nil {
		t.Fatal("invalid format must fail")
	}
}

func TestRunScanMissingPath(t *testing.T) {
	if err := runScan(context.Background(), []string{"--path", filepath.Join(t.TempDir(), "missing")}); err == nil {
		t.Fatal("missing path must fail")
	}
}

func TestRunScanPolicyGate(t *testing.T) {
	srv := fakeOSV(t)
	setupEnv(t, srv.URL)
	root := writeProject(t, "")
	policyPath := filepath.Join(t.TempDir(), ".rastor.yml")
	if err := os.WriteFile(policyPath, []byte("version: 1\nfail_on: [high]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	err := runScan(context.Background(), []string{
		"--path", root, "--policy", policyPath, "--format", "json",
		"--out", filepath.Join(t.TempDir(), "report.json"), "--no-cache", "--quiet",
	})
	if !errors.Is(err, errGateFailed) {
		t.Fatalf("expected the policy gate to fail, got %v", err)
	}
}

func TestRunScanPolicyPasses(t *testing.T) {
	srv := fakeOSV(t)
	setupEnv(t, srv.URL)
	root := writeProject(t, "")
	policyPath := filepath.Join(t.TempDir(), ".rastor.yml")
	if err := os.WriteFile(policyPath, []byte("version: 1\nfail_on: [critical]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	err := runScan(context.Background(), []string{
		"--path", root, "--policy", policyPath, "--format", "json",
		"--out", filepath.Join(t.TempDir(), "report.json"), "--no-cache", "--quiet",
	})
	if err != nil {
		t.Fatalf("high severity must not block a critical-only gate: %v", err)
	}
}

func TestRunScanAcceptsCommaSeparatedExcludes(t *testing.T) {
	srv := fakeOSV(t)
	setupEnv(t, srv.URL)
	root := writeProject(t, "")
	// A fixture directory with its own vulnerable project.
	fixtureDir := filepath.Join(root, "fixtures")
	if err := os.MkdirAll(fixtureDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fixtureDir, "package-lock.json"),
		[]byte(`{"lockfileVersion": 3, "packages": {"node_modules/lodash": {"version": "4.17.20"}}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "report.json")
	if err := runScan(context.Background(), []string{
		"--path", root, "--exclude", "fixtures,other", "--format", "json",
		"--out", out, "--no-cache", "--quiet",
	}); err != nil {
		t.Fatalf("runScan: %v", err)
	}
	data, _ := os.ReadFile(out)
	var report engine.Report
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatal(err)
	}
	if report.Stats.Dependencies != 2 {
		t.Fatalf("excluded fixture must not add dependencies: %d", report.Stats.Dependencies)
	}
}

func TestRunScanBaseline(t *testing.T) {
	srv := fakeOSV(t)
	setupEnv(t, srv.URL)
	root := writeProject(t, "")
	out1 := filepath.Join(t.TempDir(), "baseline.json")
	if err := runScan(context.Background(), []string{
		"--path", root, "--format", "json", "--out", out1, "--no-cache", "--quiet",
	}); err != nil {
		t.Fatalf("baseline scan: %v", err)
	}
	out2 := filepath.Join(t.TempDir(), "current.json")
	if err := runScan(context.Background(), []string{
		"--path", root, "--format", "json", "--out", out2, "--baseline", out1, "--no-cache", "--quiet",
	}); err != nil {
		t.Fatalf("baseline comparison: %v", err)
	}
	data, _ := os.ReadFile(out2)
	var report engine.Report
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatal(err)
	}
	if report.Stats.Findings != 0 {
		t.Fatalf("baseline must filter persistent findings: %d", report.Stats.Findings)
	}
	if report.Diff == nil || len(report.Diff.Persistent) != 1 {
		t.Fatalf("diff: %+v", report.Diff)
	}
}

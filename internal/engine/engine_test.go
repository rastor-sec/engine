package engine

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rastor-sec/engine/internal/config"
	"github.com/rastor-sec/engine/internal/model"
)

func writeFile(t *testing.T, root, rel, content string) {
	t.Helper()
	path := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// fakeOSV responds with a vulnerable lodash entry and nothing else.
func fakeOSV(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
				vulns = []map[string]any{{
					"id":      "GHSA-35jh-r3h4-6jhm",
					"aliases": []string{"CVE-2021-23337"},
					"summary": "Command injection in lodash",
					"severity": []map[string]any{{
						"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H",
					}},
					"affected": []map[string]any{{
						"ranges": []map[string]any{{
							"events": []map[string]any{{"introduced": "0"}, {"fixed": "4.17.21"}},
						}},
					}},
				}}
			}
			results = append(results, map[string]any{"vulns": vulns})
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
	}))
	t.Cleanup(srv.Close)
	return srv
}

func testConfig(t *testing.T, osvURL string) config.Config {
	t.Helper()
	cfg := config.Default()
	cfg.OSVAPIBaseURL = osvURL
	cfg.WorkDir = t.TempDir()
	// Tests must not depend on external threat-intel feeds.
	cfg.ThreatIntelEnabled = false
	return cfg
}

func TestScanEnrichesWithThreatIntel(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "package.json", `{"dependencies": {"lodash": "^4.17.0"}}`)
	writeFile(t, root, "package-lock.json", `{"lockfileVersion": 3, "packages": {
		"node_modules/lodash": {"version": "4.17.20"}
	}}`)
	osvSrv := fakeOSV(t)

	epssSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": []map[string]string{{"cve": "CVE-2021-23337", "epss": "0.72"}},
		})
	}))
	t.Cleanup(epssSrv.Close)
	kevSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"vulnerabilities": []map[string]string{{"cveID": "CVE-2021-23337"}},
		})
	}))
	t.Cleanup(kevSrv.Close)

	cfg := testConfig(t, osvSrv.URL)
	cfg.ThreatIntelEnabled = true
	cfg.EPSSAPIBaseURL = epssSrv.URL
	cfg.KEVFeedURL = kevSrv.URL

	report, err := NewWithCache(cfg, nil).Scan(context.Background(), root, nil)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if len(report.Findings) != 1 {
		t.Fatalf("findings: %d", len(report.Findings))
	}
	f := report.Findings[0]
	if f.EPSS == nil || *f.EPSS != 0.72 {
		t.Errorf("EPSS: %v", f.EPSS)
	}
	if !f.KEV {
		t.Error("KEV flag must be set")
	}
	// 88 (high+direct) -> KEV floor 95 -> EPSS 0.72 escalation 109 -> capped 100.
	if f.Priority != 100 {
		t.Errorf("priority: %d", f.Priority)
	}
	if report.Stats.KEVFindings != 1 || report.Stats.EPSSHigh != 1 {
		t.Errorf("stats: %+v", report.Stats)
	}
}

func TestScanWarnsWhenGitleaksMissing(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "requirements.txt", "flask==2.2.5\n")
	srv := fakeOSV(t)
	cfg := testConfig(t, srv.URL)
	cfg.GitleaksPath = filepath.Join(t.TempDir(), "no-such-gitleaks")
	report, err := NewWithCache(cfg, nil).Scan(context.Background(), root, nil)
	if err != nil {
		t.Fatalf("missing gitleaks must not fail the scan: %v", err)
	}
	found := false
	for _, w := range report.Warnings {
		if strings.Contains(w, "secrets scanning skipped") {
			found = true
		}
	}
	if !found {
		t.Fatalf("a missing gitleaks binary must be reported explicitly: %+v", report.Warnings)
	}
}

func TestScanSkipsSecretsWhenDisabled(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "requirements.txt", "flask==2.2.5\n")
	srv := fakeOSV(t)
	cfg := testConfig(t, srv.URL)
	cfg.SecretsEnabled = false
	cfg.GitleaksPath = filepath.Join(t.TempDir(), "no-such-gitleaks")
	report, err := NewWithCache(cfg, nil).Scan(context.Background(), root, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Warnings) != 0 {
		t.Fatalf("disabled secrets scanning must not warn: %+v", report.Warnings)
	}
}

func TestScanAnnotatesReachability(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "package.json", `{"dependencies": {"lodash": "^4.17.0"}}`)
	writeFile(t, root, "package-lock.json", `{"lockfileVersion": 3, "packages": {
		"node_modules/lodash": {"version": "4.17.20"}
	}}`)
	writeFile(t, root, "src/app.js", "const _ = require('lodash')\n")
	srv := fakeOSV(t)
	report, err := NewWithCache(testConfig(t, srv.URL), nil).Scan(context.Background(), root, nil)
	if err != nil {
		t.Fatal(err)
	}
	// The fake OSV reports GHSA-35jh (lodash/template) for lodash 4.17.20.
	// src/app.js imports lodash but never calls the affected symbol, so the
	// curated symbol analysis marks the finding not reachable.
	var lodash *model.Finding
	for i := range report.Findings {
		if report.Findings[i].Package != nil && report.Findings[i].Package.Name == "lodash" {
			lodash = &report.Findings[i]
		}
	}
	if lodash == nil {
		t.Fatal("lodash finding missing")
	}
	if lodash.Reachable == nil || *lodash.Reachable {
		t.Fatalf("unused template must be not reachable: %+v", lodash.Reachable)
	}
	if lodash.Reachability != model.ReachabilityNotUsed {
		t.Fatalf("evidence: %q", lodash.Reachability)
	}
	if report.Stats.Reachability["not_used"] != 1 || report.Stats.Reachable != 0 {
		t.Fatalf("reachability stats: %+v", report.Stats)
	}
	if lodash.Evidence["symbol_source"] != "curated" {
		t.Fatalf("symbol evidence: %+v", lodash.Evidence)
	}
	// high(80) * direct(1.10) * not-used(0.60) * fix(1.05) = 54.
	if lodash.Priority != 54 {
		t.Fatalf("priority: %d", lodash.Priority)
	}
	if lodash.ReachabilityState != model.ReachabilityNotReachable {
		t.Fatalf("state: %q", lodash.ReachabilityState)
	}
	if report.Stats.SymbolFindings != 1 {
		t.Fatalf("symbol stats: %d", report.Stats.SymbolFindings)
	}
}

func TestScanDownweightsUnusedVulnerablePackage(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "package.json", `{"dependencies": {"lodash": "^4.17.0"}}`)
	writeFile(t, root, "package-lock.json", `{"lockfileVersion": 3, "packages": {
		"node_modules/lodash": {"version": "4.17.20"}
	}}`)
	writeFile(t, root, "src/app.js", "const x = require('left-pad')\n")
	srv := fakeOSV(t)
	report, err := NewWithCache(testConfig(t, srv.URL), nil).Scan(context.Background(), root, nil)
	if err != nil {
		t.Fatal(err)
	}
	f := report.Findings[0]
	if f.Reachable == nil || *f.Reachable {
		t.Fatalf("unused package must be reachable=false: %+v", f.Reachable)
	}
	if f.Reachability != model.ReachabilityNotImported {
		t.Fatalf("evidence: %q", f.Reachability)
	}
	// high(80) * direct(1.10) * not-imported(0.60) * fix(1.05) = 54.
	if f.Priority != 54 {
		t.Fatalf("priority: %d", f.Priority)
	}
}

func TestScanKeepsUnknownReachabilityWhenNoSources(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "requirements.txt", "flask==2.2.5\n")
	srv := fakeOSV(t)
	report, err := NewWithCache(testConfig(t, srv.URL), nil).Scan(context.Background(), root, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range report.Findings {
		if f.Reachable != nil {
			t.Fatalf("without source files reachability must remain unknown: %+v", f)
		}
		if f.Reachability != model.ReachabilityUnknown {
			t.Fatalf("evidence must be unknown: %q", f.Reachability)
		}
	}
}

func TestScanProducesFindings(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "package.json", `{"dependencies": {"lodash": "^4.17.0"}}`)
	writeFile(t, root, "package-lock.json", `{"lockfileVersion": 3, "packages": {
		"node_modules/lodash": {"version": "4.17.20"},
		"node_modules/clean": {"version": "1.0.0"}
	}}`)

	srv := fakeOSV(t)
	engine := NewWithCache(testConfig(t, srv.URL), nil)
	report, err := engine.Scan(context.Background(), root, nil)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if report.Stats.Dependencies != 2 || report.Stats.Findings != 1 {
		t.Fatalf("stats: %+v", report.Stats)
	}
	f := report.Findings[0]
	if f.Source != model.SourceSCA || f.Type != model.TypeVulnerableDependency {
		t.Errorf("finding source/type: %+v", f)
	}
	if f.Severity != model.SeverityHigh {
		t.Errorf("severity: %s", f.Severity)
	}
	if f.CVSSScore == nil || *f.CVSSScore != 7.2 {
		t.Errorf("CVSS score: %v", f.CVSSScore)
	}
	if f.FixVersion != "4.17.21" {
		t.Errorf("fix version: %q", f.FixVersion)
	}
	if len(f.ExternalRefs) == 0 || f.ExternalRefs[0] != "CVE-2021-23337" {
		t.Errorf("external refs must lead with the CVE: %+v", f.ExternalRefs)
	}
	if f.Package == nil || f.Package.PURL != "pkg:npm/lodash@4.17.20" {
		t.Errorf("package ref: %+v", f.Package)
	}
	if f.Priority != 92 { // high base 80, direct +10%, fix available +5%
		t.Errorf("priority: %d", f.Priority)
	}
	if f.Fingerprint == "" || len(f.Fingerprint) != 32 {
		t.Errorf("fingerprint: %q", f.Fingerprint)
	}
	if f.Evidence["file"] != "package-lock.json" {
		t.Errorf("evidence file: %v", f.Evidence)
	}
	if report.Stats.BySeverity["high"] != 1 {
		t.Errorf("by severity: %+v", report.Stats.BySeverity)
	}
}

func TestScanReportsIncompleteInventory(t *testing.T) {
	root := t.TempDir()
	srv := fakeOSV(t)
	report, err := NewWithCache(testConfig(t, srv.URL), nil).Scan(context.Background(), root, nil)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if report.Inventory.Coverage.InventoryComplete {
		t.Fatalf("an empty repository must be incomplete: %+v", report.Inventory.Coverage)
	}
	if len(report.Warnings) == 0 {
		t.Fatal("incompleteness must be surfaced as a warning")
	}
}

func TestScanInventoriesPNPM9(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "pnpm-lock.yaml", `lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      express:
        specifier: ^4.19.2
        version: 4.19.2
packages:
  accepts@1.3.8:
    resolution: {integrity: sha512-a}
  express@4.19.2:
    resolution: {integrity: sha512-b}
snapshots:
  accepts@1.3.8: {}
  express@4.19.2:
    dependencies:
      accepts: 1.3.8
`)
	writeFile(t, root, "src/app.js", "const express = require('express')\nexpress()\n")
	srv := fakeOSV(t)
	report, err := NewWithCache(testConfig(t, srv.URL), nil).Scan(context.Background(), root, nil)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if report.Stats.Dependencies != 2 {
		t.Fatalf("pnpm 9 dependencies: %d %+v", report.Stats.Dependencies, report.Inventory.Dependencies)
	}
	if !report.Inventory.Coverage.InventoryComplete {
		t.Fatalf("coverage: %+v", report.Inventory.Coverage)
	}
	if report.Inventory.Coverage.SourceFilesInspected != 1 {
		t.Fatalf("source coverage: %+v", report.Inventory.Coverage)
	}
}

func TestScanFailsLoudlyWhenOSVUnavailable(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "requirements.txt", "flask==2.2.5\n")
	engine := NewWithCache(testConfig(t, "http://127.0.0.1:1"), nil)
	if _, err := engine.Scan(context.Background(), root, nil); err == nil {
		t.Fatal("a failed vulnerability lookup must fail the scan")
	}
}

func TestScanIsDeterministic(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "requirements.txt", "flask==2.2.5\n")
	srv := fakeOSV(t)
	cfg := testConfig(t, srv.URL)
	cfg.OSVCacheTTL = 0

	first, err := NewWithCache(cfg, nil).Scan(context.Background(), root, nil)
	if err != nil {
		t.Fatal(err)
	}
	second, err := NewWithCache(cfg, nil).Scan(context.Background(), root, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(first.Findings) != len(second.Findings) {
		t.Fatalf("findings differ across runs")
	}
	for i := range first.Findings {
		if first.Findings[i].Fingerprint != second.Findings[i].Fingerprint {
			t.Fatalf("fingerprints must be stable: %q vs %q",
				first.Findings[i].Fingerprint, second.Findings[i].Fingerprint)
		}
	}
}

func TestScanExcludesAreHonored(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "package-lock.json", `{"lockfileVersion": 3, "packages": {
		"node_modules/lodash": {"version": "4.17.20"}
	}}`)
	writeFile(t, root, "fixtures/package-lock.json", `{"lockfileVersion": 3, "packages": {
		"node_modules/lodash": {"version": "4.17.20"}
	}}`)
	srv := fakeOSV(t)
	report, err := NewWithCache(testConfig(t, srv.URL), nil).Scan(context.Background(), root, []string{"fixtures"})
	if err != nil {
		t.Fatal(err)
	}
	if report.Stats.Dependencies != 1 {
		t.Fatalf("excluded fixture must not be inventoried: %+v", report.Stats)
	}
}

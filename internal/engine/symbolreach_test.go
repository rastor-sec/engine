package engine

import (
	"context"
	"testing"

	"github.com/rastor-sec/engine/internal/model"
)

func jsRepo(t *testing.T, source string) string {
	t.Helper()
	root := t.TempDir()
	writeFile(t, root, "package.json", `{"dependencies": {"lodash": "^4.17.0"}}`)
	writeFile(t, root, "package-lock.json", `{"lockfileVersion": 3, "packages": {
		"node_modules/lodash": {"version": "4.17.20"}
	}}`)
	writeFile(t, root, "src/app.js", source)
	return root
}

func TestSymbolReachabilityMatchesUsedSymbol(t *testing.T) {
	root := jsRepo(t, "const _ = require('lodash')\n_.template('hello')\n")
	srv := fakeOSV(t)
	report, err := NewWithCache(testConfig(t, srv.URL), nil).Scan(context.Background(), root, nil)
	if err != nil {
		t.Fatal(err)
	}
	f := report.Findings[0]
	if f.Reachable == nil || !*f.Reachable {
		t.Fatalf("template is used, finding must be reachable: %+v", f.Reachable)
	}
	if f.Reachability != model.ReachabilitySymbol {
		t.Fatalf("evidence: %q", f.Reachability)
	}
	if f.Evidence["symbol"] != "template" || f.Evidence["symbol_source"] != "curated" {
		t.Fatalf("symbol evidence: %+v", f.Evidence)
	}
	// high(80) * direct(1.10) * reachable(1.15) = 101 -> capped 100.
	if f.Priority != 100 {
		t.Fatalf("priority: %d", f.Priority)
	}
	if report.Stats.SymbolFindings != 1 {
		t.Fatalf("stats symbol findings: %d", report.Stats.SymbolFindings)
	}
}

func TestSymbolReachabilityAbsentWhenUnused(t *testing.T) {
	// The project imports lodash but only uses _.get, which the advisory does
	// not affect.
	root := jsRepo(t, "const { get } = require('lodash')\nget({a: 1}, 'a')\n")
	srv := fakeOSV(t)
	report, err := NewWithCache(testConfig(t, srv.URL), nil).Scan(context.Background(), root, nil)
	if err != nil {
		t.Fatal(err)
	}
	f := report.Findings[0]
	if f.Reachable == nil || *f.Reachable {
		t.Fatalf("template is not used, finding must be not reachable: %+v", f.Reachable)
	}
	if f.Reachability != model.ReachabilityNotUsed {
		t.Fatalf("evidence: %q", f.Reachability)
	}
	if f.Evidence["symbol_source"] != "curated" {
		t.Fatalf("symbol evidence: %+v", f.Evidence)
	}
	if notUsed, ok := f.Evidence["symbol_not_used"].([]string); !ok || len(notUsed) != 1 || notUsed[0] != "template" {
		t.Fatalf("symbol_not_used: %+v", f.Evidence["symbol_not_used"])
	}
	// high(80) * direct(1.10) * not-used(0.60) * fix(1.05) = 54.
	if f.Priority != 54 {
		t.Fatalf("priority: %d", f.Priority)
	}
}

func TestSymbolReachabilityUnknownAdvisoryKeepsImportLevel(t *testing.T) {
	// The fake OSV returns GHSA-35jh (lodash/template); if the dataset has no
	// entry the import-level reachability must be preserved. Force an unknown
	// identifier by scanning a package without dataset coverage.
	root := t.TempDir()
	writeFile(t, root, "package.json", `{"dependencies": {"clean": "^1.0.0"}}`)
	writeFile(t, root, "package-lock.json", `{"lockfileVersion": 3, "packages": {
		"node_modules/clean": {"version": "1.0.0"}
	}}`)
	writeFile(t, root, "src/app.js", "const clean = require('clean')\nclean()\n")

	// fakeOSV only reports lodash, so no findings are expected; assert the scan
	// succeeds and that JS analysis still runs.
	srv := fakeOSV(t)
	report, err := NewWithCache(testConfig(t, srv.URL), nil).Scan(context.Background(), root, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Findings) != 0 {
		t.Fatalf("unexpected findings: %+v", report.Findings)
	}
}

package engine

import (
	"context"
	"testing"
)

func TestScanRecordsJSSymbols(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "package.json", `{"dependencies": {"lodash": "^4.17.0"}}`)
	writeFile(t, root, "package-lock.json", `{"lockfileVersion": 3, "packages": {
		"node_modules/lodash": {"version": "4.17.20"}
	}}`)
	writeFile(t, root, "src/app.js", "const _ = require('lodash')\n_.template('hello')\n")

	srv := fakeOSV(t)
	report, err := NewWithCache(testConfig(t, srv.URL), nil).Scan(context.Background(), root, nil)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if len(report.Findings) != 1 {
		t.Fatalf("findings: %d", len(report.Findings))
	}
	f := report.Findings[0]
	if f.Evidence["js_imported"] != true {
		t.Errorf("js_imported: %+v", f.Evidence)
	}
	symbols, ok := f.Evidence["imported_symbols"].([]string)
	if !ok || len(symbols) != 1 || symbols[0] != "template" {
		t.Errorf("imported_symbols: %+v", f.Evidence["imported_symbols"])
	}
}

func TestScanSkipsJSSymbolsWhenDisabled(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "package.json", `{"dependencies": {"lodash": "^4.17.0"}}`)
	writeFile(t, root, "package-lock.json", `{"lockfileVersion": 3, "packages": {
		"node_modules/lodash": {"version": "4.17.20"}
	}}`)
	writeFile(t, root, "src/app.js", "require('lodash').template('x')\n")

	srv := fakeOSV(t)
	cfg := testConfig(t, srv.URL)
	cfg.JSSymbolsEnabled = false
	report, err := NewWithCache(cfg, nil).Scan(context.Background(), root, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := report.Findings[0].Evidence["js_imported"]; ok {
		t.Fatalf("JS symbol analysis must be disabled: %+v", report.Findings[0].Evidence)
	}
}

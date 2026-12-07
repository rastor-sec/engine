package engine

import (
	"context"
	"testing"

	"github.com/rastor-sec/engine/internal/model"
	"github.com/rastor-sec/engine/internal/vulnsymbols"
)

func TestSymbolConfirmationDistrustsAssistedMappings(t *testing.T) {
	human := vulnsymbols.Entry{Package: "lodash", Aliases: []string{"CVE-x"},
		Symbols: []string{"template"}, Confidence: vulnsymbols.ConfidenceHuman}
	assisted := human
	assisted.Confidence = vulnsymbols.ConfidenceAssisted

	f := model.Finding{Severity: model.SeverityHigh}
	applySymbolConfirmation(&f, "template", human, true)
	if f.ReachabilityState != model.ReachabilityConfirmed || f.ReachabilityConfidence != model.ConfidenceHigh {
		t.Fatalf("human mapping must confirm: %q %q", f.ReachabilityState, f.ReachabilityConfidence)
	}

	f = model.Finding{Severity: model.SeverityHigh}
	applySymbolConfirmation(&f, "template", assisted, true)
	if f.ReachabilityState != model.ReachabilityProbable || f.ReachabilityConfidence != model.ConfidenceMedium {
		t.Fatalf("assisted mapping cannot confirm: %q %q", f.ReachabilityState, f.ReachabilityConfidence)
	}
}

func TestSymbolAbsenceRequiresHumanCoverage(t *testing.T) {
	entry := vulnsymbols.Entry{Package: "lodash", Aliases: []string{"CVE-x"},
		Symbols: []string{"template"}, Confidence: vulnsymbols.ConfidenceHuman}

	f := model.Finding{Severity: model.SeverityHigh}
	applySymbolAbsence(&f, entry, false)
	if f.ReachabilityState == model.ReachabilityNotReachable {
		t.Fatal("incomplete coverage must not conclude not_reachable")
	}
	if f.ReachabilityState != model.ReachabilityProbable || f.ReachabilityConfidence != model.ConfidenceLow {
		t.Fatalf("incomplete coverage must keep weak import evidence: %q %q",
			f.ReachabilityState, f.ReachabilityConfidence)
	}
	if f.Evidence["symbol_absence_weak"] != true {
		t.Fatalf("absence must be flagged weak: %+v", f.Evidence)
	}

	f = model.Finding{Severity: model.SeverityHigh}
	applySymbolAbsence(&f, entry, true)
	if f.ReachabilityState != model.ReachabilityNotReachable || f.ReachabilityConfidence != model.ConfidenceHigh {
		t.Fatalf("human mapping plus full coverage must conclude not_reachable: %q %q",
			f.ReachabilityState, f.ReachabilityConfidence)
	}

	assisted := entry
	assisted.Confidence = vulnsymbols.ConfidenceAssisted
	f = model.Finding{Severity: model.SeverityHigh}
	applySymbolAbsence(&f, assisted, true)
	if f.ReachabilityState == model.ReachabilityNotReachable {
		t.Fatal("assisted mappings must never conclude not_reachable")
	}
}

func TestModuleWideAdvisoryIsProbableNotConfirmed(t *testing.T) {
	entry := vulnsymbols.Entry{Package: "lodash", Aliases: []string{"CVE-x"},
		Confidence: vulnsymbols.ConfidenceHuman}
	f := model.Finding{Severity: model.SeverityHigh}
	applySymbolConfirmation(&f, "", entry, true)
	if f.ReachabilityState != model.ReachabilityProbable || f.ReachabilityConfidence != model.ConfidenceMedium {
		t.Fatalf("module-wide advisory must stay probable: %q %q", f.ReachabilityState, f.ReachabilityConfidence)
	}
}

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

func TestDynamicImportKeepsAbsenceProbable(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "package.json", `{"dependencies": {"lodash": "^4.17.0"}}`)
	writeFile(t, root, "package-lock.json", `{"lockfileVersion": 3, "packages": {
		"node_modules/lodash": {"version": "4.17.20"}
	}}`)
	writeFile(t, root, "src/app.js", "const m = await import('lodash')\nm.template('x')\n")

	srv := fakeOSV(t)
	report, err := NewWithCache(testConfig(t, srv.URL), nil).Scan(context.Background(), root, nil)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if len(report.Findings) != 1 {
		t.Fatalf("findings: %d", len(report.Findings))
	}
	f := report.Findings[0]
	if f.Evidence["js_dynamic"] != true {
		t.Fatalf("dynamic import must be recorded: %+v", f.Evidence)
	}
	if f.ReachabilityState == model.ReachabilityNotReachable {
		t.Fatalf("a dynamic namespace import cannot prove absence: %+v", f)
	}
	if f.Priority <= 80 {
		t.Fatalf("dynamic absence must not apply the negative discount: priority=%d", f.Priority)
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

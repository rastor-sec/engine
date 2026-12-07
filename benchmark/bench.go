// Package benchmark runs Rastor's reachability benchmark.
//
// The corpus uses real npm advisories and real package versions, with small
// source fixtures and recorded OSV responses. It measures the engine's
// reachability classification against manual ground truth; it is deliberately
// offline and deterministic so CI can enforce it.
package benchmark

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"

	"github.com/rastor-sec/engine/internal/config"
	"github.com/rastor-sec/engine/internal/engine"
	"github.com/rastor-sec/engine/internal/model"
)

// Expected is one finding the engine must produce for a case.
type Expected struct {
	// Ref is the canonical identifier reported by the engine (usually a CVE).
	Ref string
	// Reachability is the expected evidence level.
	Reachability model.ReachabilityEvidence
	// Priority, when non-zero, is the exact expected priority.
	Priority int
}

// Package is one npm package queried by a case.
type Package struct {
	Name       string
	Version    string
	Advisories []string
}

// Case is one benchmark scenario.
type Case struct {
	Name     string
	Files    map[string]string
	Packages []Package
	Expected []Expected
}

// Result summarizes a benchmark run.
type Result struct {
	Cases              int
	Findings           int
	Expected           int
	Matched            int
	FalsePositives     int
	ReachabilityExact  int
	Actionable         int
	Precision          float64
	Recall             float64
	ReachabilityAcc    float64
	ActionableFindings float64
	Failures           []string
}

type advisory struct {
	ID      string
	CVE     string
	GHSA    string
	Summary string
	Package string
	Fixed   string
}

// advisoryCatalog holds the recorded OSV data used by the corpus.
var advisoryCatalog = map[string]advisory{
	"CVE-2021-23337": {
		ID: "GHSA-35jh-r3h4-6jhm", CVE: "CVE-2021-23337", GHSA: "GHSA-35jh-r3h4-6jhm",
		Summary: "Command injection through the lodash template compiler",
		Package: "lodash", Fixed: "4.17.21",
	},
	"CVE-2020-8203": {
		ID: "GHSA-p6mc-m468-83gw", CVE: "CVE-2020-8203", GHSA: "GHSA-p6mc-m468-83gw",
		Summary: "Prototype pollution in lodash zipObjectDeep",
		Package: "lodash", Fixed: "4.17.21",
	},
	"CVE-2021-3749": {
		ID: "GHSA-cph5-m8f7-6c5x", CVE: "CVE-2021-3749", GHSA: "GHSA-cph5-m8f7-6c5x",
		Summary: "ReDoS in the axios request pipeline",
		Package: "axios", Fixed: "1.6.0",
	},
	"CVE-2021-44906": {
		ID: "GHSA-xvch-5gv4-984h", CVE: "CVE-2021-44906", GHSA: "GHSA-xvch-5gv4-984h",
		Summary: "Prototype pollution in minimist",
		Package: "minimist", Fixed: "1.2.6",
	},
	"CVE-2024-43796": {
		ID: "GHSA-qw6h-vgh9-j6wx", CVE: "CVE-2024-43796", GHSA: "GHSA-qw6h-vgh9-j6wx",
		Summary: "XSS through express response.redirect",
		Package: "express", Fixed: "4.20.0",
	},
	"CVE-2022-0235": {
		ID: "OSV-2022-1", CVE: "CVE-2022-0235", GHSA: "",
		Summary: "Held-out advisory: not present in the curated symbol dataset",
		Package: "node-fetch", Fixed: "2.6.7",
	},
	"CVE-2022-24999": {
		ID: "GHSA-hrpp-h998-j3pp", CVE: "CVE-2022-24999", GHSA: "GHSA-hrpp-h998-j3pp",
		Summary: "Prototype pollution/DoS through qs.parse",
		Package: "qs", Fixed: "6.10.3",
	},
	"CVE-2022-46175": {
		ID: "GHSA-9c47-m6qq-7p4h", CVE: "CVE-2022-46175", GHSA: "GHSA-9c47-m6qq-7p4h",
		Summary: "Prototype pollution in JSON5.parse",
		Package: "json5", Fixed: "2.2.2",
	},
	"CVE-2022-29078": {
		ID: "GHSA-phwq-j96m-2c2q", CVE: "CVE-2022-29078", GHSA: "GHSA-phwq-j96m-2c2q",
		Summary: "Server-side template injection through ejs.renderFile",
		Package: "ejs", Fixed: "3.1.7",
	},
	"CVE-2024-29041": {
		ID: "GHSA-rv95-896h-c2vc", CVE: "CVE-2024-29041", GHSA: "GHSA-rv95-896h-c2vc",
		Summary: "Held-out advisory: express open redirect, not in the curated dataset",
		Package: "express", Fixed: "4.19.0",
	},
}

// Run executes the corpus and returns the aggregate result.
func Run(ctx context.Context) (Result, error) {
	cases := corpus()
	result := Result{Cases: len(cases)}
	for _, c := range cases {
		if err := runCase(ctx, c, &result); err != nil {
			return result, fmt.Errorf("%s: %w", c.Name, err)
		}
	}
	result.Precision = ratio(result.Matched, result.Matched+result.FalsePositives)
	result.Recall = ratio(result.Matched, result.Expected)
	result.ReachabilityAcc = ratio(result.ReachabilityExact, result.Expected)
	result.ActionableFindings = ratio(result.Actionable, result.Findings)
	return result, nil
}

func runCase(ctx context.Context, c Case, result *Result) error {
	// Each case gets its own OSV view: cases intentionally share real package
	// names/versions, which must not leak advisories across scenarios.
	srv := newOSVServer([]Case{c})
	defer srv.Close()

	dir, err := os.MkdirTemp("", "rastor-bench-"+c.Name+"-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	for name, content := range c.Files {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			return err
		}
	}

	cfg := config.Default()
	cfg.OSVAPIBaseURL = srv.URL
	cfg.WorkDir = filepath.Join(dir, ".work")
	cfg.SecretsEnabled = false
	cfg.ThreatIntelEnabled = false
	cfg.GovulncheckEnabled = false
	cfg.JSSymbolsEnabled = true

	report, err := engine.NewWithCache(cfg, nil).Scan(ctx, dir, nil)
	if err != nil {
		return err
	}
	result.Findings += len(report.Findings)
	result.Expected += len(c.Expected)

	matchedRefs := make(map[string]bool, len(c.Expected))
	for _, expected := range c.Expected {
		var found *model.Finding
		for i := range report.Findings {
			if contains(report.Findings[i].ExternalRefs, expected.Ref) {
				found = &report.Findings[i]
				break
			}
		}
		if found == nil {
			result.Failures = append(result.Failures,
				fmt.Sprintf("%s: missing %s", c.Name, expected.Ref))
			continue
		}
		result.Matched++
		matchedRefs[expected.Ref] = true
		if found.Reachability == expected.Reachability {
			result.ReachabilityExact++
		} else {
			result.Failures = append(result.Failures,
				fmt.Sprintf("%s: %s reachability %s, want %s",
					c.Name, expected.Ref, found.Reachability, expected.Reachability))
		}
		if expected.Priority > 0 && found.Priority != expected.Priority {
			result.Failures = append(result.Failures,
				fmt.Sprintf("%s: %s priority %d, want %d",
					c.Name, expected.Ref, found.Priority, expected.Priority))
		}
		if expected.Reachability == model.ReachabilitySymbol || expected.Reachability == model.ReachabilityModule {
			result.Actionable++
		}
	}

	for _, finding := range report.Findings {
		known := false
		for _, expected := range c.Expected {
			if contains(finding.ExternalRefs, expected.Ref) {
				known = true
				break
			}
		}
		if !known {
			result.FalsePositives++
			result.Failures = append(result.Failures,
				fmt.Sprintf("%s: unexpected finding %v", c.Name, finding.ExternalRefs))
		}
	}
	return nil
}

func ratio(num, den int) float64 {
	if den == 0 {
		return 1
	}
	return float64(num) / float64(den)
}

func contains(list []string, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}
	return false
}

// newOSVServer serves the recorded advisory catalog through the two-step OSV
// API, exactly like the real service.
func newOSVServer(cases []Case) *httptest.Server {
	type key struct{ name, version string }
	ids := make(map[key][]string)
	for _, c := range cases {
		for _, pkg := range c.Packages {
			k := key{pkg.Name, pkg.Version}
			ids[k] = append(ids[k], pkg.Advisories...)
		}
	}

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
		for _, query := range req.Queries {
			vulns := make([]map[string]any, 0)
			for _, id := range ids[key{query.Package.Name, query.Version}] {
				vulns = append(vulns, map[string]any{"id": advisoryCatalog[id].ID, "modified": "2026-01-01T00:00:00Z"})
			}
			results = append(results, map[string]any{"vulns": vulns})
		}
		writeJSON(w, map[string]any{"results": results})
	})
	mux.HandleFunc("GET /v1/vulns/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		var adv advisory
		found := false
		for _, candidate := range advisoryCatalog {
			if candidate.ID == id {
				adv, found = candidate, true
				break
			}
		}
		if !found {
			http.NotFound(w, r)
			return
		}
		aliases := []string{adv.CVE}
		if adv.GHSA != "" {
			aliases = append(aliases, adv.GHSA)
		}
		writeJSON(w, map[string]any{
			"id":      adv.ID,
			"aliases": aliases,
			"summary": adv.Summary,
			"severity": []map[string]any{{
				"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H",
			}},
			"affected": []map[string]any{{
				"package": map[string]any{"name": adv.Package, "ecosystem": "npm"},
				"ranges": []map[string]any{{
					"type":   "SEMVER",
					"events": []map[string]any{{"introduced": "0"}, {"fixed": adv.Fixed}},
				}},
			}},
		})
	})
	return httptest.NewServer(mux)
}

func writeJSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(value)
}

// corpus is intentionally small and balanced: positive symbol/module cases,
// negative evidence cases, held-out coverage and a clean dependency.
func corpus() []Case {
	return []Case{
		npmCase("lodash-template-symbol", "lodash", "4.17.20",
			"const _ = require('lodash')\n_.template('hello')\n",
			[]string{"CVE-2021-23337"},
			Expected{Ref: "CVE-2021-23337", Reachability: model.ReachabilitySymbol, Priority: 100}),
		npmCase("lodash-get-not-used", "lodash", "4.17.20",
			"const { get } = require('lodash')\nget({a: 1}, 'a')\n",
			[]string{"CVE-2021-23337"},
			Expected{Ref: "CVE-2021-23337", Reachability: model.ReachabilityNotUsed, Priority: 54}),
		npmCase("lodash-import-only-not-used", "lodash", "4.17.20",
			"import { template } from 'lodash'\n",
			[]string{"CVE-2021-23337"},
			Expected{Ref: "CVE-2021-23337", Reachability: model.ReachabilityNotUsed, Priority: 54}),
		npmCase("lodash-zip-used", "lodash", "4.17.20",
			"const _ = require('lodash')\n_.zipObjectDeep(['a'], [1])\n",
			[]string{"CVE-2020-8203"},
			Expected{Ref: "CVE-2020-8203", Reachability: model.ReachabilitySymbol, Priority: 100}),
		npmCase("lodash-multi-advisory", "lodash", "4.17.20",
			"const _ = require('lodash')\n_.template('hello')\n",
			[]string{"CVE-2021-23337", "CVE-2020-8203"},
			Expected{Ref: "CVE-2021-23337", Reachability: model.ReachabilitySymbol, Priority: 100},
			Expected{Ref: "CVE-2020-8203", Reachability: model.ReachabilityNotUsed, Priority: 54}),
		npmCase("axios-module", "axios", "0.21.0",
			"const axios = require('axios')\naxios.get('/')\n",
			[]string{"CVE-2021-3749"},
			Expected{Ref: "CVE-2021-3749", Reachability: model.ReachabilityModule, Priority: 96}),
		npmCase("express-module", "express", "4.17.1",
			"const express = require('express')\nconst app = express()\n",
			[]string{"CVE-2024-43796"},
			Expected{Ref: "CVE-2024-43796", Reachability: model.ReachabilityModule, Priority: 96}),
		npmCase("minimist-module", "minimist", "1.2.5",
			"const minimist = require('minimist')\nminimist([])\n",
			[]string{"CVE-2021-44906"},
			Expected{Ref: "CVE-2021-44906", Reachability: model.ReachabilityModule, Priority: 96}),
		npmCase("qs-parse-symbol", "qs", "6.10.2",
			"const qs = require('qs')\nqs.parse('a=1')\n",
			[]string{"CVE-2022-24999"},
			Expected{Ref: "CVE-2022-24999", Reachability: model.ReachabilitySymbol, Priority: 100}),
		npmCase("qs-stringify-not-used", "qs", "6.10.2",
			"const qs = require('qs')\nqs.stringify({a: 1})\n",
			[]string{"CVE-2022-24999"},
			Expected{Ref: "CVE-2022-24999", Reachability: model.ReachabilityNotUsed, Priority: 54}),
		npmCase("json5-parse-symbol", "json5", "2.2.1",
			"const JSON5 = require('json5')\nJSON5.parse('{}')\n",
			[]string{"CVE-2022-46175"},
			Expected{Ref: "CVE-2022-46175", Reachability: model.ReachabilitySymbol, Priority: 100}),
		npmCase("ejs-renderfile-symbol", "ejs", "3.1.6",
			"const ejs = require('ejs')\nejs.renderFile('x', {})\n",
			[]string{"CVE-2022-29078"},
			Expected{Ref: "CVE-2022-29078", Reachability: model.ReachabilitySymbol, Priority: 100}),
		npmCase("held-out-import-only", "express", "4.18.2",
			"const express = require('express')\nconst app = express()\n",
			[]string{"CVE-2024-29041"},
			Expected{Ref: "CVE-2024-29041", Reachability: model.ReachabilityImport, Priority: 96}),
		npmCase("held-out-not-imported", "express", "4.18.2",
			"const leftPad = require('left-pad')\nleftPad('x', 3)\n",
			[]string{"CVE-2024-29041"},
			Expected{Ref: "CVE-2024-29041", Reachability: model.ReachabilityNotImported, Priority: 54}),
		npmCase("not-imported", "lodash", "4.17.20",
			"const leftPad = require('left-pad')\nleftPad('x', 3)\n",
			[]string{"CVE-2021-23337"},
			Expected{Ref: "CVE-2021-23337", Reachability: model.ReachabilityNotImported, Priority: 54}),
		{
			Name: "no-source-unknown",
			Files: map[string]string{
				"package.json":      `{"dependencies": {"lodash": "4.17.20"}}`,
				"package-lock.json": `{"lockfileVersion": 3, "packages": {"node_modules/lodash": {"version": "4.17.20"}}}`,
			},
			Packages: []Package{{Name: "lodash", Version: "4.17.20", Advisories: []string{"CVE-2021-23337"}}},
			Expected: []Expected{{Ref: "CVE-2021-23337", Reachability: model.ReachabilityUnknown, Priority: 92}},
		},
		npmCase("clean", "left-pad", "1.3.0",
			"const leftPad = require('left-pad')\nleftPad('x', 3)\n", nil),
	}
}

func npmCase(name, pkg, version, source string, advisories []string, expected ...Expected) Case {
	files := map[string]string{
		"package.json":      fmt.Sprintf(`{"dependencies": {%q: %q}}`, pkg, version),
		"package-lock.json": fmt.Sprintf(`{"lockfileVersion": 3, "packages": {"node_modules/%s": {"version": %q}}}`, pkg, version),
		"src/app.js":        source,
	}
	return Case{
		Name:     name,
		Files:    files,
		Packages: []Package{{Name: pkg, Version: version, Advisories: advisories}},
		Expected: expected,
	}
}

// FormatText renders a human-readable summary.
func FormatText(r Result) string {
	var b strings.Builder
	fmt.Fprintf(&b, "cases:                 %d\n", r.Cases)
	fmt.Fprintf(&b, "findings:              %d\n", r.Findings)
	fmt.Fprintf(&b, "expected findings:     %d\n", r.Expected)
	fmt.Fprintf(&b, "matched:               %d\n", r.Matched)
	fmt.Fprintf(&b, "false positives:       %d\n", r.FalsePositives)
	fmt.Fprintf(&b, "reachability exact:    %d/%d (%.1f%%)\n", r.ReachabilityExact, r.Expected, 100*r.ReachabilityAcc)
	fmt.Fprintf(&b, "precision:             %.1f%%\n", 100*r.Precision)
	fmt.Fprintf(&b, "recall:                %.1f%%\n", 100*r.Recall)
	fmt.Fprintf(&b, "actionable findings:   %d/%d (%.1f%%)\n", r.Actionable, r.Findings, 100*r.ActionableFindings)
	if len(r.Failures) > 0 {
		fmt.Fprintln(&b, "failures:")
		for _, failure := range r.Failures {
			fmt.Fprintf(&b, "  - %s\n", failure)
		}
	}
	return b.String()
}

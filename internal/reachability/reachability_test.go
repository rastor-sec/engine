package reachability

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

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

func purl(eco model.Ecosystem, name, version string) string {
	return "pkg:" + string(eco) + "/" + name + "@" + version
}

func dep(eco model.Ecosystem, name, version string) model.Dependency {
	return model.Dependency{Ecosystem: eco, Name: name, Version: version, PURL: purl(eco, name, version)}
}

func TestAnalyzeNPMImports(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "src/app.js", `
const lodash = require('lodash')
const express = require('express')
import router from 'express/lib/router'
import x from "unused-in-imports"
`)
	writeFile(t, root, "src/component.tsx", `
import { sub } from 'lodash/fp'
`)
	deps := []model.Dependency{
		dep(model.EcosystemNPM, "lodash", "4.17.20"),
		dep(model.EcosystemNPM, "express", "4.16.0"),
		dep(model.EcosystemNPM, "unused-pkg", "1.0.0"),
		dep(model.EcosystemNPM, "unused-in-imports", "2.0.0"),
	}
	analyzer := New(100, 1<<20)
	got, err := analyzer.Analyze(root, deps, nil)
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if got[purl(model.EcosystemNPM, "lodash", "4.17.20")] == nil || !*got[purl(model.EcosystemNPM, "lodash", "4.17.20")] {
		t.Errorf("lodash must be reachable")
	}
	if got[purl(model.EcosystemNPM, "express", "4.16.0")] == nil || !*got[purl(model.EcosystemNPM, "express", "4.16.0")] {
		t.Errorf("express must be reachable through express/lib/router")
	}
	if got[purl(model.EcosystemNPM, "unused-pkg", "1.0.0")] == nil || *got[purl(model.EcosystemNPM, "unused-pkg", "1.0.0")] {
		t.Errorf("unused-pkg must be reported as not reachable")
	}
	if got[purl(model.EcosystemNPM, "unused-in-imports", "2.0.0")] == nil || !*got[purl(model.EcosystemNPM, "unused-in-imports", "2.0.0")] {
		t.Errorf("unused-in-imports must be reachable through its import statement")
	}
}

func TestAnalyzeUnknownWithoutSourceFiles(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "README.md", "# project")
	deps := []model.Dependency{dep(model.EcosystemNPM, "lodash", "4.17.20")}
	got, err := New(100, 1<<20).Analyze(root, deps, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got[purl(model.EcosystemNPM, "lodash", "4.17.20")] != nil {
		t.Fatal("without source files reachability must be unknown (nil)")
	}
}

func TestAnalyzeDynamicImportsAreCoverageGaps(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "app.js", `
const name = process.env.PLUGIN
require(name)
`)
	writeFile(t, root, "app.py", `
import importlib
importlib.import_module("flask")
`)
	deps := []model.Dependency{
		dep(model.EcosystemNPM, "lodash", "4.17.20"),
		dep(model.EcosystemPyPI, "requests", "2.31.0"),
	}
	_, coverage, err := New(100, 1<<20).AnalyzeWithCoverage(root, deps, nil)
	if err != nil {
		t.Fatal(err)
	}
	var js, py bool
	for _, reason := range coverage.Reasons {
		if strings.Contains(reason, "dynamic JavaScript") {
			js = true
		}
		if strings.Contains(reason, "dynamic Python") {
			py = true
		}
	}
	if !js || !py {
		t.Fatalf("dynamic imports must be reported as coverage gaps: %+v", coverage.Reasons)
	}
}

func TestAnalyzePythonImports(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "app.py", `
import os
import flask
from requests.adapters import HTTPAdapter
`)
	deps := []model.Dependency{
		dep(model.EcosystemPyPI, "flask", "2.2.5"),
		dep(model.EcosystemPyPI, "requests", "2.31.0"),
		dep(model.EcosystemPyPI, "numpy", "1.26.0"),
	}
	got, err := New(100, 1<<20).Analyze(root, deps, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got[purl(model.EcosystemPyPI, "flask", "2.2.5")] == nil || !*got[purl(model.EcosystemPyPI, "flask", "2.2.5")] {
		t.Errorf("flask must be reachable")
	}
	if got[purl(model.EcosystemPyPI, "requests", "2.31.0")] == nil || !*got[purl(model.EcosystemPyPI, "requests", "2.31.0")] {
		t.Errorf("requests must be reachable through submodule import")
	}
	if got[purl(model.EcosystemPyPI, "numpy", "1.26.0")] == nil || *got[purl(model.EcosystemPyPI, "numpy", "1.26.0")] {
		t.Errorf("numpy must be not reachable")
	}
}

func TestAnalyzePythonImportAliases(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "app.py", `
from bs4 import BeautifulSoup
import yaml
`)
	deps := []model.Dependency{
		dep(model.EcosystemPyPI, "beautifulsoup4", "4.12.0"),
		dep(model.EcosystemPyPI, "PyYAML", "6.0.1"),
		dep(model.EcosystemPyPI, "numpy", "1.26.0"),
	}
	got, err := New(100, 1<<20).Analyze(root, deps, nil)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct{ name, version string }{
		{"beautifulsoup4", "4.12.0"},
		{"PyYAML", "6.0.1"},
	}
	for _, tc := range cases {
		key := purl(model.EcosystemPyPI, tc.name, tc.version)
		if got[key] == nil || !*got[key] {
			t.Errorf("%s must be reachable through its import name", tc.name)
		}
	}
	if got[purl(model.EcosystemPyPI, "numpy", "1.26.0")] == nil || *got[purl(model.EcosystemPyPI, "numpy", "1.26.0")] {
		t.Errorf("numpy must be not reachable")
	}
}

func TestAnalyzeGoIgnoresStringLiterals(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "main.go", `package main

var example = "github.com/gin-gonic/gin"

func main() {}
`)
	deps := []model.Dependency{dep(model.EcosystemGo, "github.com/gin-gonic/gin", "v1.9.1")}
	got, err := New(100, 1<<20).Analyze(root, deps, nil)
	if err != nil {
		t.Fatal(err)
	}
	key := purl(model.EcosystemGo, "github.com/gin-gonic/gin", "v1.9.1")
	if got[key] == nil || *got[key] {
		t.Fatalf("a string literal is not an import: %+v", got[key])
	}
}

func TestAnalyzeGoParseFailureIsCoverageGap(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "broken.go", `package main

import (
`)
	deps := []model.Dependency{dep(model.EcosystemGo, "github.com/gin-gonic/gin", "v1.9.1")}
	got, coverage, err := New(100, 1<<20).AnalyzeWithCoverage(root, deps, nil)
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	key := purl(model.EcosystemGo, "github.com/gin-gonic/gin", "v1.9.1")
	if got[key] == nil || *got[key] {
		t.Fatalf("a malformed file has no import evidence: %+v", got[key])
	}
	if len(coverage.Reasons) == 0 {
		t.Fatal("the parse failure must be recorded so negatives degrade to unknown")
	}
}

func TestAnalyzeIgnoresNodeBuiltins(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "app.js", "const fs = require('node:fs')\n")
	deps := []model.Dependency{dep(model.EcosystemNPM, "fs", "0.0.1-security")}
	got, err := New(100, 1<<20).Analyze(root, deps, nil)
	if err != nil {
		t.Fatal(err)
	}
	key := purl(model.EcosystemNPM, "fs", "0.0.1-security")
	if got[key] == nil || *got[key] {
		t.Fatalf("node:fs is a builtin, not the npm package: %+v", got[key])
	}
}

func TestAnalyzePythonDottedDistribution(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "app.py", "import zope.interface\n")
	deps := []model.Dependency{dep(model.EcosystemPyPI, "zope.interface", "6.1")}
	got, err := New(100, 1<<20).Analyze(root, deps, nil)
	if err != nil {
		t.Fatal(err)
	}
	key := purl(model.EcosystemPyPI, "zope.interface", "6.1")
	if got[key] == nil || !*got[key] {
		t.Fatalf("a dotted distribution must match its top-level import: %+v", got[key])
	}
}

func TestAnalyzeWithCoverageRecordsGaps(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "README.md", "# project")
	deps := []model.Dependency{dep(model.EcosystemNPM, "lodash", "4.17.20")}
	_, coverage, err := New(100, 1<<20).AnalyzeWithCoverage(root, deps, nil)
	if err != nil {
		t.Fatal(err)
	}
	if coverage.FilesInspected != 0 || len(coverage.Reasons) == 0 {
		t.Fatalf("missing sources must be recorded: %+v", coverage)
	}

	writeFile(t, root, "app.js", "const _ = require('lodash')\n")
	_, coverage, err = New(100, 1<<20).AnalyzeWithCoverage(root, deps, nil)
	if err != nil {
		t.Fatal(err)
	}
	if coverage.FilesInspected != 1 || len(coverage.Reasons) != 0 {
		t.Fatalf("inspected source must be complete: %+v", coverage)
	}
}

func TestAnalyzeWithCoverageHonorsFileLimit(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "a.js", "const _ = require('lodash')\n")
	writeFile(t, root, "b.js", "const _ = require('lodash')\n")
	deps := []model.Dependency{dep(model.EcosystemNPM, "lodash", "4.17.20")}
	_, coverage, err := New(1, 1<<20).AnalyzeWithCoverage(root, deps, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !coverage.LimitReached || len(coverage.Reasons) == 0 {
		t.Fatalf("file limit must be recorded: %+v", coverage)
	}
}

func TestAnalyzeGoImports(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "main.go", `package main

import (
	"github.com/gin-gonic/gin"
	_ "github.com/other/dep/sub"
)

func main() {}
`)
	deps := []model.Dependency{
		dep(model.EcosystemGo, "github.com/gin-gonic/gin", "v1.9.1"),
		dep(model.EcosystemGo, "github.com/other/dep", "v1.0.0"),
		dep(model.EcosystemGo, "golang.org/x/net", "v0.17.0"),
	}
	got, err := New(100, 1<<20).Analyze(root, deps, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got[purl(model.EcosystemGo, "github.com/gin-gonic/gin", "v1.9.1")] == nil || !*got[purl(model.EcosystemGo, "github.com/gin-gonic/gin", "v1.9.1")] {
		t.Errorf("gin must be reachable")
	}
	if got[purl(model.EcosystemGo, "github.com/other/dep", "v1.0.0")] == nil || !*got[purl(model.EcosystemGo, "github.com/other/dep", "v1.0.0")] {
		t.Errorf("subpackage imports must mark the module reachable")
	}
	if got[purl(model.EcosystemGo, "golang.org/x/net", "v0.17.0")] == nil || *got[purl(model.EcosystemGo, "golang.org/x/net", "v0.17.0")] {
		t.Errorf("x/net must be not reachable")
	}
}

func TestAnalyzeSkipsDependencyDirectories(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "src/a.js", "require('lodash')")
	writeFile(t, root, "node_modules/lodash/index.js", "require('other')")
	writeFile(t, root, "node_modules/evil/package.json", "{}")
	deps := []model.Dependency{dep(model.EcosystemNPM, "evil", "1.0.0")}
	got, err := New(100, 1<<20).Analyze(root, deps, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got[purl(model.EcosystemNPM, "evil", "1.0.0")] == nil || *got[purl(model.EcosystemNPM, "evil", "1.0.0")] {
		t.Fatal("node_modules must not be inspected")
	}
}

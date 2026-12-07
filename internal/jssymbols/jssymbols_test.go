package jssymbols

import (
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"testing"
)

func analyzeSource(source string) map[string][]string {
	usages := analyzeFile(tokenize([]byte(source)))
	out := map[string][]string{}
	for pkg, usage := range usages {
		out[pkg] = usage.SortedSymbols()
	}
	return out
}

func TestESMImportsAndCalls(t *testing.T) {
	got := analyzeSource(`
import { template, get as g } from 'lodash'
import axios from 'axios'
import * as utils from 'utils'
export const a = template('x')
g({}, 'b')
axios.get('/x')
utils.helper()
`)
	want := map[string][]string{
		"axios":  {"get"},
		"lodash": {"get", "template"},
		"utils":  {"helper"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestImportOnlyIsNotSymbolEvidence(t *testing.T) {
	got := analyzeSource(`
import { template } from 'lodash'
import _ from 'lodash-es'
import * as ns from 'utils'
const a = _.template
const b = ns.helper
`)
	if len(got["lodash"]) != 0 {
		t.Fatalf("import-only lodash must have no symbols: %v", got["lodash"])
	}
	if len(got["lodash-es"]) != 0 {
		t.Fatalf("referenced default member must not count as a call: %v", got["lodash-es"])
	}
	if len(got["utils"]) != 0 {
		t.Fatalf("namespace reference must not count as a call: %v", got["utils"])
	}
}

func TestNamespaceAndOptionalCalls(t *testing.T) {
	got := analyzeSource(`
import _ from 'lodash'
import * as ns from 'utils'
import u from 'utils'
_.template('x')
ns.helper()
ns?.helper()
ns.helper?.()
u.helper?.()
`)
	if !reflect.DeepEqual(got["lodash"], []string{"template"}) {
		t.Fatalf("lodash symbols: %v", got["lodash"])
	}
	if !reflect.DeepEqual(got["utils"], []string{"helper"}) {
		t.Fatalf("utils symbols: %v", got["utils"])
	}
}

func TestTypeOnlyImportsIgnored(t *testing.T) {
	got := analyzeSource(`
import type { Foo } from 'typed-pkg'
import { type Bar, baz } from 'mix-pkg'
const x: number = baz()
const y: Foo = null as any
`)
	if _, ok := got["typed-pkg"]; ok {
		t.Fatalf("type-only import must not count as usage: %v", got)
	}
	if !reflect.DeepEqual(got["mix-pkg"], []string{"baz"}) {
		t.Fatalf("mix-pkg symbols: %v", got["mix-pkg"])
	}
}

func TestCommonJSForms(t *testing.T) {
	got := analyzeSource(`
const { template: tpl } = require('lodash')
const ns = require('axios')
const member = require('minimist').parse
const direct = require('direct-pkg')
tpl({})
ns.post('/y')
member([])
`)
	want := map[string][]string{
		"direct-pkg": {},
		"axios":      {"post"},
		"lodash":     {"template"},
		"minimist":   {"parse"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestBuiltinsAndAliasesAreNotPackages(t *testing.T) {
	got := analyzeSource(`
const fs = require('node:fs')
import path from 'node:path'
import Button from '@/components/Button'
`)
	for _, pkg := range []string{"fs", "path", "@/components/Button"} {
		if _, ok := got[pkg]; ok {
			t.Errorf("%q must not be treated as an npm package: %v", pkg, got)
		}
	}
	if len(got) != 0 {
		t.Fatalf("no package should be recorded: %v", got)
	}
}

func TestMemberAliasesRequireACall(t *testing.T) {
	got := analyzeSource(`
const _ = require('lodash')
const t = _.template
`)
	if _, ok := got["lodash"]; !ok {
		t.Fatalf("require must mark the package imported: %v", got)
	}
	if len(got["lodash"]) != 0 {
		t.Fatalf("extracting a member is not a call: %v", got["lodash"])
	}

	got = analyzeSource(`
const _ = require('lodash')
const t = _.template
t('x')
`)
	if !reflect.DeepEqual(got["lodash"], []string{"template"}) {
		t.Fatalf("calling the alias must be symbol evidence: %v", got["lodash"])
	}
}

func TestNamespaceAliasesRequireACall(t *testing.T) {
	got := analyzeSource(`
import _ from 'lodash'
const util = _
`)
	if _, ok := got["lodash"]; !ok {
		t.Fatalf("import must mark the package imported: %v", got)
	}
	if len(got["lodash"]) != 0 {
		t.Fatalf("aliasing a namespace is not a call: %v", got["lodash"])
	}

	got = analyzeSource(`
import _ from 'lodash'
const util = _
util.template('x')
`)
	if !reflect.DeepEqual(got["lodash"], []string{"template"}) {
		t.Fatalf("calling through the namespace alias must be evidence: %v", got["lodash"])
	}
}

func TestCommentsAndStringsAreNotCode(t *testing.T) {
	got := analyzeSource(`
// require('evil-comment')
const s = "require('evil-string')"
const t = 'import x from "evil-template"'
`)
	if len(got) != 0 {
		t.Fatalf("strings and comments must not produce usage: %v", got)
	}
}

func TestJSXAndHooks(t *testing.T) {
	got := analyzeSource(`
import React from 'react'
import { useMemo } from 'react'
export function App() {
  const value = useMemo(() => 1, [])
  return <div className="x">{value}</div>
}
`)
	if !reflect.DeepEqual(got["react"], []string{"useMemo"}) {
		t.Fatalf("react symbols: %v", got["react"])
	}
}

func TestReExportsAndDynamicImports(t *testing.T) {
	got := analyzeSource(`
export { template } from 'lodash'
export * from 'lodash-es'
const m = await import('dynamic-pkg')
`)
	if _, ok := got["lodash"]; !ok {
		t.Fatalf("re-export must mark the package imported: %v", got)
	}
	if len(got["lodash"]) != 0 {
		t.Fatalf("re-export without a call is not symbol evidence: %v", got["lodash"])
	}
	if _, ok := got["lodash-es"]; !ok {
		t.Fatalf("export * must mark the package imported: %v", got)
	}
	if _, ok := got["dynamic-pkg"]; !ok {
		t.Fatalf("dynamic import must mark the package imported: %v", got)
	}
	if len(got["dynamic-pkg"]) != 0 {
		t.Fatalf("dynamic import has no known symbols: %v", got["dynamic-pkg"])
	}
}

func TestDynamicImportIsMarkedDynamic(t *testing.T) {
	usages := analyzeFile(tokenize([]byte(`
const m = await import('dynamic-pkg')
`)))
	usage, ok := usages["dynamic-pkg"]
	if !ok || !usage.Imported || !usage.Dynamic {
		t.Fatalf("dynamic import must set Imported and Dynamic: %+v", usage)
	}
	if len(usage.Symbols) != 0 {
		t.Fatalf("dynamic import exposes no statically known symbols: %v", usage.Symbols)
	}
}

func TestScopedAndSubpathPackages(t *testing.T) {
	got := analyzeSource(`
import { helper } from '@scope/pkg/subpath'
import get from 'lodash/fp'
helper()
get()
`)
	want := map[string][]string{
		"@scope/pkg": {"helper"},
		"lodash":     {"default"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestAnalyzeWalkHonorsExcludes(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "src/app.js", "require('lodash').template('x')\n")
	writeFile(t, root, "fixtures/app.js", "require('evil').run()\n")
	writeFile(t, root, "node_modules/lodash/index.js", "require('lodash')\n")

	usages, err := New(100, 1<<20).Analyze(root, []string{"fixtures"})
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if _, ok := usages["evil"]; ok {
		t.Fatal("excluded directory must not be analyzed")
	}
	if usages["lodash"] == nil || !usages["lodash"].Imported {
		t.Fatalf("lodash usage: %+v", usages["lodash"])
	}
	lodashSymbols := usages["lodash"].SortedSymbols()
	if !reflect.DeepEqual(lodashSymbols, []string{"template"}) {
		t.Fatalf("lodash symbols: %v", lodashSymbols)
	}
}

func TestAnalyzeSkipsNodeModules(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "node_modules/evil/package.json", "{}")
	writeFile(t, root, "node_modules/evil/index.js", "require('evil')\n")
	usages, err := New(100, 1<<20).Analyze(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(usages) != 0 {
		t.Fatalf("node_modules must be skipped: %v", usages)
	}
}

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

func TestSortedSymbolsIsStable(t *testing.T) {
	usage := &Usage{Symbols: map[string]bool{"b": true, "a": true}}
	got := usage.SortedSymbols()
	if !sort.StringsAreSorted(got) || !reflect.DeepEqual(got, []string{"a", "b"}) {
		t.Fatalf("symbols: %v", got)
	}
}

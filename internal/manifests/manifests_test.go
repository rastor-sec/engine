package manifests

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/rastor-sec/engine/internal/model"
)

func depNames(deps []model.Dependency) map[string]model.Dependency {
	out := make(map[string]model.Dependency, len(deps))
	for _, d := range deps {
		out[d.Name] = d
	}
	return out
}

func TestParsePackageLockV2V3(t *testing.T) {
	data := []byte(`{
		"lockfileVersion": 3,
		"packages": {
			"": {"name": "app", "version": "1.0.0"},
			"node_modules/lodash": {"version": "4.17.20"},
			"node_modules/foo": {"version": "2.0.0"},
			"node_modules/foo/node_modules/bar": {"version": "1.0.0"},
			"node_modules/@scope/pkg": {"version": "1.2.3"}
		}
	}`)
	deps, err := parsePackageLock(data)
	if err != nil {
		t.Fatalf("parsePackageLock: %v", err)
	}
	byName := depNames(deps)
	if len(deps) != 4 {
		t.Fatalf("expected 4 dependencies, got %d: %+v", len(deps), deps)
	}
	if !byName["lodash"].Direct || byName["lodash"].Version != "4.17.20" {
		t.Errorf("lodash should be direct 4.17.20: %+v", byName["lodash"])
	}
	if byName["bar"].Direct {
		t.Errorf("nested bar must be transitive")
	}
	if byName["@scope/pkg"].PURL != "pkg:npm/%40scope/pkg@1.2.3" {
		t.Errorf("scoped purl = %q", byName["@scope/pkg"].PURL)
	}
}

func TestParsePackageLockUsesDeclaredDirectness(t *testing.T) {
	data := []byte(`{
		"lockfileVersion": 3,
		"packages": {
			"": {
				"name": "app",
				"dependencies": {"lodash": "^4.17.0"},
				"devDependencies": {"vitest": "^1.0.0"}
			},
			"packages/lib": {
				"name": "lib",
				"dependencies": {"express": "^4.18.0"}
			},
			"node_modules/lodash": {"version": "4.17.20", "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz"},
			"node_modules/express": {"version": "4.18.0", "resolved": "https://registry.npmjs.org/express/-/express-4.18.0.tgz"},
			"node_modules/vitest": {"version": "1.6.0", "dev": true, "resolved": "https://registry.npmjs.org/vitest/-/vitest-1.6.0.tgz"},
			"node_modules/ms": {"version": "2.1.3", "dev": true, "resolved": "https://registry.npmjs.org/ms/-/ms-2.1.3.tgz"}
		}
	}`)
	deps, err := parsePackageLock(data)
	if err != nil {
		t.Fatalf("parsePackageLock: %v", err)
	}
	byName := depNames(deps)
	if !byName["lodash"].Direct || !byName["express"].Direct {
		t.Errorf("declared dependencies must be direct, including hoisted workspace ones: %+v", deps)
	}
	if !byName["vitest"].Direct || byName["vitest"].Scope != model.ScopeDevelopment {
		t.Errorf("declared dev dependency must be direct and development: %+v", byName["vitest"])
	}
	if byName["ms"].Direct {
		t.Errorf("hoisted transitive package must not be direct: %+v", byName["ms"])
	}
}

func TestParsePackageLockSkipsLocalLinks(t *testing.T) {
	data := []byte(`{
		"lockfileVersion": 3,
		"packages": {
			"": {"name": "app", "version": "1.0.0"},
			"node_modules/local": {"version": "1.0.0", "resolved": "file:../local"},
			"node_modules/linked": {"resolved": "packages/linked", "link": true},
			"node_modules/git-dep": {"version": "0.0.0", "resolved": "git+ssh://git@github.com/org/repo.git#abc"},
			"node_modules/lodash": {"version": "4.17.20", "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz"}
		}
	}`)
	deps, err := parsePackageLock(data)
	if err != nil {
		t.Fatalf("parsePackageLock: %v", err)
	}
	if len(deps) != 1 || deps[0].Name != "lodash" {
		t.Fatalf("only registry packages belong in the inventory: %+v", deps)
	}
}

func TestParsePackageLockV1(t *testing.T) {
	data := []byte(`{
		"lockfileVersion": 1,
		"dependencies": {
			"express": {"version": "4.17.1", "dependencies": {
				"body-parser": {"version": "1.19.0"}
			}}
		}
	}`)
	deps, err := parsePackageLock(data)
	if err != nil {
		t.Fatalf("parsePackageLock v1: %v", err)
	}
	byName := depNames(deps)
	if len(deps) != 2 {
		t.Fatalf("expected 2 dependencies, got %d", len(deps))
	}
	if !byName["express"].Direct || byName["body-parser"].Direct {
		t.Errorf("direct classification wrong: %+v", deps)
	}
}

func TestParseYarnLock(t *testing.T) {
	data := []byte(`# yarn lockfile v1

"@babel/code-frame@^7.0.0":
  version "7.24.7"
  resolved "https://registry.yarnpkg.com/@babel/code-frame/-/code-frame-7.24.7.tgz"

lodash@^4.17.20, lodash@^4.17.21:
  version "4.17.21"
`)
	deps, err := parseYarnLock(data)
	if err != nil {
		t.Fatalf("parseYarnLock: %v", err)
	}
	byName := depNames(deps)
	if len(deps) != 2 {
		t.Fatalf("expected 2 dependencies, got %d: %+v", len(deps), deps)
	}
	if byName["@babel/code-frame"].Version != "7.24.7" {
		t.Errorf("babel version: %+v", byName["@babel/code-frame"])
	}
	// Two specifiers resolving to the same version must not duplicate.
	if byName["lodash"].Version != "4.17.21" {
		t.Errorf("lodash version: %+v", byName["lodash"])
	}
}

func TestParseYarnLockSkipsLocalProtocols(t *testing.T) {
	data := []byte(`# yarn lockfile v1

"workspace@workspace:*":
  version "0.0.0-use.local"

"linked@link:../linked":
  version "0.0.0-use.local"

lodash@^4.17.20:
  version "4.17.21"
`)
	deps, err := parseYarnLock(data)
	if err != nil {
		t.Fatalf("parseYarnLock: %v", err)
	}
	if len(deps) != 1 || deps[0].Name != "lodash" {
		t.Fatalf("workspace and link specs must not be inventoried: %+v", deps)
	}
}

func TestParsePNPMLock(t *testing.T) {
	// pnpm 9 dropped the leading slash from package keys. Missing this shape
	// silently produced zero dependencies and a false clean scan.
	data := []byte(`lockfileVersion: '9.0'

importers:
  .:
    dependencies:
      express:
        specifier: ^4.19.0
        version: 4.19.2
    devDependencies:
      '@scope/pkg':
        specifier: ^1.2.0
        version: 1.2.3

packages:
  express@4.19.2:
    resolution: {integrity: sha512-x}
  '@scope/pkg@1.2.3':
    resolution: {integrity: sha512-y}

snapshots:
  express@4.19.2: {}
  '@scope/pkg@1.2.3': {}
  lodash@4.17.20: {}
`)
	deps, err := parsePNPMLock(data)
	if err != nil {
		t.Fatalf("parsePNPMLock: %v", err)
	}
	byName := depNames(deps)
	if len(deps) != 3 {
		t.Fatalf("expected 3 dependencies, got %d: %+v", len(deps), deps)
	}
	if byName["express"].Version != "4.19.2" || !byName["express"].Direct {
		t.Errorf("express: %+v", byName["express"])
	}
	if byName["@scope/pkg"].Version != "1.2.3" || !byName["@scope/pkg"].Direct {
		t.Errorf("scoped dependency: %+v", byName["@scope/pkg"])
	}
	if byName["@scope/pkg"].Scope != model.ScopeDevelopment {
		t.Errorf("dev scope: %+v", byName["@scope/pkg"])
	}
	if byName["lodash"].Direct || byName["lodash"].Scope != model.ScopeUnknown {
		t.Errorf("transitive dependency must stay transitive: %+v", byName["lodash"])
	}
}

func TestParsePNPMLockV6LeadingSlash(t *testing.T) {
	// Older pnpm versions keep the leading slash and peer suffixes.
	data := []byte(`lockfileVersion: '6.0'
packages:
  /express@4.18.2:
    resolution: {integrity: sha512-x}
  /@scope/pkg@1.2.3(react@18.2.0):
    resolution: {integrity: sha512-y}
`)
	deps, err := parsePNPMLock(data)
	if err != nil {
		t.Fatalf("parsePNPMLock: %v", err)
	}
	byName := depNames(deps)
	if len(deps) != 2 {
		t.Fatalf("expected 2 dependencies, got %d: %+v", len(deps), deps)
	}
	if byName["@scope/pkg"].Version != "1.2.3" {
		t.Errorf("scoped peer suffix: %+v", byName["@scope/pkg"])
	}
}

func TestParsePNPMLockPeerSuffixRefs(t *testing.T) {
	data := []byte(`lockfileVersion: '6.0'
importers:
  .:
    dependencies:
      '@scope/pkg':
        specifier: ^1.2.0
        version: 1.2.3(react@18.2.0)
packages:
  /@scope/pkg@1.2.3(react@18.2.0):
    resolution: {integrity: sha512-y}
  /react@18.2.0:
    resolution: {integrity: sha512-z}
`)
	deps, err := parsePNPMLock(data)
	if err != nil {
		t.Fatalf("parsePNPMLock: %v", err)
	}
	byName := depNames(deps)
	if pkg := byName["@scope/pkg"]; !pkg.Direct || pkg.Version != "1.2.3" || pkg.Scope != model.ScopeProduction {
		t.Fatalf("a peer-suffixed importer ref must resolve its direct dependency: %+v", pkg)
	}
	if react := byName["react"]; react.Version != "18.2.0" || react.Direct {
		t.Fatalf("react: %+v", react)
	}
}

func TestPNPMRefVersionPeerSuffixes(t *testing.T) {
	cases := map[string]string{
		"1.2.3":                           "1.2.3",
		"1.2.3(react@18.2.0)":             "1.2.3",
		"1.2.3_react@18.2.0":              "1.2.3",
		"/@scope/pkg@1.2.3":               "1.2.3",
		"/@scope/pkg@1.2.3(react@18.2.0)": "1.2.3",
		"/@scope/pkg@1.2.3_react@18.2.0":  "1.2.3",
	}
	for raw, want := range cases {
		if got, ok := pnpmRefVersion(raw); !ok || got != want {
			t.Errorf("pnpmRefVersion(%q) = %q, %v; want %q", raw, got, ok, want)
		}
	}
	if _, ok := pnpmVersion("@scope/pkg", "other@9.9.9"); ok {
		t.Error("a full key for a different package must be rejected")
	}
	if version, ok := pnpmVersion("underscore-pkg", "2.0.0_react@18.2.0"); !ok || version != "2.0.0" {
		t.Errorf("underscore peer suffix: %q, %v", version, ok)
	}
}

func TestParsePNPMLockV5UnderscorePeerKey(t *testing.T) {
	data := []byte(`lockfileVersion: '5.4'
dependencies:
  express: 4.18.2
packages:
  /express/4.18.2:
    dependencies:
      accepts: 1.3.8
  /accepts/1.3.8_express@4.18.2:
    resolution: {integrity: sha512-y}
`)
	deps, err := parsePNPMLock(data)
	if err != nil {
		t.Fatalf("parsePNPMLock: %v", err)
	}
	byName := depNames(deps)
	if accepts := byName["accepts"]; accepts.Version != "1.3.8" {
		t.Fatalf("v5 peer suffix must not corrupt the package name: %+v", deps)
	}
	if !byName["express"].Direct {
		t.Fatalf("root dependency must be direct: %+v", byName["express"])
	}
}

func TestParsePNPMLockV9Graph(t *testing.T) {
	inventory, warnings, err := Analyze(filepath.Join("testdata", "pnpm-v9"), nil, 20<<20)
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if len(warnings) != 0 {
		t.Fatalf("warnings: %+v", warnings)
	}
	if len(inventory.Edges) != 1 {
		t.Fatalf("edges: %+v", inventory.Edges)
	}
	want := model.DependencyEdge{
		From: "pkg:npm/express@4.19.2",
		To:   "pkg:npm/accepts@1.3.8",
	}
	if inventory.Edges[0] != want {
		t.Fatalf("edge: %+v, want %+v", inventory.Edges[0], want)
	}
	if !inventory.Coverage.InventoryComplete {
		t.Fatalf("coverage must be complete: %+v", inventory.Coverage)
	}
}

func TestParseGoMod(t *testing.T) {
	data := []byte(`module example.com/app

go 1.22

require (
	github.com/gin-gonic/gin v1.9.1
	golang.org/x/crypto v0.14.0 // indirect
)

require github.com/other/dep v1.0.0
`)
	deps, err := parseGoMod(data)
	if err != nil {
		t.Fatalf("parseGoMod: %v", err)
	}
	if len(deps) != 3 {
		t.Fatalf("expected 3 requirements, got %d: %+v", len(deps), deps)
	}
	byName := depNames(deps)
	if !byName["github.com/gin-gonic/gin"].Direct || !byName["github.com/other/dep"].Direct {
		t.Errorf("explicit go.mod requirements must be direct: %+v", deps)
	}
	if byName["golang.org/x/crypto"].Direct {
		t.Errorf("// indirect requirements must be transitive: %+v", byName["golang.org/x/crypto"])
	}
	for _, d := range deps {
		if d.Ecosystem != model.EcosystemGo {
			t.Errorf("go.mod deps must be Go modules: %+v", d)
		}
	}
}

func TestParseGoModIgnoresNonRequireDirectives(t *testing.T) {
	data := []byte(`module example.com/app

go 1.22

require example.com/real v1.2.3

retract v1.0.0
retract [v1.0.0, v1.1.0]
exclude example.com/bad v1.0.0
replace example.com/old => example.com/new v1.2.0
`)
	deps, err := parseGoMod(data)
	if err != nil {
		t.Fatalf("parseGoMod: %v", err)
	}
	if len(deps) != 1 || deps[0].Name != "example.com/real" {
		t.Fatalf("only require directives are dependencies: %+v", deps)
	}
}

func TestParseGoSum(t *testing.T) {
	data := []byte(`github.com/gin-gonic/gin v1.9.1 h1:abc=
github.com/gin-gonic/gin v1.9.1/go.mod h1:def=
golang.org/x/net v0.17.0 h1:ghi=
github.com/Azure/go-ansiterm v0.0.0-20250102033503-faa5f7b0171c h1:jkl=
`)
	deps, err := parseGoSum(data)
	if err != nil {
		t.Fatalf("parseGoSum: %v", err)
	}
	// The /go.mod checksum line must not create a duplicate entry.
	if len(deps) != 3 {
		t.Fatalf("expected 3 modules, got %d: %+v", len(deps), deps)
	}
	for _, d := range deps {
		if d.Direct {
			t.Errorf("go.sum entries are classified as transitive: %+v", d)
		}
	}
	// Pseudo-versions must be preserved in full, not truncated at the dash.
	var pseudo string
	for _, d := range deps {
		if d.Name == "github.com/Azure/go-ansiterm" {
			pseudo = d.Version
		}
	}
	if pseudo != "v0.0.0-20250102033503-faa5f7b0171c" {
		t.Fatalf("pseudo-version truncated: %q", pseudo)
	}
}

func TestParseRequirements(t *testing.T) {
	data := []byte(`# app requirements
flask==2.2.5
requests[security] == 2.31.0
django>=4.2
numpy===1.26.0  # pinned exactly
`)
	deps, err := parseRequirements(data)
	if err != nil {
		t.Fatalf("parseRequirements: %v", err)
	}
	byName := depNames(deps)
	if len(deps) != 3 {
		t.Fatalf("expected 3 pinned dependencies, got %d: %+v", len(deps), deps)
	}
	if byName["flask"].Version != "2.2.5" || byName["flask"].Ecosystem != model.EcosystemPyPI {
		t.Errorf("flask: %+v", byName["flask"])
	}
	if byName["numpy"].Version != "1.26.0" {
		t.Errorf("numpy: %+v", byName["numpy"])
	}
}

func TestPURL(t *testing.T) {
	cases := []struct {
		eco     model.Ecosystem
		name    string
		version string
		want    string
	}{
		{model.EcosystemNPM, "lodash", "4.17.20", "pkg:npm/lodash@4.17.20"},
		{model.EcosystemNPM, "@scope/pkg", "1.2.3", "pkg:npm/%40scope/pkg@1.2.3"},
		{model.EcosystemGo, "github.com/gin-gonic/gin", "v1.9.1", "pkg:golang/github.com/gin-gonic/gin@v1.9.1"},
		{model.EcosystemPyPI, "Flask", "2.2.5", "pkg:pypi/flask@2.2.5"},
	}
	for _, c := range cases {
		if got := PURL(c.eco, c.name, c.version); got != c.want {
			t.Errorf("PURL(%s, %s, %s) = %q, want %q", c.eco, c.name, c.version, got, c.want)
		}
	}
}

func TestAnalyzeEndToEnd(t *testing.T) {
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
	write("requirements.txt", "flask==2.2.5\n")
	// A nested manifest inside node_modules must be ignored.
	write("node_modules/evil/package-lock.json", `{"lockfileVersion": 3, "packages": {}}`)

	inventory, warnings, err := Analyze(root, nil, 20<<20)
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if len(warnings) != 0 {
		t.Fatalf("unexpected warnings: %+v", warnings)
	}
	byName := depNames(inventory.Dependencies)
	if len(inventory.Dependencies) != 3 {
		t.Fatalf("expected 3 dependencies, got %d: %+v", len(inventory.Dependencies), inventory.Dependencies)
	}
	if !byName["lodash"].Direct {
		t.Errorf("lodash direct flag should come from package.json")
	}
	if byName["transitive"].Direct {
		t.Errorf("undeclared lockfile package must be transitive")
	}
	if len(inventory.Manifests) != 3 {
		t.Errorf("root manifests should be discovered (package.json included), got %v", inventory.Manifests)
	}
	for _, m := range inventory.Manifests {
		if filepath.ToSlash(m) != "package.json" && filepath.ToSlash(m) != "package-lock.json" && filepath.ToSlash(m) != "requirements.txt" {
			t.Errorf("unexpected manifest discovered: %s", m)
		}
	}
	counts := inventory.EcosystemCount()
	if counts[model.EcosystemNPM] != 2 || counts[model.EcosystemPyPI] != 1 {
		t.Errorf("ecosystem counts: %+v", counts)
	}
}

func TestAnalyzePrefersGoModOverGoSum(t *testing.T) {
	root := t.TempDir()
	writeFile := func(rel, content string) {
		t.Helper()
		path := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	writeFile("go.mod", `module example/app

go 1.27

require gopkg.in/yaml.v3 v3.0.1
`)
	// go.sum keeps checksums for every version in the module graph, including
	// older pseudo-versions that must not be inventoried.
	writeFile("go.sum", `gopkg.in/yaml.v3 v3.0.0-20200313102051-9f266ea9e77c h1:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa=
gopkg.in/yaml.v3 v3.0.1 h1:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb=
`)

	inventory, warnings, err := Analyze(root, nil, 1<<20)
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if len(warnings) != 0 {
		t.Fatalf("warnings: %+v", warnings)
	}
	byName := depNames(inventory.Dependencies)
	dep, ok := byName["gopkg.in/yaml.v3"]
	if !ok {
		t.Fatalf("yaml.v3 missing: %+v", inventory.Dependencies)
	}
	if dep.Version != "v3.0.1" {
		t.Fatalf("selected version must come from go.mod, got %q", dep.Version)
	}
	if len(inventory.Dependencies) != 1 {
		t.Fatalf("go.sum must not add dependencies when go.mod exists: %+v", inventory.Dependencies)
	}
}

func TestParseGoModSkipsComments(t *testing.T) {
	data := []byte(`module example.com/app

// v1.4.2 upgrade note
require (
	// indirect? comment v1.4.2
	github.com/gin-gonic/gin v1.9.1
)

/* block comment v2.0.0 */
`)
	deps, err := parseGoMod(data)
	if err != nil {
		t.Fatalf("parseGoMod: %v", err)
	}
	if len(deps) != 1 || deps[0].Name != "github.com/gin-gonic/gin" {
		t.Fatalf("comments must not be parsed as modules: %+v", deps)
	}
}

func TestDiscoverExcludes(t *testing.T) {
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
	write("package-lock.json", `{"lockfileVersion": 3, "packages": {}}`)
	write("testdata/package-lock.json", `{"lockfileVersion": 3, "packages": {}}`)
	write("testdata/subdir/go.mod", "module example.com/fixture\n")

	sources, err := Discover(root, []string{"testdata"})
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	if len(sources) != 1 || sources[0].Path != "package-lock.json" {
		t.Fatalf("excluded prefix must be skipped: %+v", sources)
	}

	// Excluding a single file prefix also works.
	all, err := Discover(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 3 {
		t.Fatalf("expected 3 manifests without excludes, got %+v", all)
	}
}

func TestDiscoverSkipsToolCaches(t *testing.T) {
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
	write("go.mod", "module example.com/app\n")
	write(".gomodcache/vendor/mod/go.mod", "module example.com/not-project\n")
	write("node_modules/pkg/package-lock.json", `{"lockfileVersion": 3, "packages": {}}`)

	sources, err := Discover(root, nil)
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	if len(sources) != 1 || sources[0].Path != "go.mod" {
		t.Fatalf("tool caches must be skipped: %+v", sources)
	}
}

func TestAnalyzeReportsMalformedManifest(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "package-lock.json"), []byte("{not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	write := func(name, content string) {
		if err := os.WriteFile(filepath.Join(root, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("requirements.txt", "flask==2.2.5\n")

	inventory, warnings, err := Analyze(root, nil, 20<<20)
	if err != nil {
		t.Fatalf("Analyze must not fail on malformed manifests: %v", err)
	}
	if len(warnings) != 1 || warnings[0].Path != "package-lock.json" {
		t.Fatalf("expected one warning for package-lock.json: %+v", warnings)
	}
	if len(inventory.Dependencies) != 1 {
		t.Fatalf("valid manifests must still be processed: %+v", inventory.Dependencies)
	}
}

func TestParseYarnBerryLock(t *testing.T) {
	data := []byte(`__metadata:
  version: 8
  cacheKey: 10c0

"lodash@npm:^4.17.0":
  version: 4.17.21
  resolution: "lodash@npm:4.17.21"
  languageName: node
  linkType: hard

"@babel/runtime@npm:^7.22.0, @babel/runtime@npm:^7.22.5":
  version: 7.24.0
  languageName: node
  linkType: hard
`)
	deps, err := parseYarnLock(data)
	if err != nil {
		t.Fatalf("parseYarnLock: %v", err)
	}
	byName := depNames(deps)
	if len(deps) != 2 {
		t.Fatalf("deps: %+v", deps)
	}
	if byName["lodash"].Version != "4.17.21" || byName["@babel/runtime"].Version != "7.24.0" {
		t.Fatalf("berry versions: %+v", deps)
	}
}

func TestParsePoetryAndUVLock(t *testing.T) {
	data := []byte(`[[package]]
name = "requests"
version = "2.31.0"
optional = false

[[package]]
name = "idna"
version = "3.4"
`)
	for _, parser := range []func([]byte) ([]model.Dependency, error){parseTomlPackageLock, parseTomlPackageLock} {
		deps, err := parser(data)
		if err != nil {
			t.Fatalf("parser: %v", err)
		}
		if len(deps) != 2 || depNames(deps)["idna"].Version != "3.4" {
			t.Fatalf("deps: %+v", deps)
		}
	}
}

func TestParsePipfileLock(t *testing.T) {
	deps, err := parsePipfileLock([]byte(`{
		"default": {"requests": {"version": "==2.31.0"}},
		"develop": {"pytest": {"version": "==8.0.0"}}
	}`))
	if err != nil {
		t.Fatalf("parsePipfileLock: %v", err)
	}
	byName := depNames(deps)
	if len(deps) != 2 || byName["requests"].Version != "2.31.0" || byName["pytest"].Scope != model.ScopeDevelopment {
		t.Fatalf("deps: %+v", deps)
	}
	if byName["pytest"].Direct {
		t.Fatalf("Pipfile.lock alone cannot prove directness: %+v", deps)
	}
}

func TestParsePipfileLockReportsUnpinnedEntries(t *testing.T) {
	deps, notes, err := parsePipfileLockDetailed([]byte(`{
		"default": {
			"requests": {"version": "==2.31.0"},
			"local": {"path": ".", "editable": true},
			"unpinned": {"version": "*"}
		}
	}`))
	if err != nil {
		t.Fatalf("parsePipfileLockDetailed: %v", err)
	}
	if len(deps) != 1 || deps[0].Name != "requests" {
		t.Fatalf("only pinned registry packages belong in the inventory: %+v", deps)
	}
	if len(notes) != 2 {
		t.Fatalf("unpinned entries must be reported, got %v", notes)
	}
}

func TestPipfileDirectClassification(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "Pipfile", `[packages]
requests = "*"
"PyYAML" = {version = ">=6"}

[dev-packages]
pytest = "*"
`)
	writeFile(t, root, "Pipfile.lock", `{
		"default": {
			"requests": {"version": "==2.31.0"},
			"pyyaml": {"version": "==6.0.1"},
			"urllib3": {"version": "==2.0.7"}
		},
		"develop": {"pytest": {"version": "==8.0.0"}}
	}`)
	inventory, warnings, err := Analyze(root, nil, 1<<20)
	if err != nil || len(warnings) != 0 {
		t.Fatalf("Analyze: %v %v", err, warnings)
	}
	byName := depNames(inventory.Dependencies)
	if !byName["requests"].Direct || !byName["pyyaml"].Direct {
		t.Fatalf("Pipfile declarations must be direct: %+v", inventory.Dependencies)
	}
	if byName["urllib3"].Direct {
		t.Fatalf("transitive lock entries must not be direct: %+v", byName["urllib3"])
	}
	if !byName["pytest"].Direct || byName["pytest"].Scope != model.ScopeDevelopment {
		t.Fatalf("dev dependency: %+v", byName["pytest"])
	}
	if !inventory.Coverage.InventoryComplete {
		t.Fatalf("coverage: %+v", inventory.Coverage)
	}
}

func TestPyprojectExtrasAndMarkersAreDirect(t *testing.T) {
	names, err := parsePyprojectDirect([]byte(`[project]
dependencies = [
	"requests[security]>=2.31",
	"importlib-metadata>=6; python_version < '3.10'",
]
`))
	if err != nil {
		t.Fatalf("parsePyprojectDirect: %v", err)
	}
	if !names["requests"] || !names["importlib-metadata"] {
		t.Fatalf("extras and markers must not hide the distribution name: %+v", names)
	}

	names, err = parsePyprojectDirect([]byte(`[tool.poetry.dependencies]
django = "^4.2"

[tool.poetry.group.dev.dependencies]
pytest = "^8.0"

[tool.poetry.group.docs.dependencies]
sphinx = "^7.0"
`))
	if err != nil {
		t.Fatalf("parsePyprojectDirect: %v", err)
	}
	if !names["django"] || !names["pytest"] || !names["sphinx"] {
		t.Fatalf("poetry group dependencies must be direct: %+v", names)
	}
}

func TestParseRequirementsNormalizesPyPINames(t *testing.T) {
	deps, err := parseRequirements([]byte("PyYAML==6.0\nzope.interface==6.0\n"))
	if err != nil {
		t.Fatalf("parseRequirements: %v", err)
	}
	byName := depNames(deps)
	if byName["pyyaml"].Version != "6.0" || byName["zope-interface"].Version != "6.0" {
		t.Fatalf("names must be PEP 503-normalized: %+v", deps)
	}
}

func TestPyprojectDirectClassification(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "pyproject.toml", `[project]
name = "app"
dependencies = ["requests>=2.31", "idna>=3"]
`)
	writeFile(t, root, "poetry.lock", `[[package]]
name = "requests"
version = "2.31.0"

[[package]]
name = "idna"
version = "3.4"

[[package]]
name = "urllib3"
version = "2.0.7"
`)
	inventory, warnings, err := Analyze(root, nil, 1<<20)
	if err != nil || len(warnings) != 0 {
		t.Fatalf("Analyze: %v %v", err, warnings)
	}
	byName := depNames(inventory.Dependencies)
	if len(inventory.Dependencies) != 3 {
		t.Fatalf("deps: %+v", inventory.Dependencies)
	}
	if !byName["requests"].Direct || !byName["idna"].Direct || byName["urllib3"].Direct {
		t.Fatalf("direct flags: %+v", inventory.Dependencies)
	}
}

func TestNPMWorkspaceDirectClassification(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "package.json", `{"dependencies": {}}`)
	writeFile(t, root, "packages/app/package.json", `{"dependencies": {"lodash": "^4.17.0"}}`)
	writeFile(t, root, "package-lock.json", `{
		"lockfileVersion": 3,
		"packages": {
			"": {"name": "app", "version": "1.0.0"},
			"node_modules/lodash": {"version": "4.17.20"},
			"node_modules/lodash/node_modules/bar": {"version": "1.0.0"}
		}
	}`)
	inventory, warnings, err := Analyze(root, nil, 1<<20)
	if err != nil || len(warnings) != 0 {
		t.Fatalf("Analyze: %v %v", err, warnings)
	}
	byName := depNames(inventory.Dependencies)
	if !byName["lodash"].Direct || byName["bar"].Direct {
		t.Fatalf("workspace direct flags: %+v", inventory.Dependencies)
	}
}

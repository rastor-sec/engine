package manifests

import (
	"strings"
	"testing"

	"github.com/rastor-sec/engine/internal/model"
)

func TestCoverageEmptyRepositoryIsIncomplete(t *testing.T) {
	inventory, warnings, err := Analyze(t.TempDir(), nil, 1<<20)
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if len(warnings) != 0 {
		t.Fatalf("warnings: %+v", warnings)
	}
	if inventory.Coverage.InventoryComplete {
		t.Fatalf("a repository without manifests cannot be complete: %+v", inventory.Coverage)
	}
	if inventory.Coverage.ManifestsDiscovered != 0 {
		t.Fatalf("manifests: %+v", inventory.Coverage)
	}
	if len(inventory.Coverage.Reasons) == 0 ||
		!strings.Contains(strings.Join(inventory.Coverage.Reasons, " "), "no supported manifests") {
		t.Fatalf("an empty repository must explain its coverage gap: %+v", inventory.Coverage)
	}
}

func TestCoverageBrokenManifestIsIncomplete(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "package-lock.json", `{"lockfileVersion": 3, "packages": `)
	inventory, warnings, err := Analyze(root, nil, 1<<20)
	if err != nil {
		t.Fatalf("Analyze must not abort on a broken manifest: %v", err)
	}
	if len(warnings) != 1 {
		t.Fatalf("warnings: %+v", warnings)
	}
	if inventory.Coverage.ManifestsFailed != 1 || inventory.Coverage.InventoryComplete {
		t.Fatalf("coverage: %+v", inventory.Coverage)
	}
	if len(inventory.Coverage.Reasons) == 0 {
		t.Fatal("the parse failure must be explained")
	}
}

func TestCoverageEmptyLockfileIsIncomplete(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "pnpm-lock.yaml", "lockfileVersion: '9.0'\nimporters:\n  .: {}\n")
	inventory, warnings, err := Analyze(root, nil, 1<<20)
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if len(warnings) != 1 {
		t.Fatalf("an empty lockfile must be a warning: %+v", warnings)
	}
	if inventory.Coverage.InventoryComplete {
		t.Fatalf("coverage: %+v", inventory.Coverage)
	}
	found := false
	for _, reason := range inventory.Coverage.Reasons {
		if strings.Contains(reason, "no package entries") || strings.Contains(reason, "no dependencies found") {
			found = true
		}
	}
	if !found {
		t.Fatalf("reason must mention the empty lockfile: %+v", inventory.Coverage.Reasons)
	}
}

func TestCoveragePackageJSONWithoutLockfileIsIncomplete(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "package.json", `{"dependencies": {"lodash": "^4.17.0"}}`)
	inventory, _, err := Analyze(root, nil, 1<<20)
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if inventory.Coverage.InventoryComplete {
		t.Fatalf("declared dependencies without a lockfile are not inventoried: %+v", inventory.Coverage)
	}
}

func TestCoverageLocalOnlyDeclarationsDoNotRequireLockfile(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "package.json", `{"dependencies": {"@local/lib": "file:../lib"}}`)
	inventory, _, err := Analyze(root, nil, 1<<20)
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if !inventory.Coverage.InventoryComplete {
		t.Fatalf("local links have no registry version to resolve: %+v", inventory.Coverage)
	}
	if len(inventory.Dependencies) != 0 {
		t.Fatalf("local links must not be inventoried as registry packages: %+v", inventory.Dependencies)
	}
}

func TestCoverageUnpinnedRequirementIsIncomplete(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "requirements.txt", "flask==2.2.5\ndjango>=4.2\n")
	inventory, warnings, err := Analyze(root, nil, 1<<20)
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if len(warnings) != 0 {
		t.Fatalf("warnings: %+v", warnings)
	}
	if len(inventory.Dependencies) != 1 || inventory.Dependencies[0].Name != "flask" {
		t.Fatalf("dependencies: %+v", inventory.Dependencies)
	}
	if inventory.Coverage.InventoryComplete {
		t.Fatalf("an unpinned requirement must make the inventory incomplete: %+v", inventory.Coverage)
	}
	found := false
	for _, reason := range inventory.Coverage.Reasons {
		if strings.Contains(reason, "django") {
			found = true
		}
	}
	if !found {
		t.Fatalf("reason must name the omitted requirement: %+v", inventory.Coverage.Reasons)
	}
}

func TestCoverageDeclaredDependencyMissingFromLockfile(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "package.json", `{"dependencies": {"lodash": "^4.17.0", "express": "^4.19.0"}}`)
	writeFile(t, root, "package-lock.json", `{"lockfileVersion": 3, "packages": {
		"node_modules/lodash": {"version": "4.17.20"}
	}}`)
	inventory, _, err := Analyze(root, nil, 1<<20)
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if inventory.Coverage.InventoryComplete {
		t.Fatalf("a stale lockfile must not look complete: %+v", inventory.Coverage)
	}
	found := false
	for _, reason := range inventory.Coverage.Reasons {
		if strings.Contains(reason, "express") && strings.Contains(reason, "not resolved") {
			found = true
		}
	}
	if !found {
		t.Fatalf("the unresolved declaration must be named: %+v", inventory.Coverage.Reasons)
	}
}

func TestCoveragePyprojectDeclarationMissingFromRequirements(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "pyproject.toml", `[project]
dependencies = ["flask>=2", "django>=4"]
`)
	writeFile(t, root, "requirements.txt", "flask==2.2.5\n")
	inventory, _, err := Analyze(root, nil, 1<<20)
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if inventory.Coverage.InventoryComplete {
		t.Fatalf("a partial requirements file must not look complete: %+v", inventory.Coverage)
	}
	found := false
	for _, reason := range inventory.Coverage.Reasons {
		if strings.Contains(reason, "django") && strings.Contains(reason, "not resolved") {
			found = true
		}
	}
	if !found {
		t.Fatalf("the unresolved pyproject declaration must be named: %+v", inventory.Coverage.Reasons)
	}
}

func TestCoverageRootLockfileCoversWorkspaceMembers(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "package.json", `{"name": "root", "private": true}`)
	writeFile(t, root, "package-lock.json", `{"lockfileVersion": 3, "packages": {
		"": {"name": "root", "version": "1.0.0"},
		"node_modules/workspace-pkg": {"version": "1.0.0"}
	}}`)
	writeFile(t, root, "packages/member/package.json", `{"name": "member", "dependencies": {"workspace-pkg": "^1.0.0"}}`)

	inventory, _, err := Analyze(root, nil, 1<<20)
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if !inventory.Coverage.InventoryComplete {
		t.Fatalf("a root lockfile must resolve workspace members: %+v", inventory.Coverage)
	}
	byName := depNames(inventory.Dependencies)
	if !byName["workspace-pkg"].Direct {
		t.Fatalf("workspace member declaration must be direct: %+v", byName["workspace-pkg"])
	}
}

func TestCoverageNestedLockfileDoesNotSatisfyParentDeclaration(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "package.json", `{"dependencies": {"express": "^4.19.0"}}`)
	writeFile(t, root, "package-lock.json", `{"lockfileVersion": 3, "packages": {
		"node_modules/lodash": {"version": "4.17.20"}
	}}`)
	writeFile(t, root, "tools/app/package.json", `{"dependencies": {"express": "^4.19.0"}}`)
	writeFile(t, root, "tools/app/package-lock.json", `{"lockfileVersion": 3, "packages": {
		"node_modules/express": {"version": "4.19.2"}
	}}`)

	inventory, _, err := Analyze(root, nil, 1<<20)
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if inventory.Coverage.InventoryComplete {
		t.Fatalf("a nested lockfile must not vouch for the parent: %+v", inventory.Coverage)
	}
	found := false
	for _, reason := range inventory.Coverage.Reasons {
		if strings.Contains(reason, "package.json") && !strings.Contains(reason, "tools/app") &&
			strings.Contains(reason, "express") {
			found = true
		}
	}
	if !found {
		t.Fatalf("the parent's unresolved declaration must be named: %+v", inventory.Coverage.Reasons)
	}
}

func TestCoverageNestedLockfileClassifiesItsOwnDirectDependencies(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "package.json", `{"name": "root", "private": true}`)
	writeFile(t, root, "package-lock.json", `{"lockfileVersion": 3, "packages": {
		"node_modules/lodash": {"version": "4.17.20"}
	}}`)
	writeFile(t, root, "packages/app/package.json", `{"dependencies": {"lodash": "^4.17.21"}}`)
	writeFile(t, root, "packages/app/package-lock.json", `{"lockfileVersion": 3, "packages": {
		"node_modules/lodash": {"version": "4.17.21"}
	}}`)

	inventory, _, err := Analyze(root, nil, 1<<20)
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	var rootLodash, nestedLodash *model.Dependency
	for i := range inventory.Dependencies {
		dep := &inventory.Dependencies[i]
		if dep.Name != "lodash" {
			continue
		}
		switch dep.Version {
		case "4.17.20":
			rootLodash = dep
		case "4.17.21":
			nestedLodash = dep
		}
	}
	if rootLodash == nil || nestedLodash == nil {
		t.Fatalf("both versions must be inventoried: %+v", inventory.Dependencies)
	}
	if rootLodash.Direct {
		t.Fatalf("the root lockfile's transitive copy must stay transitive: %+v", rootLodash)
	}
	if !nestedLodash.Direct {
		t.Fatalf("the nested project's declaration must be direct: %+v", nestedLodash)
	}
}

func TestCoverageCountsEachManifestOnce(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "go.mod", "module example.com/app\n\ngo 1.22\n\nrequire github.com/gin-gonic/gin v1.9.1\n")
	writeFile(t, root, "go.sum", "github.com/gin-gonic/gin v1.9.1 h1:abc=\n")
	inventory, _, err := Analyze(root, nil, 1<<20)
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if inventory.Coverage.ManifestsDiscovered != 2 {
		t.Fatalf("discovered: %+v", inventory.Coverage)
	}
	if inventory.Coverage.ManifestsParsed != 2 {
		t.Fatalf("each manifest must be counted once: %+v", inventory.Coverage)
	}
	if !inventory.Coverage.InventoryComplete {
		t.Fatalf("go.mod plus go.sum is a complete inventory: %+v", inventory.Coverage)
	}
}

func TestCoverageUnsupportedManifestsAreReported(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "Cargo.toml", "[package]\nname = \"app\"\n")
	writeFile(t, root, "web/pom.xml", "<project/>")
	writeFile(t, root, "node_modules/dep/Cargo.toml", "[package]\nname = \"dep\"\n")
	inventory, _, err := Analyze(root, nil, 1<<20)
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if inventory.Coverage.InventoryComplete {
		t.Fatalf("unsupported ecosystems must make the inventory incomplete: %+v", inventory.Coverage)
	}
	reasons := strings.Join(inventory.Coverage.Reasons, "\n")
	if !strings.Contains(reasons, "Cargo.toml") || !strings.Contains(reasons, "Rust") {
		t.Fatalf("Rust manifest must be explained: %+v", inventory.Coverage.Reasons)
	}
	if !strings.Contains(reasons, "pom.xml") || !strings.Contains(reasons, "Maven") {
		t.Fatalf("Maven manifest must be explained: %+v", inventory.Coverage.Reasons)
	}
	if strings.Contains(reasons, "node_modules") {
		t.Fatalf("ignored directories must not be reported: %+v", inventory.Coverage.Reasons)
	}
}

func TestCoverageLegacyPythonManifestOnlyWhenItDeclaresDependencies(t *testing.T) {
	shim := t.TempDir()
	writeFile(t, shim, "pyproject.toml", "[project]\nname = \"app\"\n")
	writeFile(t, shim, "setup.py", "from setuptools import setup\nsetup()\n")
	inventory, _, err := Analyze(shim, nil, 1<<20)
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if !inventory.Coverage.InventoryComplete {
		t.Fatalf("a bare setup.py shim is not a coverage gap: %+v", inventory.Coverage)
	}

	declares := t.TempDir()
	writeFile(t, declares, "pyproject.toml", "[project]\nname = \"app\"\n")
	writeFile(t, declares, "setup.py", "from setuptools import setup\nsetup(install_requires=[\"requests==2.31.0\"])\n")
	inventory, _, err = Analyze(declares, nil, 1<<20)
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if inventory.Coverage.InventoryComplete {
		t.Fatalf("setup.py dependencies are not inventoried: %+v", inventory.Coverage)
	}
	if !strings.Contains(strings.Join(inventory.Coverage.Reasons, "\n"), "setup.py") {
		t.Fatalf("setup.py must be explained: %+v", inventory.Coverage.Reasons)
	}
}

func TestCoveragePipToolsInputIsReported(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "requirements.in", "requests>=2.31.0\n")
	inventory, _, err := Analyze(root, nil, 1<<20)
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if inventory.Coverage.InventoryComplete {
		t.Fatalf("requirements.in is not a resolved inventory: %+v", inventory.Coverage)
	}
	if !strings.Contains(strings.Join(inventory.Coverage.Reasons, "\n"), "requirements.in") {
		t.Fatalf("requirements.in must be explained: %+v", inventory.Coverage.Reasons)
	}
}

func TestCoverageScopesProductionAndDevelopment(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "package.json", `{
		"dependencies": {"express": "^4.19.0"},
		"devDependencies": {"jest": "^29.0.0"}
	}`)
	writeFile(t, root, "package-lock.json", `{"lockfileVersion": 3, "packages": {
		"node_modules/express": {"version": "4.19.2"},
		"node_modules/jest": {"version": "29.7.0", "dev": true},
		"node_modules/transitive": {"version": "1.0.0"}
	}}`)
	inventory, _, err := Analyze(root, nil, 1<<20)
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	byName := depNames(inventory.Dependencies)
	if byName["express"].Scope != "production" || !byName["express"].Direct {
		t.Errorf("express: %+v", byName["express"])
	}
	if byName["jest"].Scope != "development" || !byName["jest"].Direct {
		t.Errorf("jest: %+v", byName["jest"])
	}
	if byName["transitive"].Direct || byName["transitive"].Scope != "production" {
		t.Errorf("transitive package: %+v", byName["transitive"])
	}
	if !inventory.Coverage.InventoryComplete {
		t.Fatalf("coverage: %+v", inventory.Coverage)
	}
}

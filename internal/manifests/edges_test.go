package manifests

import (
	"os"
	"path/filepath"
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

func edgePURL(name, version string) string {
	return PURL(model.EcosystemNPM, name, version)
}

func TestParsePackageLockEdgesV3(t *testing.T) {
	data := []byte(`{
		"lockfileVersion": 3,
		"packages": {
			"": {"dependencies": {"express": "^4.16.0"}},
			"node_modules/express": {"version": "4.16.0", "dependencies": {"accepts": "1.3.8"}},
			"node_modules/accepts": {"version": "1.3.8", "dependencies": {"mime-types": "2.1.35"}},
			"node_modules/mime-types": {"version": "2.1.35"}
		}
	}`)
	edges, err := parsePackageLockEdges(data)
	if err != nil {
		t.Fatalf("edges: %v", err)
	}
	if len(edges) != 2 {
		t.Fatalf("expected 2 edges, got %d: %+v", len(edges), edges)
	}
	assertEdge(t, edges, edgePURL("express", "4.16.0"), edgePURL("accepts", "1.3.8"))
	assertEdge(t, edges, edgePURL("accepts", "1.3.8"), edgePURL("mime-types", "2.1.35"))
}

func TestParsePackageLockEdgesPreferNestedVersion(t *testing.T) {
	data := []byte(`{
		"lockfileVersion": 3,
		"packages": {
			"": {"dependencies": {"a": "^1.0.0"}},
			"node_modules/a": {"version": "1.0.0", "dependencies": {"b": "2.0.0"}},
			"node_modules/a/node_modules/b": {"version": "2.0.0"},
			"node_modules/b": {"version": "1.0.0"}
		}
	}`)
	edges, err := parsePackageLockEdges(data)
	if err != nil {
		t.Fatalf("edges: %v", err)
	}
	if len(edges) != 1 {
		t.Fatalf("expected 1 edge, got %d: %+v", len(edges), edges)
	}
	assertEdge(t, edges, edgePURL("a", "1.0.0"), edgePURL("b", "2.0.0"))
}

func TestParsePackageLockEdgesV1(t *testing.T) {
	data := []byte(`{
		"lockfileVersion": 1,
		"dependencies": {
			"express": {"version": "4.16.0", "dependencies": {
				"accepts": {"version": "1.3.8"}
			}},
			"lodash": {"version": "4.17.20"}
		}
	}`)
	edges, err := parsePackageLockEdges(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(edges) != 1 {
		t.Fatalf("edges: %+v", edges)
	}
	assertEdge(t, edges, edgePURL("express", "4.16.0"), edgePURL("accepts", "1.3.8"))
}

func TestParsePNPMLockEdges(t *testing.T) {
	data := []byte(`lockfileVersion: '9.0'
packages:
  /accepts@1.3.8:
    resolution: {integrity: sha512-x}
  /express@4.16.0:
    resolution: {integrity: sha512-y}
snapshots:
  /accepts@1.3.8: {}
  /express@4.16.0:
    dependencies:
      accepts: 1.3.8
`)
	edges, err := parsePNPMLockEdges(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(edges) != 1 {
		t.Fatalf("edges: %+v", edges)
	}
	assertEdge(t, edges, edgePURL("express", "4.16.0"), edgePURL("accepts", "1.3.8"))
}

func TestParseYarnLockEdges(t *testing.T) {
	data := []byte(`express@^4.16.0:
  version "4.16.0"
  dependencies:
    accepts "~1.3.8"

accepts@~1.3.8:
  version "1.3.8"
`)
	edges, err := parseYarnLockEdges(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(edges) != 1 {
		t.Fatalf("edges: %+v", edges)
	}
	assertEdge(t, edges, edgePURL("express", "4.16.0"), edgePURL("accepts", "1.3.8"))
}

func TestNormalizeEdgesDropsUnknownAndDuplicates(t *testing.T) {
	deps := []model.Dependency{
		dependency(model.EcosystemNPM, "express", "4.16.0", true),
		dependency(model.EcosystemNPM, "accepts", "1.3.8", false),
	}
	edges := []model.DependencyEdge{
		{From: edgePURL("express", "4.16.0"), To: edgePURL("accepts", "1.3.8")},
		{From: edgePURL("express", "4.16.0"), To: edgePURL("accepts", "1.3.8")},
		{From: edgePURL("express", "4.16.0"), To: edgePURL("ghost", "1.0.0")},
		{From: edgePURL("accepts", "1.3.8"), To: edgePURL("accepts", "1.3.8")},
	}
	normalized := normalizeEdges(edges, deps)
	if len(normalized) != 1 {
		t.Fatalf("normalized: %+v", normalized)
	}
}

func TestAnalyzeCollectsEdges(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "package.json", `{"dependencies": {"express": "^4.16.0"}}`)
	writeFile(t, root, "package-lock.json", `{
		"lockfileVersion": 3,
		"packages": {
			"": {"dependencies": {"express": "^4.16.0"}},
			"node_modules/express": {"version": "4.16.0", "dependencies": {"accepts": "1.3.8"}},
			"node_modules/accepts": {"version": "1.3.8"}
		}
	}`)
	inventory, warnings, err := Analyze(root, nil, 1<<20)
	if err != nil || len(warnings) != 0 {
		t.Fatalf("Analyze: %v %v", err, warnings)
	}
	if len(inventory.Edges) != 1 {
		t.Fatalf("edges: %+v", inventory.Edges)
	}
	if inventory.Edges[0].From != edgePURL("express", "4.16.0") ||
		inventory.Edges[0].To != edgePURL("accepts", "1.3.8") {
		t.Fatalf("edge: %+v", inventory.Edges[0])
	}
}

func assertEdge(t *testing.T, edges []model.DependencyEdge, from, to string) {
	t.Helper()
	for _, edge := range edges {
		if edge.From == from && edge.To == to {
			return
		}
	}
	t.Fatalf("edge %s -> %s missing in %+v", from, to, edges)
}

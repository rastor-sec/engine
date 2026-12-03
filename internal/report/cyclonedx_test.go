package report

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/appsecuy/engine/internal/model"
)

func sampleInventory() model.Inventory {
	return model.Inventory{
		Path: ".",
		Dependencies: []model.Dependency{
			{Ecosystem: model.EcosystemNPM, Name: "lodash", Version: "4.17.20", Direct: true, PURL: "pkg:npm/lodash@4.17.20"},
			{Ecosystem: model.EcosystemNPM, Name: "@scope/pkg", Version: "1.2.3", Direct: true, PURL: "pkg:npm/%40scope/pkg@1.2.3"},
			{Ecosystem: model.EcosystemNPM, Name: "transitive", Version: "1.0.0", PURL: "pkg:npm/transitive@1.0.0"},
			{Ecosystem: model.EcosystemPyPI, Name: "flask", Version: "2.2.5", Direct: true, PURL: "pkg:pypi/flask@2.2.5"},
		},
	}
}

func TestCycloneDXStructure(t *testing.T) {
	now := func() time.Time { return time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC) }
	raw, err := CycloneDX(sampleInventory(), Options{EngineVersion: "test", Now: now})
	if err != nil {
		t.Fatalf("CycloneDX: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if doc["bomFormat"] != "CycloneDX" || doc["specVersion"] != "1.5" {
		t.Fatalf("unexpected bom header: %v", doc)
	}
	metadata := doc["metadata"].(map[string]any)
	if metadata["timestamp"] != "2026-12-02T12:00:00Z" {
		t.Errorf("timestamp: %v", metadata["timestamp"])
	}
	components := doc["components"].([]any)
	if len(components) != 4 {
		t.Fatalf("expected 4 components, got %d", len(components))
	}
	first := components[0].(map[string]any)
	if first["type"] != "library" || first["purl"] != "pkg:npm/lodash@4.17.20" {
		t.Errorf("component: %v", first)
	}
	if first["scope"] != "required" {
		t.Errorf("direct dependency must be scope=required: %v", first["scope"])
	}
	if components[2].(map[string]any)["scope"] != "optional" {
		t.Errorf("transitive dependency must be scope=optional")
	}
	scoped := components[1].(map[string]any)
	if scoped["group"] != "@scope" || scoped["name"] != "pkg" {
		t.Errorf("scoped package group/name: %v", scoped)
	}
}

func TestCycloneDXSerialIsDeterministic(t *testing.T) {
	now := func() time.Time { return time.Unix(0, 0).UTC() }
	a, err := CycloneDX(sampleInventory(), Options{EngineVersion: "test", Now: now})
	if err != nil {
		t.Fatal(err)
	}
	b, err := CycloneDX(sampleInventory(), Options{EngineVersion: "test", Now: now})
	if err != nil {
		t.Fatal(err)
	}
	if string(a) != string(b) {
		t.Fatal("SBOM output must be deterministic for the same input")
	}

	other := sampleInventory()
	other.Dependencies = other.Dependencies[:2]
	c, err := CycloneDX(other, Options{EngineVersion: "test", Now: now})
	if err != nil {
		t.Fatal(err)
	}
	var docA, docC struct {
		SerialNumber string `json:"serialNumber"`
	}
	_ = json.Unmarshal(a, &docA)
	_ = json.Unmarshal(c, &docC)
	if docA.SerialNumber == docC.SerialNumber {
		t.Fatal("different component sets must produce different serial numbers")
	}
}

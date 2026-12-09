package report

import (
	"encoding/json"
	"testing"

	"github.com/rastor-sec/engine/internal/model"
)

func TestSARIFStructure(t *testing.T) {
	score := 7.2
	reachable := true
	findings := []model.Finding{
		{
			Fingerprint:  "abc123",
			Source:       model.SourceSCA,
			Type:         model.TypeVulnerableDependency,
			Title:        "CVE-2021-23337 in lodash 4.17.20",
			Severity:     model.SeverityHigh,
			Priority:     100,
			ExternalRefs: []string{"CVE-2021-23337", "GHSA-35jh-r3h4-6jhm"},
			CVSSScore:    &score,
			CVSSVector:   "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H",
			Reachable:    &reachable,
			Reachability: model.ReachabilitySymbol,
			FixVersion:   "4.17.21",
			Package: &model.PackageRef{
				Ecosystem: model.EcosystemNPM, Name: "lodash", Version: "4.17.20",
				PURL: "pkg:npm/lodash@4.17.20",
			},
			Evidence: map[string]any{"file": "package-lock.json"},
		},
		{
			Fingerprint:  "def456",
			Source:       model.SourceSecrets,
			Type:         model.TypeExposedSecret,
			Title:        "Exposed secret (generic-api-key) in creds.env",
			Severity:     model.SeverityMedium,
			ExternalRefs: []string{"generic-api-key"},
			Evidence:     map[string]any{"file": "creds.env", "line": 3},
		},
		{
			Fingerprint: "ghi789",
			Source:      model.SourceSCA,
			Type:        model.TypeVulnerableDependency,
			Title:       "GO-2026-0001 in the Go standard library",
			Severity:    model.SeverityUnknown,
			Package: &model.PackageRef{
				Ecosystem: model.EcosystemGo, Name: "stdlib",
				PURL: "pkg:golang/stdlib@v1.27.0",
			},
		},
	}
	raw, err := SARIF(findings, "test")
	if err != nil {
		t.Fatalf("SARIF: %v", err)
	}
	var doc struct {
		Schema  string `json:"$schema"`
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Name    string `json:"name"`
					Version string `json:"version"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID       string            `json:"ruleId"`
				Level        string            `json:"level"`
				Fingerprints map[string]string `json:"fingerprints"`
				Locations    []struct {
					PhysicalLocation struct {
						ArtifactLocation struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
						Region *struct {
							StartLine int `json:"startLine"`
						} `json:"region"`
					} `json:"physicalLocation"`
				} `json:"locations"`
				Properties map[string]any `json:"properties"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if doc.Version != "2.1.0" || doc.Schema == "" {
		t.Fatalf("header: %+v", doc)
	}
	if doc.Runs[0].Tool.Driver.Name != "rastor" || doc.Runs[0].Tool.Driver.Version != "test" {
		t.Fatalf("driver: %+v", doc.Runs[0].Tool.Driver)
	}
	results := doc.Runs[0].Results
	if len(results) != 3 {
		t.Fatalf("results: %d", len(results))
	}
	sca := results[0]
	if sca.RuleID != "CVE-2021-23337" || sca.Level != "error" {
		t.Errorf("sca result: %+v", sca)
	}
	if sca.Fingerprints["rastor/v1"] != "abc123" {
		t.Errorf("fingerprint: %+v", sca.Fingerprints)
	}
	if sca.Properties["severity"] != "high" || sca.Properties["reachable"] != true {
		t.Errorf("properties: %+v", sca.Properties)
	}
	if sca.Properties["reachability"] != "symbol" {
		t.Errorf("reachability property: %+v", sca.Properties)
	}
	if sca.Locations[0].PhysicalLocation.ArtifactLocation.URI != "package-lock.json" {
		t.Errorf("location: %+v", sca.Locations)
	}

	secret := results[1]
	if secret.Level != "warning" {
		t.Errorf("medium must map to warning: %s", secret.Level)
	}
	if secret.Locations[0].PhysicalLocation.Region == nil || secret.Locations[0].PhysicalLocation.Region.StartLine != 3 {
		t.Errorf("secret region: %+v", secret.Locations)
	}

	// Unknown severity must stay visible: SARIF consumers hide "note" by
	// default, and an advisory without CVSS is not proven harmless.
	if unknown := results[2]; unknown.Level != "warning" || unknown.Properties["severity"] != "unknown" {
		t.Errorf("unknown severity: %+v", unknown)
	}
}

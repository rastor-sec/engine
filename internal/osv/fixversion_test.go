package osv

import (
	"encoding/json"
	"testing"

	"github.com/rastor-sec/engine/internal/model"
)

const immutableAdvisory = `{
  "id": "GHSA-wf6x-7x77-mvgw",
  "affected": [{
    "package": {"ecosystem": "npm", "name": "immutable"},
    "ranges": [
      {"type": "SEMVER", "events": [{"introduced": "4.0.0-rc.1"}, {"fixed": "4.3.8"}]},
      {"type": "SEMVER", "events": [{"introduced": "5.0.0"}, {"fixed": "5.1.5"}]},
      {"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "3.8.3"}]}
    ]
  }]
}`

func normalizeFixture(t *testing.T, fixture string) Vulnerability {
	t.Helper()
	var raw osvVulnerability
	if err := json.Unmarshal([]byte(fixture), &raw); err != nil {
		t.Fatalf("unmarshal fixture: %v", err)
	}
	return normalizeVulnerability(raw)
}

func TestFixVersionForPicksInstalledReleaseLine(t *testing.T) {
	v := normalizeFixture(t, immutableAdvisory)
	cases := []struct {
		version string
		want    string
	}{
		{"3.7.0", "3.8.3"},
		{"4.3.7", "4.3.8"},
		{"5.1.4", "5.1.5"},
		{"5.1.5", ""}, // already fixed
		{"9.0.0", ""}, // not covered by any range
	}
	for _, tc := range cases {
		if got := v.FixVersionFor(model.EcosystemNPM, "immutable", tc.version); got != tc.want {
			t.Errorf("immutable %s: fix %q, want %q", tc.version, got, tc.want)
		}
	}
}

func TestFixVersionForDoesNotDowngradeFromAdvisoryWideFix(t *testing.T) {
	// Old cache entries have no Affected ranges and only the first fix event.
	v := Vulnerability{ID: "GHSA-x", FixedVersion: "4.3.8"}
	if got := v.FixVersionFor(model.EcosystemNPM, "immutable", "5.1.4"); got != "" {
		t.Fatalf("must not recommend a downgrade, got %q", got)
	}
	if got := v.FixVersionFor(model.EcosystemNPM, "immutable", "4.3.7"); got != "4.3.8" {
		t.Fatalf("forward fix from legacy cache: got %q", got)
	}
}

func TestFixVersionForMatchesPackageAndEcosystem(t *testing.T) {
	v := Vulnerability{Affected: []Affected{
		{
			Package: AffectedPackage{Ecosystem: "npm", Name: "shared"},
			Ranges:  []AffectedRange{{Type: "SEMVER", Introduced: "1.0.0", Fixed: "1.2.0"}},
		},
		{
			Package: AffectedPackage{Ecosystem: "Go", Name: "example.com/shared"},
			Ranges:  []AffectedRange{{Type: "SEMVER", Introduced: "1.0.0", Fixed: "1.5.0"}},
		},
	}}
	if got := v.FixVersionFor(model.EcosystemNPM, "shared", "1.1.0"); got != "1.2.0" {
		t.Errorf("npm fix: %q", got)
	}
	if got := v.FixVersionFor(model.EcosystemGo, "example.com/shared", "1.1.0"); got != "1.5.0" {
		t.Errorf("Go fix: %q", got)
	}
	if got := v.FixVersionFor(model.EcosystemPyPI, "shared", "1.1.0"); got != "" {
		t.Errorf("unknown package must not borrow another ecosystem fix: %q", got)
	}
}

func TestFixVersionForChoosesSmallestForwardFix(t *testing.T) {
	v := Vulnerability{Affected: []Affected{{
		Package: AffectedPackage{Ecosystem: "npm", Name: "pkg"},
		Ranges: []AffectedRange{
			{Type: "SEMVER", Introduced: "0", Fixed: "2.14.2"},
			{Type: "SEMVER", Introduced: "5.0.0", Fixed: "5.4.22"},
			{Type: "SEMVER", Introduced: "8.0.0", Fixed: "8.0.5"},
		},
	}}}
	if got := v.FixVersionFor(model.EcosystemNPM, "pkg", "5.4.21"); got != "5.4.22" {
		t.Fatalf("fix: %q", got)
	}
}

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"5.1.4", "5.1.5", -1},
		{"5.1.4", "5.1.4", 0},
		{"v5.1.4", "5.1.4", 0},
		{"10.0.0", "9.9.9", 1},
		{"1.0.0-beta", "1.0.0", -1},
		{"1.0.0-beta.2", "1.0.0-beta.10", -1},
		{"0.58.1-0.20261009181718-2f1f834330b2", "0.58.1", -1},
		{"1.0.0+build.7", "1.0.0", 0},
		{"1!1.0", "2.0", 1},
		{"0.1.12", "0.1.13", -1},
	}
	for _, tc := range cases {
		if got := compareVersions(tc.a, tc.b); got != tc.want {
			t.Errorf("compare(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

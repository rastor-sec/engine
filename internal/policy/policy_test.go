package policy

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/rastor-sec/engine/internal/model"
)

func finding(fp string, sev model.Severity, reachable *bool) model.Finding {
	return model.Finding{
		Fingerprint: fp,
		Source:      model.SourceSCA,
		Type:        model.TypeVulnerableDependency,
		Title:       "test " + fp,
		Severity:    sev,
		Reachable:   reachable,
	}
}

func findingWithEvidence(fp string, sev model.Severity, evidence model.ReachabilityEvidence) model.Finding {
	reachable := evidence.Positive()
	return model.Finding{
		Fingerprint:  fp,
		Source:       model.SourceSCA,
		Type:         model.TypeVulnerableDependency,
		Title:        "test " + fp,
		Severity:     sev,
		Reachability: evidence,
		Reachable:    &reachable,
	}
}

func writePolicy(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), ".rastor.yml")
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadValidPolicy(t *testing.T) {
	path := writePolicy(t, `
version: 1
fail_on: [critical, high]
fail_on_reachable: [critical]
ignore:
  - fingerprint: "abc123"
    reason: "accepted risk"
    expires_at: "2027-01-01"
`)
	p, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(p.FailOn) != 2 || len(p.FailOnReachable) != 1 || len(p.Ignore) != 1 {
		t.Fatalf("policy: %+v", p)
	}
	if p.ReachableEvidence != "module" {
		t.Fatalf("default evidence: %q", p.ReachableEvidence)
	}
}

func TestLoadRejectsInvalid(t *testing.T) {
	cases := map[string]string{
		"unknown severity": "fail_on: [catastrophic]",
		"missing reason":   "ignore:\n  - fingerprint: abc",
		"bad expiry":       "ignore:\n  - fingerprint: abc\n    reason: x\n    expires_at: not-a-date",
		"bad version":      "version: 2",
		"bad evidence":     "reachable_evidence: sometimes",
	}
	for name, content := range cases {
		if _, err := Load(writePolicy(t, content)); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestEvaluateBlocksOnSeverity(t *testing.T) {
	p := Policy{FailOn: []string{"critical"}}
	now := time.Now()
	result := Evaluate(p, []model.Finding{
		finding("a", model.SeverityCritical, nil),
		finding("b", model.SeverityHigh, nil),
	}, now)
	if result.Passed {
		t.Fatal("critical findings must block")
	}
	if len(result.Blocking) != 1 || result.Blocking[0].Fingerprint != "a" {
		t.Fatalf("blocking: %+v", result.Blocking)
	}
}

func TestEvaluateReachableRule(t *testing.T) {
	findings := []model.Finding{
		findingWithEvidence("symbol", model.SeverityHigh, model.ReachabilitySymbol),
		findingWithEvidence("module", model.SeverityHigh, model.ReachabilityModule),
		findingWithEvidence("import", model.SeverityHigh, model.ReachabilityImport),
		findingWithEvidence("not-used", model.SeverityHigh, model.ReachabilityNotUsed),
		findingWithEvidence("unknown", model.SeverityHigh, model.ReachabilityUnknown),
	}
	// The default is module: symbol and module evidence block, import does not.
	result := Evaluate(Policy{FailOnReachable: []string{"high"}}, findings, time.Now())
	if result.Passed {
		t.Fatal("symbol/module high findings must block by default")
	}
	if len(result.Blocking) != 2 {
		t.Fatalf("blocking: %+v", result.Blocking)
	}

	// import is opt-in.
	result = Evaluate(Policy{FailOnReachable: []string{"high"}, ReachableEvidence: "import"}, findings, time.Now())
	if len(result.Blocking) != 3 {
		t.Fatalf("import threshold must also block imports: %+v", result.Blocking)
	}

	// symbol is the strict mode: module-level evidence is not enough.
	result = Evaluate(Policy{FailOnReachable: []string{"high"}, ReachableEvidence: "symbol"}, findings, time.Now())
	if len(result.Blocking) != 1 || result.Blocking[0].Fingerprint != "symbol" {
		t.Fatalf("symbol threshold must only block symbol evidence: %+v", result.Blocking)
	}
}

func TestEvaluateIgnoresActiveSuppression(t *testing.T) {
	p := Policy{FailOn: []string{"critical"}, Ignore: []IgnoreRule{
		{Fingerprint: "a", Reason: "accepted", ExpiresAt: "2099-01-01"},
	}}
	result := Evaluate(p, []model.Finding{finding("a", model.SeverityCritical, nil)}, time.Now())
	if !result.Passed {
		t.Fatalf("suppressed finding must not block: %+v", result.Blocking)
	}
	if len(result.Ignored) != 1 {
		t.Fatalf("ignored: %+v", result.Ignored)
	}
}

func TestEvaluateExpiredSuppressionBlocksAgain(t *testing.T) {
	p := Policy{FailOn: []string{"critical"}, Ignore: []IgnoreRule{
		{Fingerprint: "a", Reason: "accepted", ExpiresAt: "2020-01-01"},
	}}
	result := Evaluate(p, []model.Finding{finding("a", model.SeverityCritical, nil)}, time.Now())
	if result.Passed {
		t.Fatal("an expired suppression must not hide the finding")
	}
	if len(result.Expired) != 1 || !result.Expired[0].Expired {
		t.Fatalf("expired: %+v", result.Expired)
	}
}

func TestEvaluateEmptyPolicyPasses(t *testing.T) {
	result := Evaluate(Policy{}, []model.Finding{finding("a", model.SeverityCritical, nil)}, time.Now())
	if !result.Passed {
		t.Fatal("a policy without rules must not block")
	}
}

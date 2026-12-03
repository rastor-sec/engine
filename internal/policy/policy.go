// Package policy evaluates findings against a declarative policy file.
//
// Policies make the engine usable as a CI gate: teams declare which severities
// block a merge, which findings are accepted risks (with a mandatory reason and
// an optional expiry) and which only block when the vulnerable code is
// reachable. Findings that are ignored by an expired rule are reported as
// expired and count against the gate again.
package policy

import (
	"fmt"
	"os"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/rastor-sec/engine/internal/model"
)

// Severities accepted in policy files.
var validSeverities = map[string]bool{
	"critical": true, "high": true, "medium": true, "low": true, "info": true,
}

// Policy is the declarative gate configuration (.rastor.yml).
type Policy struct {
	Version int `yaml:"version"`
	// FailOn lists severities that block the gate when present.
	FailOn []string `yaml:"fail_on"`
	// FailOnReachable lists severities that block only when the vulnerable
	// package is reachable from the project code.
	FailOnReachable []string `yaml:"fail_on_reachable"`
	// ReachableEvidence is the minimum evidence required for
	// fail_on_reachable: symbol (default), module or import.
	ReachableEvidence string `yaml:"reachable_evidence"`
	// Ignore accepts specific findings by fingerprint.
	Ignore []IgnoreRule `yaml:"ignore"`
}

// IgnoreRule accepts one finding until the expiry date (empty = permanent).
type IgnoreRule struct {
	Fingerprint string `yaml:"fingerprint"`
	Reason      string `yaml:"reason"`
	ExpiresAt   string `yaml:"expires_at"`
}

// Default returns the default policy: critical findings block the gate.
func Default() Policy {
	return Policy{Version: 1, FailOn: []string{"critical"}, ReachableEvidence: "module"}
}

// Load reads and validates a policy file.
func Load(path string) (Policy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Policy{}, fmt.Errorf("read policy: %w", err)
	}
	var p Policy
	if err := yaml.Unmarshal(data, &p); err != nil {
		return Policy{}, fmt.Errorf("parse policy: %w", err)
	}
	if p.Version == 0 {
		p.Version = 1
	}
	if p.Version != 1 {
		return Policy{}, fmt.Errorf("unsupported policy version %d", p.Version)
	}
	if p.ReachableEvidence == "" {
		p.ReachableEvidence = "module"
	}
	switch p.ReachableEvidence {
	case "symbol", "module", "import":
	default:
		return Policy{}, fmt.Errorf("unsupported reachable_evidence %q (use symbol, module or import)", p.ReachableEvidence)
	}
	for _, list := range [][]string{p.FailOn, p.FailOnReachable} {
		for _, sev := range list {
			if !validSeverities[sev] {
				return Policy{}, fmt.Errorf("unknown severity %q in policy", sev)
			}
		}
	}
	seen := map[string]bool{}
	for i, rule := range p.Ignore {
		if rule.Fingerprint == "" {
			return Policy{}, fmt.Errorf("ignore rule %d: fingerprint is required", i)
		}
		if rule.Reason == "" {
			return Policy{}, fmt.Errorf("ignore rule %d: reason is required", i)
		}
		if rule.ExpiresAt != "" {
			if _, err := time.Parse("2006-01-02", rule.ExpiresAt); err != nil {
				return Policy{}, fmt.Errorf("ignore rule %d: expires_at must be YYYY-MM-DD", i)
			}
		}
		seen[rule.Fingerprint] = true
	}
	_ = seen
	return p, nil
}

// IgnoreStatus describes how a suppression applied to a finding.
type IgnoreStatus struct {
	Fingerprint string `json:"fingerprint"`
	Reason      string `json:"reason"`
	ExpiresAt   string `json:"expires_at,omitempty"`
	// Expired is true when the rule's expiry date has passed: the finding is
	// no longer ignored.
	Expired bool `json:"expired"`
}

// Result is the outcome of evaluating a policy.
type Result struct {
	Passed bool `json:"passed"`
	// Blocking lists findings that fail the gate.
	Blocking []model.Finding `json:"blocking"`
	// Ignored lists suppressions that are currently active.
	Ignored []IgnoreStatus `json:"ignored,omitempty"`
	// Expired lists suppressions whose expiry date passed.
	Expired []IgnoreStatus `json:"expired,omitempty"`
}

// Evaluate applies the policy to the findings at the given time.
func Evaluate(p Policy, findings []model.Finding, now time.Time) Result {
	ignored := map[string]IgnoreStatus{}
	for _, rule := range p.Ignore {
		status := IgnoreStatus{Fingerprint: rule.Fingerprint, Reason: rule.Reason, ExpiresAt: rule.ExpiresAt}
		if rule.ExpiresAt != "" {
			expiry, err := time.Parse("2006-01-02", rule.ExpiresAt)
			if err == nil && now.After(expiry.Add(24*time.Hour)) {
				status.Expired = true
			}
		}
		ignored[rule.Fingerprint] = status
	}

	failOn := severitySet(p.FailOn)
	failOnReachable := severitySet(p.FailOnReachable)
	result := Result{
		Passed:   true,
		Blocking: []model.Finding{},
		Ignored:  []IgnoreStatus{},
		Expired:  []IgnoreStatus{},
	}
	for _, f := range findings {
		if status, ok := ignored[f.Fingerprint]; ok && !status.Expired {
			result.Ignored = append(result.Ignored, status)
			continue
		}
		if status, ok := ignored[f.Fingerprint]; ok && status.Expired {
			result.Expired = append(result.Expired, status)
		}
		blocking := failOn[string(f.Severity)]
		if !blocking && failOnReachable[string(f.Severity)] && findingEvidence(f).Satisfies(minEvidence(p)) {
			blocking = true
		}
		if blocking {
			result.Blocking = append(result.Blocking, f)
			result.Passed = false
		}
	}
	return result
}

func severitySet(list []string) map[string]bool {
	set := make(map[string]bool, len(list))
	for _, sev := range list {
		set[sev] = true
	}
	return set
}

// minEvidence maps the policy setting to the evidence threshold.
func minEvidence(p Policy) model.ReachabilityEvidence {
	switch p.ReachableEvidence {
	case "import":
		return model.ReachabilityImport
	case "symbol":
		return model.ReachabilitySymbol
	case "module":
		return model.ReachabilityModule
	default:
		return model.ReachabilityModule
	}
}

// findingEvidence returns the finding's evidence level, falling back to the
// legacy boolean for findings serialized before the evidence field existed.
func findingEvidence(f model.Finding) model.ReachabilityEvidence {
	if f.Reachability != "" {
		return f.Reachability
	}
	if f.Reachable != nil && *f.Reachable {
		return model.ReachabilityImport
	}
	return model.ReachabilityUnknown
}

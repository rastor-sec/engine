package engine

import (
	"strings"
	"testing"

	"github.com/rastor-sec/engine/internal/model"
)

func TestComputePriorityExplainsEveryFactor(t *testing.T) {
	epss := 0.7
	score, factors := computePriority(priorityInput{
		Severity:   model.SeverityHigh,
		Direct:     true,
		Scope:      model.ScopeProduction,
		Reach:      model.ReachabilitySymbol,
		FixVersion: "1.2.4",
		KEV:        true,
		EPSS:       &epss,
	})
	if score != 100 {
		t.Fatalf("score: %d", score)
	}
	names := make(map[string]bool, len(factors))
	for _, factor := range factors {
		names[factor.Factor] = true
	}
	for _, want := range []string{"severity", "direct_dependency", "dependency_scope", "reachability", "fix_available", "kev", "epss"} {
		if !names[want] {
			t.Errorf("missing factor %q in %+v", want, factors)
		}
	}
	explanation := model.PriorityExplanation(factors)
	if !strings.Contains(explanation, "kev") || !strings.Contains(explanation, "reachability") {
		t.Fatalf("explanation: %q", explanation)
	}
}

func TestComputePriorityDownweightsDevelopment(t *testing.T) {
	production, _ := computePriority(priorityInput{
		Severity: model.SeverityHigh,
		Direct:   true,
		Scope:    model.ScopeProduction,
	})
	development, _ := computePriority(priorityInput{
		Severity: model.SeverityHigh,
		Direct:   true,
		Scope:    model.ScopeDevelopment,
	})
	if production != 88 {
		t.Fatalf("production: %d", production)
	}
	if development >= production {
		t.Fatalf("development (%d) must rank below production (%d)", development, production)
	}
}

func TestComputePriorityKEVFloor(t *testing.T) {
	score, _ := computePriority(priorityInput{
		Severity: model.SeverityLow,
		Scope:    model.ScopeDevelopment,
		KEV:      true,
	})
	if score != 95 {
		t.Fatalf("KEV must floor the score at 95, got %d", score)
	}
}

func TestReachabilityConclusionRequiresCompleteCoverageForNegative(t *testing.T) {
	f := model.Finding{Severity: model.SeverityHigh}
	setReachability(&f, model.ReachabilityNotImported, "", "", false)
	if f.ReachabilityState != model.ReachabilityUnknownState || f.ReachabilityConfidence != model.ConfidenceLow {
		t.Fatalf("incomplete coverage must stay unknown: %q %q", f.ReachabilityState, f.ReachabilityConfidence)
	}
	if f.Reachable != nil {
		t.Fatalf("incomplete coverage must leave reachability unknown, got %v", *f.Reachable)
	}
	if f.Reachability != model.ReachabilityUnknown {
		t.Fatalf("unsupported negative evidence must be cleared, got %q", f.Reachability)
	}
	if f.Priority != 80 {
		t.Fatalf("incomplete coverage must not apply the negative discount, got priority %d", f.Priority)
	}

	setReachability(&f, model.ReachabilityNotImported, "", "", true)
	if f.ReachabilityState != model.ReachabilityNotReachable || f.ReachabilityConfidence != model.ConfidenceHigh {
		t.Fatalf("complete coverage must conclude not_reachable: %q %q", f.ReachabilityState, f.ReachabilityConfidence)
	}
	if f.Reachable == nil || *f.Reachable {
		t.Fatalf("a supported negative conclusion must set reachable=false, got %v", f.Reachable)
	}
}

func TestReachabilityConclusionSymbolIsConfirmed(t *testing.T) {
	f := model.Finding{Severity: model.SeverityHigh}
	setReachability(&f, model.ReachabilitySymbol, "", "", true)
	if f.ReachabilityState != model.ReachabilityConfirmed || f.ReachabilityConfidence != model.ConfidenceHigh {
		t.Fatalf("symbol evidence: %q %q", f.ReachabilityState, f.ReachabilityConfidence)
	}
	if f.Reachable == nil || !*f.Reachable {
		t.Fatal("symbol evidence is reachable")
	}
}

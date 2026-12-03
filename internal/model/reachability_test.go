package model

import "testing"

func TestReachabilitySatisfies(t *testing.T) {
	cases := []struct {
		evidence ReachabilityEvidence
		min      ReachabilityEvidence
		want     bool
	}{
		{ReachabilitySymbol, ReachabilitySymbol, true},
		{ReachabilitySymbol, ReachabilityModule, true},
		{ReachabilitySymbol, ReachabilityImport, true},
		{ReachabilityModule, ReachabilitySymbol, false},
		{ReachabilityModule, ReachabilityModule, true},
		{ReachabilityModule, ReachabilityImport, true},
		{ReachabilityImport, ReachabilitySymbol, false},
		{ReachabilityImport, ReachabilityModule, false},
		{ReachabilityImport, ReachabilityImport, true},
		{ReachabilityNotUsed, ReachabilityImport, false},
		{ReachabilityNotImported, ReachabilityImport, false},
		{ReachabilityUnknown, ReachabilityImport, false},
	}
	for _, tc := range cases {
		if got := tc.evidence.Satisfies(tc.min); got != tc.want {
			t.Errorf("%s satisfies %s: got %v, want %v", tc.evidence, tc.min, got, tc.want)
		}
	}
}

func TestReachabilityPositive(t *testing.T) {
	positive := []ReachabilityEvidence{ReachabilitySymbol, ReachabilityModule, ReachabilityImport}
	for _, evidence := range positive {
		if !evidence.Positive() {
			t.Errorf("%s must be positive", evidence)
		}
	}
	negative := []ReachabilityEvidence{ReachabilityUnknown, ReachabilityNotUsed, ReachabilityNotImported}
	for _, evidence := range negative {
		if evidence.Positive() {
			t.Errorf("%s must not be positive", evidence)
		}
	}
}

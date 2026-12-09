package model

import "testing"

func TestParseSeverity(t *testing.T) {
	cases := []struct {
		in   string
		want Severity
		ok   bool
	}{
		{"CRITICAL", SeverityCritical, true},
		{"critical", SeverityCritical, true},
		{"HIGH", SeverityHigh, true},
		{"MODERATE", SeverityMedium, true},
		{"MEDIUM", SeverityMedium, true},
		{"LOW", SeverityLow, true},
		{"info", SeverityInfo, true},
		{"NONE", SeverityInfo, true},
		{"unknown", SeverityUnknown, true},
		{"bogus", "", false},
	}
	for _, c := range cases {
		got, err := ParseSeverity(c.in)
		if c.ok {
			if err != nil {
				t.Errorf("ParseSeverity(%q): unexpected error %v", c.in, err)
				continue
			}
			if got != c.want {
				t.Errorf("ParseSeverity(%q) = %q, want %q", c.in, got, c.want)
			}
			continue
		}
		if err == nil {
			t.Errorf("ParseSeverity(%q): expected error", c.in)
		}
	}
}

func TestSeverityFromCVSS(t *testing.T) {
	cases := []struct {
		score float64
		want  Severity
	}{
		{10.0, SeverityCritical},
		{9.0, SeverityCritical},
		{8.9, SeverityHigh},
		{7.0, SeverityHigh},
		{6.9, SeverityMedium},
		{4.0, SeverityMedium},
		{3.9, SeverityLow},
		{0.1, SeverityLow},
		{0.0, SeverityInfo},
	}
	for _, c := range cases {
		if got := SeverityFromCVSS(c.score); got != c.want {
			t.Errorf("SeverityFromCVSS(%v) = %q, want %q", c.score, got, c.want)
		}
	}
}

func TestSeverityOrdering(t *testing.T) {
	if !SeverityCritical.AtLeast(SeverityHigh) {
		t.Fatal("critical must be at least high")
	}
	if SeverityLow.AtLeast(SeverityMedium) {
		t.Fatal("low must not be at least medium")
	}
	if !SeverityMedium.AtLeast(SeverityMedium) {
		t.Fatal("medium must be at least medium")
	}
	if Severity("bogus").Valid() {
		t.Fatal("unknown severity must not be valid")
	}
}

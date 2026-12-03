package cvss

import (
	"math"
	"testing"
)

// Vectors and scores verified against the FIRST CVSS v3.1 calculator.
func TestBaseScoreKnownVectors(t *testing.T) {
	cases := []struct {
		vector string
		want   float64
	}{
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8}, // critical RCE
		{"CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H", 7.2}, // CVE-2021-23337
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1}, // reflected XSS
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3}, // info disclosure
		{"CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N", 0.0},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0},
		{"CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8}, // v3.0 prefix
	}
	for _, c := range cases {
		v, err := Parse(c.vector)
		if err != nil {
			t.Errorf("Parse(%q): %v", c.vector, err)
			continue
		}
		if got := v.BaseScore(); math.Abs(got-c.want) > 1e-9 {
			t.Errorf("BaseScore(%q) = %v, want %v", c.vector, got, c.want)
		}
	}
}

func TestParseRejectsInvalid(t *testing.T) {
	invalid := []string{
		"AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",          // missing prefix
		"CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", // bad AV
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H",         // missing metrics
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
	}
	for _, raw := range invalid {
		if _, err := Parse(raw); err == nil {
			t.Errorf("Parse(%q): expected error", raw)
		}
	}
}

func TestParseIgnoresTemporalAndEnvironmental(t *testing.T) {
	vector := "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P/RL:O/RC:C/CR:H/IR:H/AR:H"
	v, err := Parse(vector)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if got := v.BaseScore(); got != 9.8 {
		t.Fatalf("temporal/environmental metrics must not change the base score: got %v", got)
	}
}

func TestRoundup(t *testing.T) {
	cases := []struct{ in, want float64 }{
		{0, 0},
		{4.02, 4.1},
		{7.21, 7.3},
		{6.42, 6.5},
		{9.8, 9.8},
		{10, 10},
	}
	for _, c := range cases {
		if got := roundup(c.in); math.Abs(got-c.want) > 1e-9 {
			t.Errorf("roundup(%v) = %v, want %v", c.in, got, c.want)
		}
	}
}

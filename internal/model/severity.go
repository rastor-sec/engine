package model

import "fmt"

// Severity is the normalized severity level of a finding.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
	// SeverityUnknown marks advisories that carry no severity data at all.
	// It is not "info": the risk is unknown, so the finding must stay visible
	// without pretending it is harmless.
	SeverityUnknown Severity = "unknown"
)

var severityRank = map[Severity]int{
	SeverityCritical: 5,
	SeverityHigh:     4,
	SeverityMedium:   3,
	SeverityLow:      2,
	SeverityInfo:     1,
	SeverityUnknown:  1,
}

// Valid reports whether the severity is a known level.
func (s Severity) Valid() bool {
	_, ok := severityRank[s]
	return ok
}

// Rank returns the ordinal rank of the severity (higher is more severe).
func (s Severity) Rank() int { return severityRank[s] }

// AtLeast reports whether the severity is at least as severe as min.
func (s Severity) AtLeast(min Severity) bool { return s.Rank() >= min.Rank() }

// ParseSeverity parses a qualitative severity label. It accepts the GHSA
// vocabulary (CRITICAL, HIGH, MODERATE, MEDIUM, LOW) case-insensitively.
func ParseSeverity(s string) (Severity, error) {
	switch toUpper(s) {
	case "CRITICAL":
		return SeverityCritical, nil
	case "HIGH":
		return SeverityHigh, nil
	case "MODERATE", "MEDIUM":
		return SeverityMedium, nil
	case "LOW":
		return SeverityLow, nil
	case "INFO", "NONE":
		return SeverityInfo, nil
	case "UNKNOWN":
		return SeverityUnknown, nil
	}
	return "", fmt.Errorf("unknown severity %q", s)
}

// SeverityFromCVSS maps a CVSS v3.x base score to a severity level using the
// FIRST qualitative severity rating scale.
func SeverityFromCVSS(score float64) Severity {
	switch {
	case score >= 9.0:
		return SeverityCritical
	case score >= 7.0:
		return SeverityHigh
	case score >= 4.0:
		return SeverityMedium
	case score > 0:
		return SeverityLow
	default:
		return SeverityInfo
	}
}

func toUpper(s string) string {
	b := []byte(s)
	for i := range b {
		if b[i] >= 'a' && b[i] <= 'z' {
			b[i] -= 'a' - 'A'
		}
	}
	return string(b)
}

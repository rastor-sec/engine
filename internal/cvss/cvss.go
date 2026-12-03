// Package cvss parses CVSS v3.0/v3.1 vectors and computes base scores.
//
// The implementation follows the FIRST specification
// (https://www.first.org/cvss/specification-document) and produces the same
// one-decimal score as the official calculator. Temporal and environmental
// metrics are accepted but do not affect the base score.
package cvss

import (
	"errors"
	"fmt"
	"math"
	"strings"
)

// Vector is a parsed CVSS v3 vector. Only base metrics are retained.
type Vector struct {
	// AV: attack vector (N/A/L/P).
	AV string
	// AC: attack complexity (L/H).
	AC string
	// PR: privileges required (N/L/H).
	PR string
	// UI: user interaction (N/R).
	UI string
	// S: scope (U/C).
	S string
	// C: confidentiality impact (N/L/H).
	C string
	// I: integrity impact (N/L/H).
	I string
	// A: availability impact (N/L/H).
	A string
}

// ErrInvalidVector is returned when a vector cannot be parsed.
var ErrInvalidVector = errors.New("invalid CVSS v3 vector")

// Parse parses a CVSS v3.0 or v3.1 vector.
func Parse(raw string) (Vector, error) {
	raw = strings.TrimSpace(raw)
	if !strings.HasPrefix(raw, "CVSS:3.0/") && !strings.HasPrefix(raw, "CVSS:3.1/") {
		return Vector{}, fmt.Errorf("%w: missing CVSS:3.x prefix", ErrInvalidVector)
	}
	var v Vector
	for _, part := range strings.Split(raw, "/")[1:] {
		key, value, ok := strings.Cut(part, ":")
		if !ok {
			return Vector{}, fmt.Errorf("%w: malformed metric %q", ErrInvalidVector, part)
		}
		switch key {
		case "AV":
			if !oneOf(value, "N", "A", "L", "P") {
				return Vector{}, fmt.Errorf("%w: AV=%s", ErrInvalidVector, value)
			}
			v.AV = value
		case "AC":
			if !oneOf(value, "L", "H") {
				return Vector{}, fmt.Errorf("%w: AC=%s", ErrInvalidVector, value)
			}
			v.AC = value
		case "PR":
			if !oneOf(value, "N", "L", "H") {
				return Vector{}, fmt.Errorf("%w: PR=%s", ErrInvalidVector, value)
			}
			v.PR = value
		case "UI":
			if !oneOf(value, "N", "R") {
				return Vector{}, fmt.Errorf("%w: UI=%s", ErrInvalidVector, value)
			}
			v.UI = value
		case "S":
			if !oneOf(value, "U", "C") {
				return Vector{}, fmt.Errorf("%w: S=%s", ErrInvalidVector, value)
			}
			v.S = value
		case "C", "I", "A":
			if !oneOf(value, "N", "L", "H") {
				return Vector{}, fmt.Errorf("%w: %s=%s", ErrInvalidVector, key, value)
			}
			switch key {
			case "C":
				v.C = value
			case "I":
				v.I = value
			case "A":
				v.A = value
			}
		default:
			// Temporal and environmental metrics do not affect the base score.
		}
	}
	if v.AV == "" || v.AC == "" || v.PR == "" || v.UI == "" || v.S == "" ||
		v.C == "" || v.I == "" || v.A == "" {
		return Vector{}, fmt.Errorf("%w: missing base metrics", ErrInvalidVector)
	}
	return v, nil
}

// BaseScore computes the CVSS v3.1 base score, rounded to one decimal.
func (v Vector) BaseScore() float64 {
	scopeChanged := v.S == "C"

	iss := 1.0 -
		(1.0-weightCIA(v.C))*1.0*(1.0-weightCIA(v.I))*(1.0-weightCIA(v.A))

	var impact float64
	if scopeChanged {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	} else {
		impact = 6.42 * iss
	}
	if impact <= 0 {
		return 0
	}

	exploitability := 8.22 * weightAV(v.AV) * weightAC(v.AC) * weightPR(v.PR, scopeChanged) * weightUI(v.UI)
	if scopeChanged {
		return roundup(math.Min(1.08*(impact+exploitability), 10))
	}
	return roundup(math.Min(impact+exploitability, 10))
}

func weightAV(v string) float64 {
	switch v {
	case "N":
		return 0.85
	case "A":
		return 0.62
	case "L":
		return 0.55
	case "P":
		return 0.2
	}
	return 0
}

func weightAC(v string) float64 {
	switch v {
	case "L":
		return 0.77
	case "H":
		return 0.44
	}
	return 0
}

func weightPR(v string, scopeChanged bool) float64 {
	if scopeChanged {
		switch v {
		case "N":
			return 0.85
		case "L":
			return 0.68
		case "H":
			return 0.5
		}
		return 0
	}
	switch v {
	case "N":
		return 0.85
	case "L":
		return 0.62
	case "H":
		return 0.27
	}
	return 0
}

func weightUI(v string) float64 {
	switch v {
	case "N":
		return 0.85
	case "R":
		return 0.62
	}
	return 0
}

func weightCIA(v string) float64 {
	switch v {
	case "H":
		return 0.56
	case "L":
		return 0.22
	case "N":
		return 0
	}
	return 0
}

// roundup implements the CVSS v3.1 Roundup function: the smallest number,
// specified to one decimal, that is greater than or equal to the input.
func roundup(input float64) float64 {
	if input == 0 {
		return 0
	}
	intInput := int(math.Round(input * 100000))
	if intInput%10000 == 0 {
		return float64(intInput) / 100000
	}
	return (math.Floor(float64(intInput)/10000) + 1) / 10
}

func oneOf(value string, allowed ...string) bool {
	for _, a := range allowed {
		if value == a {
			return true
		}
	}
	return false
}

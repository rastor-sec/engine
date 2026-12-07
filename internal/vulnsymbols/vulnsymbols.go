// Package vulnsymbols maps known vulnerable packages to the symbols (exported
// functions) that an advisory actually affects.
//
// GitHub advisories and OSV do not publish machine-readable affected symbols,
// so this is a curated dataset. It is intentionally conservative: a finding is
// only refined when the package and one of its advisory identifiers match an
// entry here. Unknown advisories keep the import-level reachability.
//
// An entry with an empty symbol list means the vulnerability affects every use
// of the package (for example a parser or an HTTP client).
package vulnsymbols

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"sync"
)

//go:embed data.json
var dataJSON []byte

// Confidence describes how an entry was produced. Human-reviewed entries can
// support a confirmed reachability conclusion; machine-assisted entries can
// only support probable evidence.
type Confidence string

const (
	// ConfidenceHuman means the mapping was reviewed against the advisory.
	ConfidenceHuman Confidence = "human"
	// ConfidenceAssisted means the mapping was generated or assisted and has
	// not been human-verified.
	ConfidenceAssisted Confidence = "assisted"
)

// Entry describes the symbols affected by one advisory.
type Entry struct {
	// Package is the npm package name.
	Package string `json:"package"`
	// Aliases are the advisory identifiers (CVE, GHSA, OSV).
	Aliases []string `json:"aliases"`
	// Symbols are the affected exported symbols; empty means the whole package.
	Symbols []string `json:"symbols"`
	// Note explains the vulnerability in one line.
	Note string `json:"note"`
	// Source is the advisory the entry is derived from.
	Source string `json:"source"`
	// Confidence is human or assisted. Empty defaults to human for the
	// original hand-curated dataset.
	Confidence Confidence `json:"confidence,omitempty"`
}

var (
	loadOnce sync.Once
	entries  []Entry
	loadErr  error
)

// Load returns the curated dataset (parsed once).
func Load() ([]Entry, error) {
	loadOnce.Do(func() {
		var parsed []Entry
		if err := json.Unmarshal(dataJSON, &parsed); err != nil {
			loadErr = fmt.Errorf("vulnsymbols dataset: %w", err)
			return
		}
		for i, entry := range parsed {
			if entry.Package == "" || len(entry.Aliases) == 0 {
				loadErr = fmt.Errorf("vulnsymbols entry %d: package and aliases are required", i)
				return
			}
			switch entry.Confidence {
			case "":
				parsed[i].Confidence = ConfidenceHuman
			case ConfidenceHuman, ConfidenceAssisted:
			default:
				loadErr = fmt.Errorf("vulnsymbols entry %d: unknown confidence %q", i, entry.Confidence)
				return
			}
		}
		entries = parsed
	})
	return entries, loadErr
}

// Lookup finds the entry matching a package and any of the finding's identifiers.
func Lookup(refs []string, pkg string) (Entry, bool) {
	data, err := Load()
	if err != nil {
		return Entry{}, false
	}
	return lookupIn(data, refs, pkg)
}

// Coverage returns the number of curated advisories and the number of packages
// they cover.
func Coverage() (advisories int, packages int, err error) {
	data, err := Load()
	if err != nil {
		return 0, 0, err
	}
	seen := make(map[string]struct{}, len(data))
	for _, entry := range data {
		seen[entry.Package] = struct{}{}
	}
	return len(data), len(seen), nil
}

func lookupIn(data []Entry, refs []string, pkg string) (Entry, bool) {
	for _, entry := range data {
		if entry.Package != pkg {
			continue
		}
		for _, alias := range entry.Aliases {
			for _, ref := range refs {
				if ref == alias {
					return entry, true
				}
			}
		}
	}
	return Entry{}, false
}

// Matches reports whether a used symbol triggers an entry. An entry without
// symbols matches every use of the package.
func (e Entry) Matches(used map[string]bool) (symbol string, matched bool) {
	if len(e.Symbols) == 0 {
		return "", true
	}
	for _, symbol := range e.Symbols {
		if used[symbol] {
			return symbol, true
		}
	}
	return "", false
}

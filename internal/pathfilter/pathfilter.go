// Package pathfilter implements relative path prefix exclusion, shared by the
// scanners so that every stage honors the same --exclude list.
package pathfilter

import (
	"path/filepath"
	"regexp"
	"strings"
)

// Filter matches relative paths against excluded prefixes.
type Filter struct {
	prefixes []string
}

// New creates a filter from relative path prefixes. Backslashes are normalized
// to forward slashes so policies written on Windows work everywhere.
func New(prefixes []string) *Filter {
	normalized := make([]string, 0, len(prefixes))
	for _, prefix := range prefixes {
		prefix = strings.Trim(strings.ReplaceAll(prefix, "\\", "/"), "/")
		if prefix != "" {
			normalized = append(normalized, prefix)
		}
	}
	return &Filter{prefixes: normalized}
}

// Excluded reports whether the relative path is inside an excluded prefix.
func (f *Filter) Excluded(rel string) bool {
	rel = strings.Trim(strings.ReplaceAll(rel, "\\", "/"), "/")
	if rel == "" {
		return false
	}
	for _, prefix := range f.prefixes {
		if rel == prefix || strings.HasPrefix(rel, prefix+"/") {
			return true
		}
	}
	return false
}

// Empty reports whether the filter excludes nothing.
func (f *Filter) Empty() bool { return len(f.prefixes) == 0 }

// Regex returns a regular expression matching the excluded prefixes anywhere in
// a path. It is used for tools (such as Gitleaks) that only accept path
// allowlists.
func (f *Filter) Regex() string {
	parts := make([]string, 0, len(f.prefixes))
	for _, prefix := range f.prefixes {
		normalized := filepath.ToSlash(prefix)
		parts = append(parts, regexp.QuoteMeta(normalized))
	}
	if len(parts) == 0 {
		return `(?!)` // matches nothing
	}
	return `(^|/)(` + strings.Join(parts, "|") + `)(/|$)`
}

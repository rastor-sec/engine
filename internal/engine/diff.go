package engine

import "sort"

// Diff describes how the finding set changed between two scans.
type Diff struct {
	// New lists fingerprints present in the current scan but not in the previous one.
	New []string `json:"new"`
	// Resolved lists fingerprints present in the previous scan but not in the current one.
	Resolved []string `json:"resolved"`
	// Persistent lists fingerprints present in both scans.
	Persistent []string `json:"persistent"`
}

// HasChanges reports whether the finding set changed at all.
func (d Diff) HasChanges() bool { return len(d.New) > 0 || len(d.Resolved) > 0 }

// DiffReports computes the finding-set difference between two scans by
// fingerprint. The result is deterministic and sorted.
func DiffReports(previous, current Report) Diff {
	prev := make(map[string]bool, len(previous.Findings))
	for _, f := range previous.Findings {
		prev[f.Fingerprint] = true
	}
	curr := make(map[string]bool, len(current.Findings))
	for _, f := range current.Findings {
		curr[f.Fingerprint] = true
	}
	return DiffFromSets(prev, curr)
}

// DiffFromSets computes a diff from two fingerprint sets.
func DiffFromSets(previous, current map[string]bool) Diff {
	diff := Diff{
		New:        []string{},
		Resolved:   []string{},
		Persistent: []string{},
	}
	for fp := range current {
		if previous[fp] {
			diff.Persistent = append(diff.Persistent, fp)
		} else {
			diff.New = append(diff.New, fp)
		}
	}
	for fp := range previous {
		if !current[fp] {
			diff.Resolved = append(diff.Resolved, fp)
		}
	}
	sort.Strings(diff.New)
	sort.Strings(diff.Resolved)
	sort.Strings(diff.Persistent)
	return diff
}

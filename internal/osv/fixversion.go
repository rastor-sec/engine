package osv

import (
	"strconv"
	"strings"

	"github.com/rastor-sec/engine/internal/model"
)

// normalizeAffected flattens OSV affected entries into introduced/fixed
// intervals. OSV expresses a range as a sequence of events; an interval starts
// at "introduced" (or the beginning of time) and ends at the next "fixed".
func normalizeAffected(raw osvVulnerability) []Affected {
	out := make([]Affected, 0, len(raw.Affected))
	for _, affected := range raw.Affected {
		entry := Affected{
			Package: AffectedPackage{
				Ecosystem: affected.Package.Ecosystem,
				Name:      affected.Package.Name,
				PURL:      affected.Package.PURL,
			},
			Versions: affected.Versions,
		}
		for _, rng := range affected.Ranges {
			introduced := ""
			for _, event := range rng.Events {
				if event.Introduced != "" {
					introduced = event.Introduced
					continue
				}
				if event.Fixed == "" {
					continue
				}
				if introduced == "" {
					introduced = "0"
				}
				entry.Ranges = append(entry.Ranges, AffectedRange{
					Type:       rng.Type,
					Introduced: introduced,
					Fixed:      event.Fixed,
				})
				introduced = ""
			}
			if introduced != "" {
				// Open-ended range: still record it so callers know the
				// advisory has no fix on this release line.
				entry.Ranges = append(entry.Ranges, AffectedRange{
					Type:       rng.Type,
					Introduced: introduced,
				})
			}
		}
		out = append(out, entry)
	}
	return out
}

// FixVersionFor returns the smallest fixed version on the installed release
// line, or an empty string when the advisory has no forward fix for version.
//
// OSV advisories can cover several major versions at once, each with its own
// fix (immutable 3.x, 4.x and 5.x, for example). FixedVersion alone reports the
// first event in the document, which may be a downgrade for the version in use;
// this method matches the installed package and version against the affected
// ranges instead.
func (v Vulnerability) FixVersionFor(ecosystem model.Ecosystem, name, version string) string {
	version = strings.TrimSpace(version)
	if version == "" {
		return ""
	}
	best := ""
	for _, affected := range v.Affected {
		if !affected.matches(ecosystem, name) {
			continue
		}
		for _, rng := range affected.Ranges {
			if rng.Fixed == "" || isZeroVersion(rng.Fixed) || !rng.contains(version) {
				continue
			}
			if compareVersions(rng.Fixed, version) <= 0 {
				continue
			}
			if best == "" || compareVersions(rng.Fixed, best) < 0 {
				best = rng.Fixed
			}
		}
	}
	if best != "" {
		return best
	}
	// Cache entries written before affected ranges were stored only carry the
	// advisory-wide first fix. Use it only when it is a forward upgrade.
	if len(v.Affected) == 0 && v.FixedVersion != "" && compareVersions(v.FixedVersion, version) > 0 {
		return v.FixedVersion
	}
	return ""
}

func (a Affected) matches(ecosystem model.Ecosystem, name string) bool {
	if a.Package.Ecosystem != "" && !strings.EqualFold(a.Package.Ecosystem, string(ecosystem)) {
		return false
	}
	if a.Package.Name != "" && !strings.EqualFold(a.Package.Name, name) {
		return false
	}
	return true
}

func (r AffectedRange) contains(version string) bool {
	if r.Introduced != "" && !isZeroVersion(r.Introduced) && compareVersions(version, r.Introduced) < 0 {
		return false
	}
	if r.Fixed != "" && compareVersions(version, r.Fixed) >= 0 {
		return false
	}
	return true
}

func isZeroVersion(v string) bool {
	return v == "" || v == "0"
}

// compareVersions orders two registry versions. It implements the common
// subset shared by npm, Go and PyPI: numeric dotted cores, prerelease ordering,
// build metadata and PyPI epochs. Unknown segments fall back to lexical order,
// which is deterministic even when the ecosystem is not recognised.
func compareVersions(a, b string) int {
	aEpoch, aRest := splitEpoch(a)
	bEpoch, bRest := splitEpoch(b)
	if aEpoch != bEpoch {
		return sign(aEpoch - bEpoch)
	}
	aCore, aPre := splitVersion(aRest)
	bCore, bPre := splitVersion(bRest)
	for i := 0; i < len(aCore) || i < len(bCore); i++ {
		as, bs := "0", "0"
		if i < len(aCore) {
			as = aCore[i]
		}
		if i < len(bCore) {
			bs = bCore[i]
		}
		if cmp := compareSegment(as, bs); cmp != 0 {
			return cmp
		}
	}
	return comparePrerelease(aPre, bPre)
}

// splitVersion removes an optional v prefix and build metadata, then separates
// the dotted core from the prerelease suffix.
func splitVersion(v string) ([]string, []string) {
	v = strings.TrimSpace(v)
	v = strings.TrimPrefix(strings.TrimPrefix(v, "v"), "V")
	if i := strings.IndexByte(v, '+'); i >= 0 {
		v = v[:i]
	}
	core, pre := v, ""
	if i := strings.IndexByte(v, '-'); i >= 0 {
		core, pre = v[:i], v[i+1:]
	}
	return strings.Split(core, "."), strings.Split(pre, ".")
}

func splitEpoch(v string) (int, string) {
	i := strings.IndexByte(v, '!')
	if i <= 0 {
		return 0, v
	}
	epoch, err := strconv.Atoi(v[:i])
	if err != nil {
		return 0, v
	}
	return epoch, v[i+1:]
}

func compareSegment(a, b string) int {
	an, aerr := strconv.ParseUint(a, 10, 64)
	bn, berr := strconv.ParseUint(b, 10, 64)
	if aerr == nil && berr == nil {
		switch {
		case an < bn:
			return -1
		case an > bn:
			return 1
		default:
			return 0
		}
	}
	return strings.Compare(a, b)
}

func comparePrerelease(a, b []string) int {
	aEmpty, bEmpty := a[0] == "", b[0] == ""
	if aEmpty || bEmpty {
		switch {
		case aEmpty && bEmpty:
			return 0
		case aEmpty:
			return 1
		default:
			return -1
		}
	}
	for i := 0; i < len(a) || i < len(b); i++ {
		if i >= len(a) {
			return -1
		}
		if i >= len(b) {
			return 1
		}
		an, aerr := strconv.ParseUint(a[i], 10, 64)
		bn, berr := strconv.ParseUint(b[i], 10, 64)
		switch {
		case aerr == nil && berr == nil:
			switch {
			case an < bn:
				return -1
			case an > bn:
				return 1
			}
		case aerr == nil:
			return -1
		case berr == nil:
			return 1
		default:
			if cmp := strings.Compare(a[i], b[i]); cmp != 0 {
				return cmp
			}
		}
	}
	return 0
}

func sign(n int) int {
	switch {
	case n < 0:
		return -1
	case n > 0:
		return 1
	default:
		return 0
	}
}

// Package releases provides a desktop application release distribution kit:
// SemVer parsing and channel cascading, Sparkle 2 appcast.xml generation with
// EdDSA signature validation, Electron latest*.yml and Squirrel JSON feeds,
// per-app GitHub SyncGate throttling/cooldown, and framing-safe binary Range
// streaming helpers for net/http and Laravel for Go.
package releases

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Semver represents a parsed Semantic Version (major.minor.patch[-prerelease][+build]).
type Semver struct {
	Major      int
	Minor      int
	Patch      int
	Prerelease []string
	Raw        string
}

var semverRe = regexp.MustCompile(`^v?(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z.-]+))?(?:\+([0-9A-Za-z.-]+))?$`)

func isASCIIDigits(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func compareNumericStrings(a, b string) int {
	a = strings.TrimLeft(a, "0")
	b = strings.TrimLeft(b, "0")
	if len(a) != len(b) {
		if len(a) < len(b) {
			return -1
		}
		return 1
	}
	return strings.Compare(a, b)
}

// ParseVersion strips a leading "v" prefix from a git tag name.
func ParseVersion(tagName string) string {
	return strings.TrimPrefix(strings.TrimSpace(tagName), "v")
}

// ParseSemver parses a SemVer 2.0.0 string (with optional leading "v" and build metadata).
func ParseSemver(v string) (*Semver, bool) {
	s := strings.TrimSpace(v)
	m := semverRe.FindStringSubmatch(s)
	if len(m) < 6 {
		return nil, false
	}
	maj, err1 := strconv.Atoi(m[1])
	min, err2 := strconv.Atoi(m[2])
	pat, err3 := strconv.Atoi(m[3])
	if err1 != nil || err2 != nil || err3 != nil {
		return nil, false
	}
	var pre []string
	if m[4] != "" {
		pre = strings.Split(m[4], ".")
		for _, id := range pre {
			if id == "" {
				return nil, false
			}
			if isASCIIDigits(id) && len(id) > 1 && id[0] == '0' {
				return nil, false
			}
		}
	}
	if m[5] != "" {
		for _, id := range strings.Split(m[5], ".") {
			if id == "" {
				return nil, false
			}
		}
	}
	return &Semver{
		Major:      maj,
		Minor:      min,
		Patch:      pat,
		Prerelease: pre,
		Raw:        fmt.Sprintf("%d.%d.%d", maj, min, pat),
	}, true
}

// String formats the canonical SemVer string (excluding build metadata).
func (s *Semver) String() string {
	if s == nil {
		return ""
	}
	base := fmt.Sprintf("%d.%d.%d", s.Major, s.Minor, s.Patch)
	if len(s.Prerelease) > 0 {
		return base + "-" + strings.Join(s.Prerelease, ".")
	}
	return base
}

// CompareSemver returns -1 if a < b, 0 if a == b, +1 if a > b following SemVer 2.0.0 rules.
func CompareSemver(a, b *Semver) int {
	if a.Major != b.Major {
		if a.Major < b.Major {
			return -1
		}
		return 1
	}
	if a.Minor != b.Minor {
		if a.Minor < b.Minor {
			return -1
		}
		return 1
	}
	if a.Patch != b.Patch {
		if a.Patch < b.Patch {
			return -1
		}
		return 1
	}
	// Stable release has higher precedence than a prerelease.
	if len(a.Prerelease) == 0 && len(b.Prerelease) == 0 {
		return 0
	}
	if len(a.Prerelease) == 0 {
		return 1
	}
	if len(b.Prerelease) == 0 {
		return -1
	}
	minLen := len(a.Prerelease)
	if len(b.Prerelease) < minLen {
		minLen = len(b.Prerelease)
	}
	for i := 0; i < minLen; i++ {
		pa, pb := a.Prerelease[i], b.Prerelease[i]
		if pa == pb {
			continue
		}
		numA := isASCIIDigits(pa)
		numB := isASCIIDigits(pb)
		if numA && numB {
			if cmp := compareNumericStrings(pa, pb); cmp != 0 {
				return cmp
			}
			continue
		}
		// Numeric identifiers always have lower precedence than non-numeric identifiers.
		if numA {
			return -1
		}
		if numB {
			return 1
		}
		if pa < pb {
			return -1
		}
		return 1
	}
	if len(a.Prerelease) < len(b.Prerelease) {
		return -1
	}
	if len(a.Prerelease) > len(b.Prerelease) {
		return 1
	}
	return 0
}

// SemverGT reports whether latest is strictly greater than current according to SemVer 2.0.0.
func SemverGT(latest, current string) bool {
	l, ok1 := ParseSemver(latest)
	c, ok2 := ParseSemver(current)
	if !ok1 || !ok2 {
		return false
	}
	return CompareSemver(l, c) > 0
}

// SortReleasesByVersionDesc returns a copy of releases ordered from newest SemVer to oldest,
// breaking ties by PublishedAt descending. Non-SemVer releases sort after valid SemVer releases.
func SortReleasesByVersionDesc(releases []Release) []Release {
	type parsedRelease struct {
		rel Release
		sv  *Semver
	}
	items := make([]parsedRelease, len(releases))
	for i, r := range releases {
		sv, _ := ParseSemver(r.Version)
		items[i] = parsedRelease{rel: r, sv: sv}
	}
	sort.SliceStable(items, func(i, j int) bool {
		ai, bj := items[i].sv, items[j].sv
		if ai != nil && bj != nil {
			if cmp := CompareSemver(ai, bj); cmp != 0 {
				return cmp > 0
			}
			return items[i].rel.PublishedAt.After(items[j].rel.PublishedAt)
		}
		if ai != nil {
			return true
		}
		if bj != nil {
			return false
		}
		return items[i].rel.PublishedAt.After(items[j].rel.PublishedAt)
	})
	out := make([]Release, len(items))
	for i, item := range items {
		out[i] = item.rel
	}
	return out
}

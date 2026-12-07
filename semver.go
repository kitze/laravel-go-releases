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

var semverRe = regexp.MustCompile(`^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$`)

// ParseVersion strips a leading "v" prefix from a git tag name.
func ParseVersion(tagName string) string {
	return strings.TrimPrefix(strings.TrimSpace(tagName), "v")
}

// ParseSemver parses a SemVer string (with optional leading "v" and build metadata).
func ParseSemver(v string) (*Semver, bool) {
	s := strings.TrimSpace(v)
	m := semverRe.FindStringSubmatch(s)
	if len(m) < 4 {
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
		na, erra := strconv.Atoi(pa)
		nb, errb := strconv.Atoi(pb)
		if erra == nil && errb == nil {
			if na < nb {
				return -1
			}
			return 1
		}
		// Numeric identifiers always have lower precedence than non-numeric identifiers.
		if erra == nil {
			return -1
		}
		if errb == nil {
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
	out := make([]Release, len(releases))
	copy(out, releases)
	sort.SliceStable(out, func(i, j int) bool {
		ai, oka := ParseSemver(out[i].Version)
		bj, okb := ParseSemver(out[j].Version)
		if oka && okb {
			cmp := CompareSemver(ai, bj)
			if cmp != 0 {
				return cmp > 0
			}
			return out[i].PublishedAt.After(out[j].PublishedAt)
		}
		if oka {
			return true
		}
		if okb {
			return false
		}
		return out[i].PublishedAt.After(out[j].PublishedAt)
	})
	return out
}

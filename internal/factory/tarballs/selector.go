package tarballs

import (
	"sort"
	"strconv"
	"strings"
)

// SelectBest picks the best tarball for the given platform from a
// candidate slice. Pure function — no IO, no global state — so the
// HTTP handler can call it after a single Store.List() and tests
// can drive it without a database.
//
// Selection policy, in priority order:
//
//  1. arch must match exactly. No fallback (an x86_64 tarball on an
//     aarch64 worker would fault immediately).
//  2. When RequestedCondorVersion is set, drop everything else.
//  3. Same os_id beats different os_id. Empty os_id (OS-agnostic) is
//     always a valid fallback but ranks below same-os matches.
//  4. Within the same os_id, prefer matching os_version_id exactly,
//     then the highest os_version_id that is <= the worker's. Never
//     pick an os_version_id strictly greater than the worker (a
//     RHEL 10 build on a RHEL 9 worker breaks glibc compat).
//  5. Within ties on the OS, pick the highest condor_version.
//  6. Within ties on version, prefer the requested variant; default
//     "stripped" (smaller downloads).
//
// Returns ErrNoMatch when no candidate satisfies (1). Otherwise the
// returned Match carries the picked tarball and a Reason classifying
// how close the fit was.
func SelectBest(p Platform, candidates []Tarball) (*Match, error) {
	p = p.Normalize()

	// Step 1: arch filter. Hard requirement.
	archMatches := make([]Tarball, 0, len(candidates))
	for _, t := range candidates {
		if strings.EqualFold(t.Arch, p.Arch) {
			archMatches = append(archMatches, t)
		}
	}
	if len(archMatches) == 0 {
		return nil, ErrNoMatch
	}

	// Step 2: optional version pin.
	if p.RequestedCondorVersion != "" {
		var filtered []Tarball
		for _, t := range archMatches {
			if t.CondorVersion == p.RequestedCondorVersion {
				filtered = append(filtered, t)
			}
		}
		if len(filtered) == 0 {
			return nil, ErrNoMatch
		}
		archMatches = filtered
	}

	// Step 3/4: partition by OS-id match, version match, then
	// rank. Building three buckets is cheaper than carrying a
	// score per row through a single sort because the buckets
	// preserve the "always pick same-os over generic" invariant
	// even when condor_version would otherwise prefer a generic
	// entry.
	var (
		sameOSExactVersion []Tarball
		sameOSOlderVersion []Tarball
		genericOS          []Tarball
	)
	for _, t := range archMatches {
		osIDEqual := strings.EqualFold(t.OSID, p.OSID)
		if osIDEqual && t.OSID != "" {
			cmp := compareOSVersion(t.OSVersionID, p.OSVersionID)
			switch {
			case cmp == 0:
				sameOSExactVersion = append(sameOSExactVersion, t)
			case cmp < 0:
				// Tarball is for an older OS version than the
				// worker; safe forward-compat.
				sameOSOlderVersion = append(sameOSOlderVersion, t)
			default:
				// Tarball is for a NEWER OS than the worker.
				// Drop — glibc backward-compat doesn't work.
			}
			continue
		}
		if t.OSID == "" {
			// OS-agnostic build. Always a valid fallback.
			genericOS = append(genericOS, t)
		}
		// Different os_id, different distro family. Drop —
		// distro-specific builds rarely run cross-distro.
	}

	pickFrom := func(bucket []Tarball, reason MatchReason, compromise string) *Match {
		if len(bucket) == 0 {
			return nil
		}
		sortByPreference(bucket, p.PreferredVariant)
		return &Match{Tarball: bucket[0], Reason: reason, Compromise: compromise}
	}

	if m := pickFrom(sameOSExactVersion, MatchReasonExact, ""); m != nil {
		return m, nil
	}
	if m := pickFrom(sameOSOlderVersion, MatchReasonOSVersionOlder,
		"using a build for an older "+p.OSID+" release"); m != nil {
		return m, nil
	}
	if m := pickFrom(genericOS, MatchReasonOSGeneric,
		"no per-OS build for "+labelPlatform(p)+"; using an OS-agnostic build"); m != nil {
		return m, nil
	}
	return nil, ErrNoMatch
}

// sortByPreference orders the slice so element 0 is the best
// candidate within the bucket. Mutates the slice; callers pass a
// per-bucket copy, not the original list.
func sortByPreference(ts []Tarball, preferredVariant string) {
	if preferredVariant == "" {
		preferredVariant = "stripped"
	}
	sort.SliceStable(ts, func(i, j int) bool {
		// Newer condor first.
		if cmp := compareCondorVersion(ts[i].CondorVersion, ts[j].CondorVersion); cmp != 0 {
			return cmp > 0
		}
		// Variant preference next.
		iVariantHit := strings.EqualFold(ts[i].Variant, preferredVariant)
		jVariantHit := strings.EqualFold(ts[j].Variant, preferredVariant)
		if iVariantHit != jVariantHit {
			return iVariantHit
		}
		// Newest os_version_id within bucket as a final
		// tiebreaker (stable when both empty).
		if cmp := compareOSVersion(ts[i].OSVersionID, ts[j].OSVersionID); cmp != 0 {
			return cmp > 0
		}
		// Deterministic last-resort tiebreaker keeps test
		// behavior reproducible across map iteration orders.
		return ts[i].ID < ts[j].ID
	})
}

// compareOSVersion compares two os_version_id strings ("9", "9.4",
// "22.04") as version-tuples. Returns -1 / 0 / +1. Treats empty as
// the lowest possible value so a "" tarball doesn't pretend to be
// newer than a "9.0" tarball.
//
// Not a general semver implementation — /etc/os-release values are
// either bare integers, dot-separated integers, or empty. We split
// on '.' and compare segment-by-segment numerically, falling back to
// string compare for non-numeric segments (rare; some derivatives
// ship "9.5_alpha").
func compareOSVersion(a, b string) int {
	if a == b {
		return 0
	}
	if a == "" {
		return -1
	}
	if b == "" {
		return 1
	}
	aSegs := strings.Split(a, ".")
	bSegs := strings.Split(b, ".")
	for i := 0; i < len(aSegs) || i < len(bSegs); i++ {
		var ai, bi string
		if i < len(aSegs) {
			ai = aSegs[i]
		}
		if i < len(bSegs) {
			bi = bSegs[i]
		}
		an, aerr := strconv.Atoi(ai)
		bn, berr := strconv.Atoi(bi)
		if aerr == nil && berr == nil {
			switch {
			case an < bn:
				return -1
			case an > bn:
				return 1
			}
			continue
		}
		if ai < bi {
			return -1
		}
		if ai > bi {
			return 1
		}
	}
	return 0
}

// compareCondorVersion compares HTCondor version strings like
// "23.0.10" or "10.0.7". Same segment-split logic as the OS-version
// comparator but exposed separately because we may later want to
// teach it about HTCondor's odd-stable/even-feature convention.
func compareCondorVersion(a, b string) int {
	return compareOSVersion(a, b)
}

func labelPlatform(p Platform) string {
	parts := []string{p.Arch}
	if p.OSID != "" {
		osLabel := p.OSID
		if p.OSVersionID != "" {
			osLabel += " " + p.OSVersionID
		}
		parts = append(parts, osLabel)
	}
	return strings.Join(parts, " / ")
}

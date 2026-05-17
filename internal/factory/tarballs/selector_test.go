package tarballs

import (
	"errors"
	"testing"
)

// rhel9x86Stripped / etc. are fixture builders that name the bytes
// after the catalog row's identifying axes. Lets test cases read
// like "given these three rows, pick the one for almalinux 9 on
// x86_64" instead of constructing structs inline.
func tb(id, version, osID, osVersion, arch, variant string) Tarball {
	return Tarball{
		ID:            id,
		CondorVersion: version,
		OSID:          osID,
		OSVersionID:   osVersion,
		Arch:          arch,
		Variant:       variant,
		SHA256:        id, // stand-in; uniqueness is all the selector cares about
	}
}

func TestSelectBest_ExactMatchWins(t *testing.T) {
	cands := []Tarball{
		tb("rhel9-x86-strip", "23.0.10", "rhel", "9", "x86_64", "stripped"),
		tb("rhel8-x86-strip", "23.0.10", "rhel", "8", "x86_64", "stripped"),
		tb("generic-x86", "23.0.10", "", "", "x86_64", "stripped"),
	}
	m, err := SelectBest(Platform{Arch: "x86_64", OSID: "rhel", OSVersionID: "9"}, cands)
	if err != nil {
		t.Fatalf("unexpected: %v", err)
	}
	if m.Tarball.ID != "rhel9-x86-strip" {
		t.Fatalf("got %q; expected rhel9-x86-strip", m.Tarball.ID)
	}
	if m.Reason != MatchReasonExact {
		t.Fatalf("reason = %q; want exact", m.Reason)
	}
}

func TestSelectBest_PreferOlderOSOverGeneric(t *testing.T) {
	cands := []Tarball{
		tb("rhel8-x86", "23.0.10", "rhel", "8", "x86_64", "stripped"),
		tb("generic-x86", "23.0.10", "", "", "x86_64", "stripped"),
	}
	m, err := SelectBest(Platform{Arch: "x86_64", OSID: "rhel", OSVersionID: "9"}, cands)
	if err != nil {
		t.Fatalf("unexpected: %v", err)
	}
	if m.Tarball.ID != "rhel8-x86" {
		t.Fatalf("got %q; expected rhel8-x86 (same-os older > generic)", m.Tarball.ID)
	}
	if m.Reason != MatchReasonOSVersionOlder {
		t.Fatalf("reason = %q; want os-version-older", m.Reason)
	}
}

func TestSelectBest_FallsBackToGeneric(t *testing.T) {
	cands := []Tarball{
		tb("debian12-x86", "23.0.10", "debian", "12", "x86_64", "stripped"),
		tb("generic-x86", "23.0.10", "", "", "x86_64", "stripped"),
	}
	m, err := SelectBest(Platform{Arch: "x86_64", OSID: "rhel", OSVersionID: "9"}, cands)
	if err != nil {
		t.Fatalf("unexpected: %v", err)
	}
	if m.Tarball.ID != "generic-x86" {
		t.Fatalf("got %q; expected generic-x86", m.Tarball.ID)
	}
	if m.Reason != MatchReasonOSGeneric {
		t.Fatalf("reason = %q; want os-generic", m.Reason)
	}
}

func TestSelectBest_NeverPicksNewerOSThanWorker(t *testing.T) {
	// Worker on RHEL 9 must never receive a RHEL 10 build (glibc
	// would be too new). The only valid pick here is the generic.
	cands := []Tarball{
		tb("rhel10-x86", "23.0.10", "rhel", "10", "x86_64", "stripped"),
		tb("generic-x86", "23.0.10", "", "", "x86_64", "stripped"),
	}
	m, err := SelectBest(Platform{Arch: "x86_64", OSID: "rhel", OSVersionID: "9"}, cands)
	if err != nil {
		t.Fatalf("unexpected: %v", err)
	}
	if m.Tarball.ID != "generic-x86" {
		t.Fatalf("got %q; selector picked a newer OS build than the worker", m.Tarball.ID)
	}
}

func TestSelectBest_NoMatchAcrossArches(t *testing.T) {
	cands := []Tarball{
		tb("rhel9-aarch64", "23.0.10", "rhel", "9", "aarch64", "stripped"),
	}
	_, err := SelectBest(Platform{Arch: "x86_64", OSID: "rhel", OSVersionID: "9"}, cands)
	if !errors.Is(err, ErrNoMatch) {
		t.Fatalf("expected ErrNoMatch; got %v", err)
	}
}

func TestSelectBest_NewestCondorVersionWinsTies(t *testing.T) {
	cands := []Tarball{
		tb("rhel9-23-0-10", "23.0.10", "rhel", "9", "x86_64", "stripped"),
		tb("rhel9-23-0-12", "23.0.12", "rhel", "9", "x86_64", "stripped"),
		tb("rhel9-10-0-7", "10.0.7", "rhel", "9", "x86_64", "stripped"),
	}
	m, err := SelectBest(Platform{Arch: "x86_64", OSID: "rhel", OSVersionID: "9"}, cands)
	if err != nil {
		t.Fatalf("unexpected: %v", err)
	}
	if m.Tarball.ID != "rhel9-23-0-12" {
		t.Fatalf("got %q; expected newest 23.0.12", m.Tarball.ID)
	}
}

func TestSelectBest_RequestedVersionPin(t *testing.T) {
	cands := []Tarball{
		tb("rhel9-23-0-10", "23.0.10", "rhel", "9", "x86_64", "stripped"),
		tb("rhel9-23-0-12", "23.0.12", "rhel", "9", "x86_64", "stripped"),
	}
	m, err := SelectBest(Platform{
		Arch: "x86_64", OSID: "rhel", OSVersionID: "9",
		RequestedCondorVersion: "23.0.10",
	}, cands)
	if err != nil {
		t.Fatalf("unexpected: %v", err)
	}
	if m.Tarball.ID != "rhel9-23-0-10" {
		t.Fatalf("got %q; expected pinned 23.0.10", m.Tarball.ID)
	}
}

func TestSelectBest_RequestedVersionMisses(t *testing.T) {
	cands := []Tarball{
		tb("rhel9-23-0-10", "23.0.10", "rhel", "9", "x86_64", "stripped"),
	}
	_, err := SelectBest(Platform{
		Arch: "x86_64", OSID: "rhel", OSVersionID: "9",
		RequestedCondorVersion: "99.0.0",
	}, cands)
	if !errors.Is(err, ErrNoMatch) {
		t.Fatalf("expected ErrNoMatch; got %v", err)
	}
}

func TestSelectBest_StrippedPreferredOnTies(t *testing.T) {
	cands := []Tarball{
		tb("rhel9-full", "23.0.10", "rhel", "9", "x86_64", "full"),
		tb("rhel9-strip", "23.0.10", "rhel", "9", "x86_64", "stripped"),
	}
	m, err := SelectBest(Platform{Arch: "x86_64", OSID: "rhel", OSVersionID: "9"}, cands)
	if err != nil {
		t.Fatalf("unexpected: %v", err)
	}
	if m.Tarball.ID != "rhel9-strip" {
		t.Fatalf("got %q; expected stripped on tie", m.Tarball.ID)
	}
}

func TestSelectBest_PreferredVariantOverridesDefault(t *testing.T) {
	cands := []Tarball{
		tb("rhel9-full", "23.0.10", "rhel", "9", "x86_64", "full"),
		tb("rhel9-strip", "23.0.10", "rhel", "9", "x86_64", "stripped"),
	}
	m, err := SelectBest(Platform{
		Arch: "x86_64", OSID: "rhel", OSVersionID: "9", PreferredVariant: "full",
	}, cands)
	if err != nil {
		t.Fatalf("unexpected: %v", err)
	}
	if m.Tarball.ID != "rhel9-full" {
		t.Fatalf("got %q; expected full when explicitly preferred", m.Tarball.ID)
	}
}

func TestSelectBest_NoOSIDOnWorkerStillSelects(t *testing.T) {
	// Container without /etc/os-release. Worker sends OSID="".
	// Selector should fall through to a generic-OS build.
	cands := []Tarball{
		tb("rhel9-x86", "23.0.10", "rhel", "9", "x86_64", "stripped"),
		tb("generic-x86", "23.0.10", "", "", "x86_64", "stripped"),
	}
	m, err := SelectBest(Platform{Arch: "x86_64"}, cands)
	if err != nil {
		t.Fatalf("unexpected: %v", err)
	}
	if m.Tarball.ID != "generic-x86" {
		t.Fatalf("got %q; expected generic-x86 when worker has no OSID", m.Tarball.ID)
	}
	if m.Reason != MatchReasonOSGeneric {
		t.Fatalf("reason = %q; want os-generic", m.Reason)
	}
}

func TestSelectBest_EmptyCatalog(t *testing.T) {
	_, err := SelectBest(Platform{Arch: "x86_64"}, nil)
	if !errors.Is(err, ErrNoMatch) {
		t.Fatalf("expected ErrNoMatch; got %v", err)
	}
}

func TestSelectBest_OSVersionDottedComparison(t *testing.T) {
	// /etc/os-release values include both "9" and "9.4" forms.
	// Worker on 9.4 picks 9.0 over 8.10.
	cands := []Tarball{
		tb("rhel-8-10", "23.0.10", "rhel", "8.10", "x86_64", "stripped"),
		tb("rhel-9-0", "23.0.10", "rhel", "9.0", "x86_64", "stripped"),
	}
	m, err := SelectBest(Platform{
		Arch: "x86_64", OSID: "rhel", OSVersionID: "9.4",
	}, cands)
	if err != nil {
		t.Fatalf("unexpected: %v", err)
	}
	if m.Tarball.ID != "rhel-9-0" {
		t.Fatalf("got %q; expected rhel-9-0 (9.0 < 9.4 < 10)", m.Tarball.ID)
	}
}

func TestPlatformValidate(t *testing.T) {
	if err := (Platform{}).Validate(); err == nil {
		t.Fatal("Platform{} should fail validation")
	}
	if err := (Platform{Arch: "x86_64"}).Validate(); err != nil {
		t.Fatalf("Platform{Arch: x86_64} should validate; got %v", err)
	}
}

func TestCompareOSVersion(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"", "", 0},
		{"", "9", -1},
		{"9", "", 1},
		{"9", "9", 0},
		{"9", "9.0", -1}, // 9 < 9.0 because second segment defaults to 0 vs empty
		{"9.0", "9.4", -1},
		{"9.4", "9.10", -1}, // numeric: 4 < 10
		{"9.4", "10.0", -1},
		{"8.10", "9.0", -1},
	}
	for _, c := range cases {
		got := compareOSVersion(c.a, c.b)
		if got != c.want {
			t.Errorf("compareOSVersion(%q,%q) = %d; want %d", c.a, c.b, got, c.want)
		}
	}
}

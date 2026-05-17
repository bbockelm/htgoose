package agent

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// TestSLURMTracker uses the public Register / Unregister API to
// exercise the bulk-poll loop. The real squeue/sacct subprocesses
// are replaced with shell scripts the test installs into a temp
// dir + sets as the tracker's squeueBin/sacctBin. This proves the
// constraint shape (--wckeys=, --jobs= comma-list), the
// "disappeared from squeue → terminal Completed" fallback, and the
// SLURM-state → GlideinStatus normalisation in one go.

// installFake writes a shell script that prints `body` to stdout
// (with optional --args echo on stderr for debugging). Returns the
// path so the test can hand it to the tracker.
func installFake(t *testing.T, name, body string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, name)
	script := "#!/bin/sh\n" +
		// Optional: dump args to a sibling file so the test can
		// assert which flags the tracker passed.
		`echo "$@" >> ` + filepath.Join(dir, name+".argv") + `
` + body
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake %s: %v", name, err)
	}
	return path
}

func readArgs(t *testing.T, fakeBin string) []string {
	t.Helper()
	logPath := fakeBin + ".argv"
	raw, err := os.ReadFile(logPath)
	if err != nil {
		return nil
	}
	out := []string{}
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		out = append(out, line)
	}
	return out
}

func TestSLURMTracker_BulkSqueueByWCKey(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("fake-binary test runs on linux")
	}
	// squeue returns three jobs in one shot.
	squeue := installFake(t, "squeue",
		`echo "101|RUNNING"
echo "102|PENDING"
echo "103|RUNNING"
`)
	// sacct should NOT be called yet — everything is in the live queue.
	sacct := installFake(t, "sacct", "echo ''")

	tr := NewSLURMGlideinTracker("agent-tag-test", nil, 15*time.Millisecond)
	tr.squeueBin = squeue
	tr.sacctBin = sacct
	defer tr.Close()

	chs := []<-chan GlideinStatus{
		tr.Register("101"),
		tr.Register("102"),
		tr.Register("103"),
	}
	want := []string{"Running", "Idle", "Running"}
	for i, ch := range chs {
		select {
		case ps := <-ch:
			if ps.State != want[i] {
				t.Errorf("watcher %d state=%q; want %q", i, ps.State, want[i])
			}
		case <-time.After(time.Second):
			t.Fatalf("watcher %d: no status within 1s", i)
		}
	}

	args := readArgs(t, squeue)
	if len(args) == 0 {
		t.Fatal("fake squeue never invoked")
	}
	first := args[0]
	if !strings.Contains(first, "--wckeys=agent-tag-test") {
		t.Errorf("squeue not bulked by WCKey; args=%q", first)
	}
	// sacct should NOT have been called.
	if len(readArgs(t, sacct)) != 0 {
		t.Errorf("sacct called unexpectedly: %v", readArgs(t, sacct))
	}
}

func TestSLURMTracker_FallsBackToSacctForMissing(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("fake-binary test runs on linux")
	}
	// Track two jobs: 101 is in squeue, 102 has rolled off but
	// sacct knows about it. We need the tracker to mark 102 as
	// "seen" first (via an initial squeue hit), then disappear it,
	// then sacct it.
	dir := t.TempDir()
	stateFile := filepath.Join(dir, "squeue.state")
	if err := os.WriteFile(stateFile, []byte("both"), 0o644); err != nil {
		t.Fatal(err)
	}
	squeue := installFake(t, "squeue", `
case "$(cat `+stateFile+`)" in
  both)
    echo "101|RUNNING"
    echo "102|RUNNING"
    ;;
  one)
    echo "101|RUNNING"
    ;;
esac
`)
	sacct := installFake(t, "sacct", `
case "$1" in
  *102*) echo "102|COMPLETED" ;;
esac
`)

	tr := NewSLURMGlideinTracker("k", nil, 10*time.Millisecond)
	tr.squeueBin = squeue
	tr.sacctBin = sacct
	defer tr.Close()

	ch1 := tr.Register("101")
	ch2 := tr.Register("102")

	// First poll: both visible in squeue.
	expectStateWithin(t, ch2, "Running", time.Second)
	expectStateWithin(t, ch1, "Running", time.Second)

	// Now drop 102 from the live queue. Next poll: tracker sees
	// it's missing-but-seen, falls back to sacct.
	if err := os.WriteFile(stateFile, []byte("one"), 0o644); err != nil {
		t.Fatal(err)
	}
	got := expectAnyStateWithin(t, ch2, time.Second)
	if got.State != "Completed" || !got.FromHistory {
		t.Errorf("after disappearance: state=%q FromHistory=%v; want Completed/true",
			got.State, got.FromHistory)
	}
	// And the sacct call carries the correct --jobs= list.
	args := readArgs(t, sacct)
	if len(args) == 0 {
		t.Fatal("sacct never called for missing-from-live job")
	}
	if !strings.Contains(args[len(args)-1], "--jobs=102") {
		t.Errorf("sacct args=%q; want --jobs=102", args[len(args)-1])
	}
}

func TestSLURMTracker_DisappearedWithoutSacct_TreatedAsCompleted(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("fake-binary test runs on linux")
	}
	dir := t.TempDir()
	stateFile := filepath.Join(dir, "squeue.state")
	_ = os.WriteFile(stateFile, []byte("present"), 0o644)
	squeue := installFake(t, "squeue", `
case "$(cat `+stateFile+`)" in
  present) echo "201|RUNNING" ;;
  gone)    : ;;  # empty
esac
`)
	// sacct returns nothing — site doesn't run slurmdbd.
	sacct := installFake(t, "sacct", "exit 0")

	tr := NewSLURMGlideinTracker("k", nil, 10*time.Millisecond)
	tr.squeueBin = squeue
	tr.sacctBin = sacct
	defer tr.Close()

	ch := tr.Register("201")
	expectStateWithin(t, ch, "Running", time.Second)

	// Drop from the queue.
	_ = os.WriteFile(stateFile, []byte("gone"), 0o644)
	got := expectAnyStateWithin(t, ch, 2*time.Second)
	if got.State != "Completed" || !got.FromHistory {
		t.Errorf("disappeared+no-sacct should yield Completed/FromHistory; got %q/%v",
			got.State, got.FromHistory)
	}
}

func TestSLURMTracker_NeverSeen_NoTerminal(t *testing.T) {
	// A registered job that NEVER shows up in squeue (e.g.,
	// sbatch hasn't run yet, or it failed before reaching the
	// controller) must NOT be reported as Completed. We rely on
	// the "seen first" gating to distinguish "started then
	// disappeared" from "never started".
	if runtime.GOOS != "linux" {
		t.Skip("fake-binary test runs on linux")
	}
	squeue := installFake(t, "squeue", "exit 0") // always empty
	sacct := installFake(t, "sacct", "exit 0")   // always empty

	tr := NewSLURMGlideinTracker("k", nil, 10*time.Millisecond)
	tr.squeueBin = squeue
	tr.sacctBin = sacct
	defer tr.Close()

	ch := tr.Register("999")
	select {
	case ps := <-ch:
		t.Errorf("never-seen job emitted state %q; want no delivery", ps.State)
	case <-time.After(60 * time.Millisecond):
		// good
	}
}

func TestNormaliseSLURMState(t *testing.T) {
	cases := map[string]string{
		"PENDING":              "Idle",
		"PENDING (Priority)":   "Idle",
		"RUNNING":              "Running",
		"COMPLETING":           "Running",
		"COMPLETED":            "Completed",
		"FAILED":               "Failed",
		"TIMEOUT":              "Failed",
		"NODE_FAIL":            "Failed",
		"CANCELLED":            "Removed",
		"CANCELLED by 1000":    "Removed",
		"SUSPENDED":            "Suspended",
		"REQUEUED":             "Suspended",
		"":                     "",
		"WEIRD_NEW_STATE":      "WEIRD_NEW_STATE",
	}
	for in, want := range cases {
		if got := normaliseSLURMState(in); got != want {
			t.Errorf("normaliseSLURMState(%q) = %q; want %q", in, got, want)
		}
	}
}

func TestIsParentJobID(t *testing.T) {
	cases := map[string]bool{
		"12345":          true,
		"12345_0":        true,
		"12345_17":       true,
		"12345.batch":    false,
		"12345.0":        false,
		"12345_0.batch":  false,
		"":               false,
		"abc":            false,
	}
	for in, want := range cases {
		if got := isParentJobID(in); got != want {
			t.Errorf("isParentJobID(%q) = %v; want %v", in, got, want)
		}
	}
}

func TestSLURMTrackerFor_DedupsByKey(t *testing.T) {
	ResetSLURMTrackerRegistry()
	defer ResetSLURMTrackerRegistry()

	make := func() *SLURMGlideinTracker {
		return NewSLURMGlideinTracker("k", nil, time.Second)
	}
	k := SLURMTrackerKey{Controller: "c", WCKey: "k"}
	t1 := SLURMTrackerFor(k, make)
	t2 := SLURMTrackerFor(k, make)
	if t1 != t2 {
		t.Errorf("same key should yield same tracker")
	}
	t3 := SLURMTrackerFor(SLURMTrackerKey{Controller: "c", WCKey: "other"}, make)
	if t1 == t3 {
		t.Errorf("different WCKey should yield different tracker")
	}
	t1.Close()
	t3.Close()
}

// --- helpers -----------------------------------------------------------

func expectStateWithin(t *testing.T, ch <-chan GlideinStatus,
	want string, d time.Duration) {
	t.Helper()
	for {
		select {
		case ps, ok := <-ch:
			if !ok {
				t.Fatalf("channel closed waiting for %q", want)
			}
			if ps.State == want {
				return
			}
		case <-time.After(d):
			t.Fatalf("no %q within %s", want, d)
		}
	}
}

func expectAnyStateWithin(t *testing.T, ch <-chan GlideinStatus,
	d time.Duration) GlideinStatus {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		select {
		case ps, ok := <-ch:
			if !ok {
				t.Fatalf("channel closed during expectAny")
			}
			if ps.State != "" {
				return ps
			}
		case <-time.After(20 * time.Millisecond):
		}
	}
	t.Fatalf("no state delivered within %s", d)
	return GlideinStatus{}
}

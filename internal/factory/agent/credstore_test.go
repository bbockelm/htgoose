package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

// newTestStore returns a CredStore rooted at a t.TempDir-based
// path so tests don't touch real $XDG_CONFIG_HOME.
func newTestStore(t *testing.T) *CredStore {
	t.Helper()
	return &CredStore{
		Path: filepath.Join(t.TempDir(), "htgoose-remote-agent",
			"credentials.json"),
	}
}

func TestCredStore_LoadMissing_NoError(t *testing.T) {
	s := newTestStore(t)
	got, err := s.Load("http://factory.example")
	if err != nil {
		t.Fatalf("Load on missing file: %v", err)
	}
	if got != nil {
		t.Errorf("expected nil entry; got %+v", got)
	}
}

func TestCredStore_SaveLoadRoundTrip(t *testing.T) {
	s := newTestStore(t)
	if err := s.Save("http://factory.example", "client-1", "apikey-1"); err != nil {
		t.Fatalf("Save: %v", err)
	}
	got, err := s.Load("http://factory.example")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got == nil {
		t.Fatal("Load returned nil after Save")
	}
	if got.ClientID != "client-1" || got.APIKey != "apikey-1" {
		t.Errorf("round-trip mismatch: %+v", got)
	}
	if got.PersistedAt.IsZero() {
		t.Errorf("PersistedAt should be set; got zero")
	}
}

func TestCredStore_MultipleFactoriesKeyedIndependently(t *testing.T) {
	s := newTestStore(t)
	_ = s.Save("http://a.example", "client-a", "key-a")
	_ = s.Save("http://b.example", "client-b", "key-b")

	a, _ := s.Load("http://a.example")
	b, _ := s.Load("http://b.example")
	if a == nil || a.APIKey != "key-a" {
		t.Errorf("a.example: %+v", a)
	}
	if b == nil || b.APIKey != "key-b" {
		t.Errorf("b.example: %+v", b)
	}
	c, _ := s.Load("http://c.example")
	if c != nil {
		t.Errorf("c.example should be absent; got %+v", c)
	}
}

func TestCredStore_OverwriteExistingEntry(t *testing.T) {
	s := newTestStore(t)
	_ = s.Save("http://factory", "client", "old-key")
	_ = s.Save("http://factory", "client", "new-key")
	got, _ := s.Load("http://factory")
	if got == nil || got.APIKey != "new-key" {
		t.Errorf("Save did not overwrite: %+v", got)
	}
}

func TestCredStore_Forget(t *testing.T) {
	s := newTestStore(t)
	_ = s.Save("http://a", "c-a", "k-a")
	_ = s.Save("http://b", "c-b", "k-b")
	if err := s.Forget("http://a"); err != nil {
		t.Fatalf("Forget: %v", err)
	}
	a, _ := s.Load("http://a")
	b, _ := s.Load("http://b")
	if a != nil {
		t.Errorf("a should be forgotten; got %+v", a)
	}
	if b == nil {
		t.Errorf("b should still be present after forgetting a")
	}
}

func TestCredStore_ForgetLastEntry_RemovesFile(t *testing.T) {
	// When the last entry goes away, the file is removed entirely.
	// Keeps `~/.config/htgoose-remote-agent/credentials.json` from
	// hanging around with `{"entries":{}}` after a 401 + purge on
	// the only configured factory.
	s := newTestStore(t)
	_ = s.Save("http://only", "c", "k")
	if err := s.Forget("http://only"); err != nil {
		t.Fatalf("Forget: %v", err)
	}
	if _, err := os.Stat(s.Path); !os.IsNotExist(err) {
		t.Errorf("file should be gone after last entry removed; stat err=%v", err)
	}
}

func TestCredStore_ForgetUnknown_NoError(t *testing.T) {
	s := newTestStore(t)
	if err := s.Forget("http://never-saved"); err != nil {
		t.Errorf("Forget on missing entry should be a no-op; got %v", err)
	}
}

func TestCredStore_FilePermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("posix-only perm check")
	}
	s := newTestStore(t)
	if err := s.Save("http://f", "c", "k"); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(s.Path)
	if err != nil {
		t.Fatal(err)
	}
	if mode := fi.Mode().Perm(); mode != 0o600 {
		t.Errorf("credentials.json mode = %o; want 0600", mode)
	}
	di, err := os.Stat(filepath.Dir(s.Path))
	if err != nil {
		t.Fatal(err)
	}
	if mode := di.Mode().Perm(); mode != 0o700 {
		t.Errorf("parent dir mode = %o; want 0700", mode)
	}
}

func TestCredStore_AtomicWrite_NoLeftoverTmp(t *testing.T) {
	s := newTestStore(t)
	_ = s.Save("http://f", "c", "k")
	entries, err := os.ReadDir(filepath.Dir(s.Path))
	if err != nil {
		t.Fatal(err)
	}
	// Exactly one file (credentials.json) — no .tmp leftovers.
	count := 0
	for _, e := range entries {
		count++
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Errorf("leftover tmp file: %s", e.Name())
		}
	}
	if count != 1 {
		t.Errorf("expected 1 file in dir; got %d", count)
	}
}

func TestCredStore_CorruptFile_RenamedAndIgnored(t *testing.T) {
	// A partial / hand-edited / interrupted file shouldn't poison
	// the agent forever. The store renames it to .corrupt and
	// behaves as if no entry existed.
	s := newTestStore(t)
	if err := os.MkdirAll(filepath.Dir(s.Path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.Path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := s.Load("http://anything")
	if err == nil {
		t.Errorf("expected an error explaining the corruption; got nil with %+v", got)
	}
	// And the broken file got renamed aside.
	if _, statErr := os.Stat(s.Path + ".corrupt"); statErr != nil {
		t.Errorf("corrupt file should be renamed to .corrupt; stat err=%v", statErr)
	}
	if _, statErr := os.Stat(s.Path); !os.IsNotExist(statErr) {
		t.Errorf("original path should be gone after corrupt rename; stat err=%v", statErr)
	}
}

func TestCredStore_ConcurrentSaves(t *testing.T) {
	// Multiple goroutines saving to different keys must serialise
	// without losing entries or producing torn JSON.
	s := newTestStore(t)
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			key := "http://factory-" + string(rune('a'+(i%26)))
			_ = s.Save(key, "client", "apikey")
		}()
	}
	wg.Wait()

	body, err := os.ReadFile(s.Path)
	if err != nil {
		t.Fatalf("read after concurrent saves: %v", err)
	}
	var cf credFile
	if err := json.Unmarshal(body, &cf); err != nil {
		t.Fatalf("file should be valid JSON; got error %v\nbody: %s",
			err, string(body))
	}
	if len(cf.Entries) == 0 {
		t.Errorf("expected at least one entry after 32 concurrent saves")
	}
}

func TestCredStore_NilReceiver_NoOp(t *testing.T) {
	// agent.Run sets Creds=nil when persistence isn't desired; the
	// store's methods must handle that without crashing.
	var s *CredStore
	if entry, err := s.Load("any"); entry != nil || err != nil {
		t.Errorf("nil.Load should return (nil, nil); got (%v, %v)", entry, err)
	}
	if err := s.Save("any", "c", "k"); err != nil {
		t.Errorf("nil.Save should be no-op; got %v", err)
	}
	if err := s.Forget("any"); err != nil {
		t.Errorf("nil.Forget should be no-op; got %v", err)
	}
}

func TestNewCredStore_RespectsXDGConfigHome(t *testing.T) {
	custom := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", custom)
	s, err := NewCredStore()
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(custom, "htgoose-remote-agent", "credentials.json")
	if s.Path != want {
		t.Errorf("Path=%q; want %q", s.Path, want)
	}
}

func TestNewCredStore_FallsBackToHomeConfig(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", "")
	fakeHome := t.TempDir()
	t.Setenv("HOME", fakeHome)
	s, err := NewCredStore()
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(fakeHome, ".config", "htgoose-remote-agent",
		"credentials.json")
	if s.Path != want {
		t.Errorf("Path=%q; want %q", s.Path, want)
	}
}

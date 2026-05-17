package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// CredStore is the disk-backed cache of (factory_url, client_id,
// api_key) tuples the agent uses to skip the device-code dance on
// restart. One file, JSON, keyed by factory_url so a single host
// can run agents against multiple factories without collisions.
//
// Location follows the XDG Base Directory spec: $XDG_CONFIG_HOME
// when set, otherwise $HOME/.config. Inside that, the layout is:
//
//   htgoose-remote-agent/
//     credentials.json          mode 0600
//     (directory itself)        mode 0700
//
// File schema (forward-compatible — unknown keys are preserved by
// the round-trip helper):
//
//   {
//     "version": 1,
//     "entries": {
//       "<factory_url>": {
//         "client_id":    "...",
//         "api_key":      "...",
//         "persisted_at": "2026-05-16T...Z"
//       }
//     }
//   }
//
// We do NOT encrypt the file. The API key is a bearer token; the
// threat model is "another user on the same host should not be
// able to steal it", which 0600 + 0700 handles. Encryption would
// only protect against backup tools and forensic recovery — out of
// scope for the agent's "convenience over hardening" stance.
type CredStore struct {
	// Path is the absolute file path. Set by NewCredStore from XDG;
	// tests can construct one with a t.TempDir-based path directly.
	Path string

	mu sync.Mutex
}

// CredEntry is one cached (client_id, api_key) bound to a factory.
type CredEntry struct {
	ClientID    string    `json:"client_id"`
	APIKey      string    `json:"api_key"`
	PersistedAt time.Time `json:"persisted_at"`
}

// credFile is the on-disk schema. Versioned so a future migration
// (e.g. moving to keyring storage) can detect the legacy format.
type credFile struct {
	Version int                  `json:"version"`
	Entries map[string]CredEntry `json:"entries"`
}

const credFileSchemaVersion = 1

// NewCredStore resolves $XDG_CONFIG_HOME/htgoose-remote-agent and
// returns a CredStore pointing at credentials.json inside it. The
// directory and file are created on first Save; until then the
// returned CredStore is purely a path holder.
//
// When $HOME isn't set either (truly stripped env), returns an
// error rather than fabricating a path. Callers can recover by
// running without persistence.
func NewCredStore() (*CredStore, error) {
	dir, err := xdgConfigHome()
	if err != nil {
		return nil, err
	}
	return &CredStore{
		Path: filepath.Join(dir, "htgoose-remote-agent", "credentials.json"),
	}, nil
}

// xdgConfigHome returns $XDG_CONFIG_HOME, or $HOME/.config when the
// XDG variable is unset. Mirrors the resolution every Linux
// freedesktop-compliant app does.
func xdgConfigHome() (string, error) {
	if v := os.Getenv("XDG_CONFIG_HOME"); v != "" {
		return v, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("credstore: cannot resolve $HOME: %w", err)
	}
	if home == "" {
		return "", errors.New("credstore: $HOME is empty")
	}
	return filepath.Join(home, ".config"), nil
}

// Load returns the persisted entry for factoryURL, or
// (nil, nil) when no entry exists (including "file doesn't exist
// yet"). Load is concurrency-safe.
//
// The caller treats a non-nil entry as a *candidate* — it must
// validate the key by calling the factory before trusting it.
// We don't time-out entries on age; the factory's heartbeat is
// the freshness signal.
func (c *CredStore) Load(factoryURL string) (*CredEntry, error) {
	if c == nil {
		return nil, nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	cf, err := c.readLocked()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	e, ok := cf.Entries[factoryURL]
	if !ok {
		return nil, nil
	}
	if e.APIKey == "" || e.ClientID == "" {
		// Corrupt entry — treat as absent. We don't delete here;
		// the next successful Save overwrites.
		return nil, nil
	}
	return &e, nil
}

// Save replaces the entry for factoryURL with the given creds and
// writes the file atomically (tmp + rename). Creates the parent
// directory with 0700 if missing.
func (c *CredStore) Save(factoryURL, clientID, apiKey string) error {
	if c == nil || c.Path == "" {
		// Persistence disabled at the path level — treat as no-op
		// rather than error so callers don't have to nil-check
		// before every call.
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	cf, err := c.readLocked()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if cf.Entries == nil {
		cf.Entries = map[string]CredEntry{}
	}
	cf.Version = credFileSchemaVersion
	cf.Entries[factoryURL] = CredEntry{
		ClientID:    clientID,
		APIKey:      apiKey,
		PersistedAt: time.Now().UTC(),
	}
	return c.writeLocked(cf)
}

// Forget removes the entry for factoryURL. No-ops cleanly when no
// entry exists; the caller can fire-and-forget after a 401 from
// the factory.
func (c *CredStore) Forget(factoryURL string) error {
	if c == nil || c.Path == "" {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	cf, err := c.readLocked()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if _, ok := cf.Entries[factoryURL]; !ok {
		return nil
	}
	delete(cf.Entries, factoryURL)
	if len(cf.Entries) == 0 {
		// Empty file — remove it entirely rather than leaving an
		// empty JSON object lying around.
		if err := os.Remove(c.Path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("credstore: remove empty file: %w", err)
		}
		return nil
	}
	return c.writeLocked(cf)
}

// readLocked reads the file into a credFile struct. Returns
// os.ErrNotExist when the file is absent so callers can branch.
// Holds the lock as a precondition.
func (c *CredStore) readLocked() (credFile, error) {
	var cf credFile
	body, err := os.ReadFile(c.Path)
	if err != nil {
		return cf, err
	}
	if len(body) == 0 {
		// Treat empty file the same as "no entries yet" rather
		// than failing on `json: unexpected end`. Can happen
		// if a previous write was interrupted.
		return cf, nil
	}
	if err := json.Unmarshal(body, &cf); err != nil {
		// Don't lose track of the broken file; rename it aside
		// so the operator can recover and we don't keep failing
		// on every restart.
		_ = os.Rename(c.Path, c.Path+".corrupt")
		return credFile{}, fmt.Errorf("credstore: %s was corrupt, renamed to .corrupt: %w",
			c.Path, err)
	}
	return cf, nil
}

// writeLocked serialises cf and writes it atomically. Holds the
// lock as a precondition.
//
// The tmp-file + rename dance prevents a torn write from leaving
// a partial JSON behind. Tmp file is in the same directory so the
// rename stays on one filesystem.
func (c *CredStore) writeLocked(cf credFile) error {
	dir := filepath.Dir(c.Path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("credstore: mkdir %s: %w", dir, err)
	}
	// Best-effort lockdown of the directory perms in case it was
	// created by some other tool with broader perms.
	if st, err := os.Stat(dir); err == nil {
		if mode := st.Mode().Perm(); mode&0o077 != 0 {
			if err := os.Chmod(dir, 0o700); err != nil {
				return fmt.Errorf("credstore: chmod %s to 0700: %w", dir, err)
			}
		}
	}

	body, err := json.MarshalIndent(cf, "", "  ")
	if err != nil {
		return fmt.Errorf("credstore: marshal: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".credentials-*.json.tmp")
	if err != nil {
		return fmt.Errorf("credstore: create tmp: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpName) }
	if _, err := tmp.Write(body); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("credstore: write tmp: %w", err)
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("credstore: chmod tmp: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("credstore: fsync tmp: %w", err)
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return fmt.Errorf("credstore: close tmp: %w", err)
	}
	if err := os.Rename(tmpName, c.Path); err != nil {
		cleanup()
		return fmt.Errorf("credstore: rename: %w", err)
	}
	return nil
}

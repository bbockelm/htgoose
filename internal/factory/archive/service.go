package archive

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/rs/zerolog"

	"github.com/bbockelm/htgoose/internal/auth"
	"github.com/bbockelm/htgoose/internal/factory"
)

// Service is the high-level archive facade. It owns the dance of:
//
//   - encrypting an uploaded tarball under a fresh DEK,
//   - wrapping the DEK under the *logs* KEK,
//   - writing the encrypted blob to Storage,
//   - persisting the index row in Store.
//
// And the inverse for retrieval. HTTP handlers, the retention
// cleaner, and tests all funnel through here — never directly to
// Storage or Store — so the crypto rules are enforced in one place.
//
// We reuse factory.KEK's envelope primitive (WrapAndEncrypt /
// DecryptWrapped) rather than reinventing it. The only piece we
// add on top is a SHA-256 over the encrypted payload, stored in
// the row so an operator can verify the blob hasn't bitrotted in
// the bucket without having to decrypt it.
type Service struct {
	LogsKEK   *factory.KEK
	Index     *Store // the SQL index over archives
	Storage   Storage
	Retention time.Duration
	Now       func() time.Time // injectable for tests; defaults to time.Now
	Logger    zerolog.Logger
}

// NewService validates the configuration and returns a ready
// service. retentionDays <= 0 falls back to DefaultRetentionDays.
//
// The caller must supply the *logs* KEK (factory.KEK.Derive(LogsKEKLabel));
// we don't derive it here so a test can stand the service up with a
// dummy KEK without round-tripping a master key.
func NewService(logsKEK *factory.KEK, store *Store, storage Storage,
	retentionDays int, logger zerolog.Logger,
) (*Service, error) {
	if logsKEK == nil {
		return nil, errors.New("archive: NewService requires a logs KEK")
	}
	if store == nil {
		return nil, errors.New("archive: NewService requires a store")
	}
	if storage == nil {
		return nil, errors.New("archive: NewService requires a storage backend")
	}
	if retentionDays <= 0 {
		retentionDays = DefaultRetentionDays
	}
	return &Service{
		LogsKEK:   logsKEK,
		Index:     store,
		Storage:   storage,
		Retention: time.Duration(retentionDays) * 24 * time.Hour,
		Now:       func() time.Time { return time.Now().UTC() },
		Logger:    logger,
	}, nil
}

// Metadata is the per-archive attribution supplied by the agent at
// upload time. None of these fields are crypto-significant; they
// drive the index and the retrieval-by-* endpoints.
type Metadata struct {
	GroupID      string
	GroupName    string
	EntryID      string
	EntryName    string
	ResourceName string
	ClusterID    int
	ProcID       int
	FinalState   string
}

// Store reads `body` to end, encrypts it under a freshly minted
// DEK (which is itself wrapped under the logs KEK), writes the
// ciphertext to Storage, persists the row, and returns the
// resulting Archive.
//
// `body` should be a finished gzipped tarball (the agent's helper
// produces one). The bytes are opaque from the service's
// perspective — encryption doesn't care about the framing.
//
// On a mid-way failure we make a best-effort rollback: a partially-
// written blob with no row is an orphan the retention cleaner
// (which walks rows) can't see. Conversely, a row with no blob is
// recoverable — Retrieve will fail loudly. We prefer the latter
// failure mode and delete the blob if row insertion fails.
func (s *Service) Store(ctx context.Context, meta Metadata,
	body io.Reader,
) (*Archive, error) {
	// Read the body into memory. Glidein logs are MB-scale at most;
	// the simplicity of buffered envelope encryption outweighs the
	// memory cost. A streaming encrypter would let us spool GB-scale
	// archives but we don't have any.
	plaintext, err := io.ReadAll(body)
	if err != nil {
		return nil, fmt.Errorf("archive: read body: %w", err)
	}
	wrappedDEK, payload, err := s.LogsKEK.WrapAndEncrypt(plaintext)
	if err != nil {
		return nil, fmt.Errorf("archive: envelope encrypt: %w", err)
	}
	// SHA over the *encrypted* payload — what's on disk. Lets an
	// operator verify integrity without holding the KEK; bit-rot in
	// the bucket can be detected with a checksum tool.
	sum := sha256.Sum256(payload)

	id := auth.NewUUID()
	storageKey := id // 1:1; unguessable, easy to spot-check.

	if err := s.Storage.Put(ctx, storageKey, bytes.NewReader(payload)); err != nil {
		return nil, fmt.Errorf("archive: put blob: %w", err)
	}

	a := &Archive{
		ID:           id,
		GroupID:      meta.GroupID,
		GroupName:    meta.GroupName,
		EntryID:      meta.EntryID,
		EntryName:    meta.EntryName,
		ResourceName: meta.ResourceName,
		ClusterID:    meta.ClusterID,
		ProcID:       meta.ProcID,
		FinalState:   meta.FinalState,
		StorageKey:   storageKey,
		WrappedDEK:   wrappedDEK,
		SizeBytes:    int64(len(payload)),
		SHA256Hex:    hex.EncodeToString(sum[:]),
		CreatedAt:    s.Now(),
		ExpiresAt:    s.Now().Add(s.Retention),
	}
	if err := s.Index.Create(ctx, a); err != nil {
		if delErr := s.Storage.Delete(ctx, storageKey); delErr != nil &&
			!errors.Is(delErr, ErrNotFound) {
			s.Logger.Warn().Err(delErr).Str("storage_key", storageKey).
				Msg("orphan blob: row insert failed AND rollback delete failed")
		}
		return nil, fmt.Errorf("archive: insert row: %w", err)
	}
	s.Logger.Info().
		Str("archive_id", a.ID).
		Str("group", meta.GroupName).
		Str("entry", meta.EntryName).
		Str("resource", meta.ResourceName).
		Int64("size_bytes", a.SizeBytes).
		Time("expires_at", a.ExpiresAt).
		Msg("archived glidein logs")
	return a, nil
}

// Retrieve returns the archive's metadata plus a reader over the
// decrypted blob. Callers are responsible for closing the reader.
// ErrNotFound when the id is unknown OR the storage blob is
// missing (a possible operator-induced inconsistency we surface
// rather than mask with empty bytes).
func (s *Service) Retrieve(ctx context.Context, id string) (*Archive, io.ReadCloser, error) {
	a, err := s.Index.Get(ctx, id)
	if err != nil {
		return nil, nil, err
	}
	blob, err := s.Storage.Get(ctx, a.StorageKey)
	if err != nil {
		return a, nil, fmt.Errorf("archive: open blob %s: %w", a.StorageKey, err)
	}
	encrypted, err := io.ReadAll(blob)
	_ = blob.Close()
	if err != nil {
		return a, nil, fmt.Errorf("archive: read blob: %w", err)
	}
	plaintext, err := s.LogsKEK.DecryptWrapped(a.WrappedDEK, encrypted)
	if err != nil {
		return a, nil, fmt.Errorf("archive: decrypt %s: %w", id, err)
	}
	return a, io.NopCloser(bytes.NewReader(plaintext)), nil
}

// Delete removes both the storage blob and the DB row. Used by the
// retention cleaner and the DELETE endpoint. Order matters: delete
// the blob first, then the row. If the blob delete fails we surface
// the error and leave the row, so the cleaner retries next pass.
// If only the row deletion fails after the blob is gone, the blob
// is already orphaned and the row points at nothing — we still
// surface that error so the operator notices.
func (s *Service) Delete(ctx context.Context, id string) error {
	a, err := s.Index.Get(ctx, id)
	if err != nil {
		return err
	}
	if err := s.Storage.Delete(ctx, a.StorageKey); err != nil &&
		!errors.Is(err, ErrNotFound) {
		return fmt.Errorf("archive: delete blob: %w", err)
	}
	if err := s.Index.Delete(ctx, id); err != nil {
		return fmt.Errorf("archive: delete row: %w", err)
	}
	return nil
}

// Cleanup deletes every archive whose expires_at is at or before
// now(). Returns the count deleted plus any aggregate error, so a
// partial sweep still tells the caller how much progress it made.
func (s *Service) Cleanup(ctx context.Context) (int, error) {
	expired, err := s.Index.ListExpired(ctx, s.Now())
	if err != nil {
		return 0, err
	}
	deleted := 0
	var errs []error
	for _, a := range expired {
		if err := s.Delete(ctx, a.ID); err != nil {
			s.Logger.Warn().Err(err).Str("archive_id", a.ID).
				Msg("retention cleaner: delete failed; will retry next pass")
			errs = append(errs, err)
			continue
		}
		deleted++
	}
	if len(errs) > 0 {
		return deleted, fmt.Errorf("archive cleanup: %d failures: %w",
			len(errs), errors.Join(errs...))
	}
	if deleted > 0 {
		s.Logger.Info().Int("count", deleted).
			Msg("retention cleaner: deleted expired archives")
	}
	return deleted, nil
}

// ListByGroup / ListByEntry / Get are thin pass-throughs so HTTP
// handlers don't need to reach into the Store directly.
func (s *Service) ListByGroup(ctx context.Context, groupID string, limit int) ([]*Archive, error) {
	return s.Index.ListByGroup(ctx, groupID, limit)
}
func (s *Service) ListByEntry(ctx context.Context, entryID string, limit int) ([]*Archive, error) {
	return s.Index.ListByEntry(ctx, entryID, limit)
}
func (s *Service) Get(ctx context.Context, id string) (*Archive, error) {
	return s.Index.Get(ctx, id)
}

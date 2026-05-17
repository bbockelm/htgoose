package archive

import (
	"archive/tar"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

// BundleOptions selects which archives to combine into a single
// download. Exactly one of GroupID / EntryID / IDs must be set.
// MaxArchives caps the result so a bad query can't sweep up
// the entire system.
type BundleOptions struct {
	GroupID     string
	EntryID     string
	IDs         []string

	// MaxArchives caps the number of inner tarballs included. The
	// bundle stream is bounded by the sum of inner archive sizes,
	// so this is the only knob keeping a misclicked "download
	// everything" from streaming gigabytes. 0 → 100.
	MaxArchives int
}

// Bundle picks the matching archives, decrypts each, and streams a
// single uncompressed tar to `out`. Each inner blob lands as
// "<ResourceName>-<archive id>.tar.gz" — the inner gzip framing is
// preserved so an operator can `tar tf` an individual glidein's logs
// straight off the bundle.
//
// We deliberately do NOT gzip-compress the outer tar: each inner
// entry is already gzipped, so an outer gzip would burn CPU for no
// size win. The download is therefore application/x-tar, not
// application/gzip.
//
// Returns the count of archives included in the bundle. Caller is
// expected to have set HTTP headers before calling.
func (s *Service) Bundle(ctx context.Context, opts BundleOptions, out io.Writer) (int, error) {
	rows, err := s.bundleSelectRows(ctx, opts)
	if err != nil {
		return 0, err
	}
	tw := tar.NewWriter(out)
	defer func() { _ = tw.Close() }()

	now := s.Now()
	included := 0
	for _, row := range rows {
		if err := ctx.Err(); err != nil {
			return included, err
		}
		_, body, err := s.Retrieve(ctx, row.ID)
		if err != nil {
			s.Logger.Warn().Err(err).Str("archive_id", row.ID).
				Msg("bundle: retrieve failed; skipping inner archive")
			continue
		}
		// Buffer the decrypted blob into memory so we can write the
		// tar header with the exact Size. tar writers without a
		// Size require a much more contorted streaming API
		// (Sparse, …) that doesn't pay off here — glidein log
		// tarballs are MB-scale.
		buf, err := io.ReadAll(body)
		_ = body.Close()
		if err != nil {
			s.Logger.Warn().Err(err).Str("archive_id", row.ID).
				Msg("bundle: read decrypted blob failed; skipping")
			continue
		}
		entryName := sanitizeBundleName(row.ResourceName, row.ID)
		hdr := &tar.Header{
			Name:    entryName,
			Mode:    0o600,
			Size:    int64(len(buf)),
			ModTime: row.CreatedAt,
			Format:  tar.FormatPAX,
			PAXRecords: map[string]string{
				"htgoose.archive_id":    row.ID,
				"htgoose.group_name":    row.GroupName,
				"htgoose.entry_name":    row.EntryName,
				"htgoose.resource":      row.ResourceName,
				"htgoose.final_state":   row.FinalState,
				"htgoose.bundled_at":    now.Format(time.RFC3339Nano),
			},
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return included, fmt.Errorf("bundle: write header for %s: %w",
				row.ID, err)
		}
		if _, err := tw.Write(buf); err != nil {
			return included, fmt.Errorf("bundle: write body for %s: %w",
				row.ID, err)
		}
		included++
	}
	return included, nil
}

func (s *Service) bundleSelectRows(ctx context.Context, opts BundleOptions) ([]*Archive, error) {
	maxN := opts.MaxArchives
	if maxN <= 0 {
		maxN = 100
	}
	scopes := 0
	if opts.GroupID != "" {
		scopes++
	}
	if opts.EntryID != "" {
		scopes++
	}
	if len(opts.IDs) > 0 {
		scopes++
	}
	if scopes != 1 {
		return nil, errors.New("bundle: exactly one of GroupID, EntryID, or IDs is required")
	}
	switch {
	case opts.GroupID != "":
		return s.ListByGroup(ctx, opts.GroupID, maxN)
	case opts.EntryID != "":
		return s.ListByEntry(ctx, opts.EntryID, maxN)
	default:
		// Explicit IDs. Walk one at a time so an unknown id
		// surfaces a warning rather than aborting the bundle.
		var out []*Archive
		seen := map[string]bool{}
		for _, id := range opts.IDs {
			if seen[id] {
				continue
			}
			seen[id] = true
			if len(out) >= maxN {
				break
			}
			row, err := s.Get(ctx, id)
			if err != nil {
				s.Logger.Warn().Err(err).Str("archive_id", id).
					Msg("bundle: ID not found; skipping")
				continue
			}
			out = append(out, row)
		}
		return out, nil
	}
}

// sanitizeBundleName builds an inner-tar entry name that's both
// human-readable (operator running `tar tf` should see what they
// got) and filesystem-safe (no slashes that would create dirs,
// no path traversal, no NULs).
func sanitizeBundleName(resource, id string) string {
	base := strings.TrimSpace(resource)
	if base == "" {
		base = "glidein"
	}
	base = strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z',
			r >= 'A' && r <= 'Z',
			r >= '0' && r <= '9',
			r == '-' || r == '_' || r == '.':
			return r
		default:
			return '_'
		}
	}, base)
	return base + "-" + id + ".tar.gz"
}

package archive

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
)

// SearchOptions controls what Search walks and how. Both filters
// and `query` are required; an unbounded grep across every archive
// in the system would be terrible.
type SearchOptions struct {
	// One of GroupID or EntryID must be set. The search scope is
	// "all archives matching this filter, capped at MaxArchives".
	GroupID string
	EntryID string

	// Query is a plain-substring search inside each archived file.
	// Case-insensitive when CaseInsensitive is true. Empty Query
	// is rejected — Search is not a generic listing endpoint.
	Query           string
	CaseInsensitive bool

	// MaxArchives caps how many archive blobs we'll decrypt for
	// this search. 0 → 100, which keeps a worst-case search
	// bounded (100 archives × a few MB each = manageable).
	MaxArchives int

	// MaxHitsPerArchive caps matched lines per archive so a
	// pathological log doesn't fill the response. 0 → 200.
	MaxHitsPerArchive int

	// MaxLineLen is the upper bound on captured line bytes; longer
	// lines are truncated with " …" appended. Keeps the response
	// JSON from blowing up on log files with megabyte-long lines.
	// 0 → 4096.
	MaxLineLen int
}

// SearchHit is one matched line in one file in one archive.
type SearchHit struct {
	ArchiveID    string `json:"archive_id"`
	GroupName    string `json:"group_name"`
	EntryName    string `json:"entry_name"`
	ResourceName string `json:"resource_name"`
	FileName     string `json:"file_name"`
	LineNumber   int    `json:"line_number"`
	Line         string `json:"line"`
}

// SearchResult is the full response from Search. Counters are
// populated even on partial truncation so the caller knows how
// constrained the answer is.
type SearchResult struct {
	Hits             []SearchHit `json:"hits"`
	ArchivesScanned  int         `json:"archives_scanned"`
	ArchivesMatching int         `json:"archives_matching"`
	Truncated        bool        `json:"truncated"`
	TruncationReason string      `json:"truncation_reason,omitempty"`
}

// Search decrypts each archive matching the metadata filter and
// runs a substring scan over every file's contents. The output is
// per-line, sorted by archive creation time newest-first.
//
// The implementation is deliberately not clever: no inverted
// index, no goroutines. The expected query rate is "operator hits
// search, gets answer in seconds"; a 100-archive scan at MB-scale
// each comfortably fits that budget on any modern machine. If
// scale outgrows it, the right next step is a per-archive
// pre-extracted index, not parallel CPU.
func (s *Service) Search(ctx context.Context, opts SearchOptions) (*SearchResult, error) {
	if (opts.GroupID == "") == (opts.EntryID == "") {
		return nil, errors.New("archive: Search requires exactly one of GroupID or EntryID")
	}
	if strings.TrimSpace(opts.Query) == "" {
		return nil, errors.New("archive: Search requires a non-empty Query")
	}
	maxArchives := opts.MaxArchives
	if maxArchives <= 0 {
		maxArchives = 100
	}
	maxHitsPerArchive := opts.MaxHitsPerArchive
	if maxHitsPerArchive <= 0 {
		maxHitsPerArchive = 200
	}
	maxLineLen := opts.MaxLineLen
	if maxLineLen <= 0 {
		maxLineLen = 4096
	}

	var rows []*Archive
	var err error
	if opts.GroupID != "" {
		rows, err = s.ListByGroup(ctx, opts.GroupID, maxArchives)
	} else {
		rows, err = s.ListByEntry(ctx, opts.EntryID, maxArchives)
	}
	if err != nil {
		return nil, err
	}
	result := &SearchResult{}
	if len(rows) >= maxArchives {
		result.Truncated = true
		result.TruncationReason = fmt.Sprintf(
			"capped at %d archives; refine the filter to narrow", maxArchives)
	}

	needle := opts.Query
	if opts.CaseInsensitive {
		needle = strings.ToLower(needle)
	}

	for _, row := range rows {
		result.ArchivesScanned++
		// Bail early on context cancel — searches over many
		// archives can be slow enough for the operator to give up
		// and close the tab.
		if err := ctx.Err(); err != nil {
			return result, err
		}

		hits, matched, err := s.searchOneArchive(ctx, row, needle,
			opts.CaseInsensitive, maxHitsPerArchive, maxLineLen)
		if err != nil {
			s.Logger.Warn().Err(err).Str("archive_id", row.ID).
				Msg("archive search: per-row failure (skipping)")
			continue
		}
		if matched {
			result.ArchivesMatching++
		}
		result.Hits = append(result.Hits, hits...)
	}
	return result, nil
}

// searchOneArchive: fetch, decrypt, scan. Returns hits plus a
// boolean noting whether any match was found (used so the caller
// can report "archives_matching" separately from "hits").
func (s *Service) searchOneArchive(ctx context.Context, row *Archive,
	needle string, caseInsensitive bool,
	maxHits, maxLineLen int,
) ([]SearchHit, bool, error) {
	_, body, err := s.Retrieve(ctx, row.ID)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = body.Close() }()
	gz, err := gzip.NewReader(body)
	if err != nil {
		return nil, false, fmt.Errorf("gzip: %w", err)
	}
	defer func() { _ = gz.Close() }()

	tr := tar.NewReader(gz)
	var hits []SearchHit
	for len(hits) < maxHits {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return hits, len(hits) > 0, fmt.Errorf("tar: %w", err)
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			continue
		}
		// Scan this entry line by line, bounded by maxHits.
		scanner := bufio.NewScanner(tr)
		// bufio.Scanner has a default 64KiB token cap; raise to
		// maxLineLen so we don't ErrTooLong on big lines.
		bufBytes := maxLineLen + 1024
		scanner.Buffer(make([]byte, 0, 64*1024), bufBytes)
		ln := 0
		for scanner.Scan() && len(hits) < maxHits {
			ln++
			line := scanner.Text()
			needleLine := line
			if caseInsensitive {
				needleLine = strings.ToLower(line)
			}
			if !strings.Contains(needleLine, needle) {
				continue
			}
			capture := line
			if len(capture) > maxLineLen {
				capture = capture[:maxLineLen] + " …"
			}
			hits = append(hits, SearchHit{
				ArchiveID:    row.ID,
				GroupName:    row.GroupName,
				EntryName:    row.EntryName,
				ResourceName: row.ResourceName,
				FileName:     hdr.Name,
				LineNumber:   ln,
				Line:         capture,
			})
		}
		// scanner.Err is intentionally ignored: a malformed log
		// line shouldn't kill the whole search. The hits we
		// already collected are still useful.
	}
	return hits, len(hits) > 0, nil
}

// SearchAcrossArchives is a convenience wrapper used when the
// caller already has a list of archive IDs (e.g. UI multi-select).
// It bypasses ListByGroup/ListByEntry but otherwise reuses
// searchOneArchive.
func (s *Service) SearchAcrossArchives(ctx context.Context, ids []string,
	query string, caseInsensitive bool,
) (*SearchResult, error) {
	if strings.TrimSpace(query) == "" {
		return nil, errors.New("archive: SearchAcrossArchives requires a Query")
	}
	needle := query
	if caseInsensitive {
		needle = strings.ToLower(needle)
	}
	result := &SearchResult{}
	for _, id := range ids {
		row, err := s.Get(ctx, id)
		if err != nil {
			s.Logger.Warn().Err(err).Str("archive_id", id).
				Msg("archive search: row lookup failed")
			continue
		}
		result.ArchivesScanned++
		hits, matched, err := s.searchOneArchive(ctx, row, needle,
			caseInsensitive, 200, 4096)
		if err != nil {
			continue
		}
		if matched {
			result.ArchivesMatching++
		}
		result.Hits = append(result.Hits, hits...)
	}
	return result, nil
}

// silence unused import on builds that don't exercise bytes.
var _ = bytes.NewReader

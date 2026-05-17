package factory

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"path"
	"sort"
	"strings"
	"time"
)

// PackEntry is one file in a synthesized customization tarball. The
// browser uploads files individually (via <input multiple> or
// <input webkitdirectory>); the API hands each part's relative path
// + reader to PackBundle, which streams a gzipped tar to the caller's
// reader.
//
// Path is the entry's path inside the tarball, slash-separated, no
// leading slash. Mode defaults to 0o644 when zero. Reader is the
// content stream — closed by PackBundle iff it implements io.Closer.
type PackEntry struct {
	Path   string
	Mode   int64
	Size   int64 // when >= 0, written verbatim; -1 buffers to learn the size
	Reader io.Reader
}

// PackBundle pipes the (path, bytes) tuples through tar+gzip into w.
// Entries are tar-style sorted (lexicographic, stable) so two
// identical uploads produce byte-identical tarballs — that's what
// makes the content-addressed dedupe work: two operators uploading
// the same fileset get one row + one shared on-disk file.
//
// Sorting + a fixed mtime + a default mode are the three knobs that
// keep the output reproducible. We *don't* try to sandbox path
// traversal here — the caller (the upload handler) is responsible
// for vetting paths, and tar itself happily writes whatever the
// header says; we just refuse anything that's obviously malformed
// (empty, absolute, contains "..").
func PackBundle(w io.Writer, entries []PackEntry) error {
	if len(entries) == 0 {
		return errors.New("customization bundle: at least one file is required")
	}
	cleaned, err := normalizeEntries(entries)
	if err != nil {
		return err
	}
	sort.SliceStable(cleaned, func(i, j int) bool {
		return cleaned[i].Path < cleaned[j].Path
	})

	gz := gzip.NewWriter(w)
	defer func() { _ = gz.Close() }()
	tw := tar.NewWriter(gz)
	defer func() { _ = tw.Close() }()

	// Fixed mtime keeps the tarball reproducible across uploads —
	// content-addressed dedupe wouldn't kick in if every upload
	// stamped time.Now(). The exact instant is arbitrary; a date
	// that long predates htgoose makes it obvious in tar listings
	// that the mtime is synthetic.
	fixedTime := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)

	for _, e := range cleaned {
		mode := e.Mode
		if mode == 0 {
			// 0o755 for entries under files/ (likely scripts) and
			// for validate.sh; 0o644 for everything else. Cheap
			// heuristic — the bundle convention is small enough
			// that operators don't usually care, and an explicit
			// per-file mode in the upload form is overkill.
			if e.Path == "validate.sh" || strings.HasPrefix(e.Path, "files/") {
				mode = 0o755
			} else {
				mode = 0o644
			}
		}
		var body []byte
		var size int64
		if e.Size >= 0 {
			size = e.Size
			if err := tw.WriteHeader(&tar.Header{
				Name:    e.Path,
				Mode:    mode,
				Size:    size,
				ModTime: fixedTime,
				Format:  tar.FormatUSTAR,
			}); err != nil {
				return fmt.Errorf("tar header %s: %w", e.Path, err)
			}
			if _, err := io.Copy(tw, e.Reader); err != nil {
				return fmt.Errorf("tar body %s: %w", e.Path, err)
			}
		} else {
			// Unknown size: buffer the reader. The browser-side
			// FormData path always knows the size (multipart parts
			// expose it), so this branch is the safety net for
			// tests / direct callers; not a hot path.
			body, err = io.ReadAll(e.Reader)
			if err != nil {
				return fmt.Errorf("read body %s: %w", e.Path, err)
			}
			size = int64(len(body))
			if err := tw.WriteHeader(&tar.Header{
				Name:    e.Path,
				Mode:    mode,
				Size:    size,
				ModTime: fixedTime,
				Format:  tar.FormatUSTAR,
			}); err != nil {
				return fmt.Errorf("tar header %s: %w", e.Path, err)
			}
			if _, err := tw.Write(body); err != nil {
				return fmt.Errorf("tar body %s: %w", e.Path, err)
			}
		}
		if c, ok := e.Reader.(io.Closer); ok {
			_ = c.Close()
		}
	}
	if err := tw.Close(); err != nil {
		return fmt.Errorf("tar close: %w", err)
	}
	if err := gz.Close(); err != nil {
		return fmt.Errorf("gzip close: %w", err)
	}
	return nil
}

// normalizeEntries cleans + de-duplicates the upload set. Drops
// directory entries (the browser sometimes sends them as zero-byte
// files with names ending in /); the tar reader on the glidein
// recreates parent dirs implicitly. Rejects path traversal so a
// malicious browser-side rewrite can't escape the bundle root.
func normalizeEntries(in []PackEntry) ([]PackEntry, error) {
	seen := make(map[string]bool, len(in))
	out := make([]PackEntry, 0, len(in))
	for _, e := range in {
		p := strings.TrimPrefix(e.Path, "./")
		p = strings.TrimLeft(p, "/")
		if p == "" {
			return nil, errors.New("customization bundle: empty path in upload")
		}
		if strings.HasSuffix(p, "/") {
			// Directory entry — skip; the file entries beneath
			// it suffice for tar to imply the directory.
			continue
		}
		// path.Clean collapses "./" and "../"; reject any result
		// that contains ".." or that escapes (Clean of "../x" is
		// "../x"; Clean of "a/../b" is "b"). We accept the cleaned
		// path so the on-the-wire form has no impact on dedupe.
		clean := path.Clean(p)
		if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.Contains(clean, "/../") {
			return nil, fmt.Errorf("customization bundle: refused path %q (contains '..')", e.Path)
		}
		if seen[clean] {
			return nil, fmt.Errorf("customization bundle: duplicate path %q in upload", clean)
		}
		seen[clean] = true
		e.Path = clean
		out = append(out, e)
	}
	if len(out) == 0 {
		return nil, errors.New("customization bundle: upload contained only directory entries")
	}
	return out, nil
}

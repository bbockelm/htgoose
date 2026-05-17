package archive

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// PackLogDir reads every regular file under `dir` whose basename
// matches one of `wantSuffixes` and writes a single gzipped tar
// stream to `out`. Used on the agent side to build the body of an
// archive upload; lives next to the service so the service's
// retrieval tests can use the same helper to fabricate input.
//
// Behavior:
//   - Only the top-level directory is scanned; we don't recurse.
//     HTCondor's job log files (Cluster.Process.{log,out,err}) all
//     live alongside the submit description, no nested layout.
//   - Symlinks are skipped: we don't follow links into the agent's
//     filesystem, and a symlinked log would mostly be a bug anyway.
//   - File entries inside the tar are named by their basename, no
//     leading path. Operators viewing the archive see "1.0.log"
//     etc., not "/abs/path/to/working/dir/1.0.log".
//   - Returns the byte count and the file names included for
//     logging.
//   - When no files match, returns (0, nil, nil) and writes an
//     empty (but valid) gzip stream — easier for the upload path
//     to handle uniformly than special-casing "no logs".
func PackLogDir(dir string, wantSuffixes []string, out io.Writer) (int64, []string, error) {
	if dir == "" {
		return 0, nil, errors.New("archive: PackLogDir empty dir")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0, nil, fmt.Errorf("archive: read dir %s: %w", dir, err)
	}

	gz := gzip.NewWriter(out)
	defer func() { _ = gz.Close() }()
	tw := tar.NewWriter(gz)

	var picked []string
	var bytes int64
	for _, e := range entries {
		if !e.Type().IsRegular() {
			continue
		}
		name := e.Name()
		if !matchesSuffix(name, wantSuffixes) {
			continue
		}
		full := filepath.Join(dir, name)
		info, err := e.Info()
		if err != nil {
			return bytes, picked, fmt.Errorf("archive: stat %s: %w", full, err)
		}
		f, err := os.Open(full)
		if err != nil {
			return bytes, picked, fmt.Errorf("archive: open %s: %w", full, err)
		}
		hdr := &tar.Header{
			Name:    name,
			Mode:    int64(info.Mode().Perm()),
			Size:    info.Size(),
			ModTime: info.ModTime(),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			_ = f.Close()
			return bytes, picked, fmt.Errorf("archive: tar header %s: %w", name, err)
		}
		n, err := io.Copy(tw, f)
		_ = f.Close()
		if err != nil {
			return bytes + n, picked, fmt.Errorf("archive: tar body %s: %w", name, err)
		}
		bytes += n
		picked = append(picked, name)
	}

	if err := tw.Close(); err != nil {
		return bytes, picked, fmt.Errorf("archive: close tar: %w", err)
	}
	if err := gz.Close(); err != nil {
		return bytes, picked, fmt.Errorf("archive: close gzip: %w", err)
	}
	return bytes, picked, nil
}

// DefaultLogSuffixes is the list HTCondor produces for a vanilla
// job:
//
//	$(Cluster).$(Process).log    — schedd-side event log
//	$(Cluster).$(Process).out    — job stdout
//	$(Cluster).$(Process).err    — job stderr
//
// Plus our own glidein artifacts:
//
//	glidein.log                    — glidein bootstrap log
//	condor_master.log            — glidein's master daemon log
//	StarterLog                   — glidein's starter
var DefaultLogSuffixes = []string{
	".log", ".out", ".err",
	"StarterLog", "StartLog", "MasterLog",
}

func matchesSuffix(name string, suffixes []string) bool {
	for _, s := range suffixes {
		if strings.HasSuffix(name, s) {
			return true
		}
	}
	return false
}

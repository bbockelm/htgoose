// `htgoose condor-tarball` packs the local HTCondor install into
// a redistributable release-shaped tar.gz that can be served at
// /dl/condor.
//
// Background: glideins need an HTCondor binary tree to boot their
// startd inside the batch job. The production source is the release
// tarball from https://research.cs.wisc.edu/htcondor/ — but the
// site can be down, or an air-gapped operator might prefer to ship
// their own validated build. As long as the daemon's host has
// condor installed (which it does, since the daemon shells out to
// `condor_config_val`), we can pack that install into the same
// on-disk layout the glidein's tarball unpacker expects:
//
//   <root>/sbin/condor_master, condor_startd, condor_procd, …
//   <root>/libexec/condor_shared_port, condor_starter, …
//
// SBIN entries are filtered to `condor*` so we don't try to read
// setuid binaries (`/usr/sbin/sudo` etc.) we don't have permission
// to. LIBEXEC is condor-only on RPM/DEB layouts, so we take
// everything. Symlinks are dereferenced (the resulting tarball is
// self-contained).
package main

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

func runCondorTarball(args []string) int {
	fs := flag.NewFlagSet("condor-tarball", flag.ExitOnError)
	out := fs.String("o", "htgoose-condor.tar.gz",
		"Output tar.gz path. Atomically replaced on success.")
	sbinFlag := fs.String("sbin", "",
		"SBIN directory (default: condor_config_val SBIN)")
	libexecFlag := fs.String("libexec", "",
		"LIBEXEC directory (default: condor_config_val LIBEXEC)")
	includePrefix := fs.String("sbin-prefix", "condor",
		"Only include sbin entries with this name prefix. "+
			"Default 'condor' avoids setuid/non-readable binaries.")
	quiet := fs.Bool("quiet", false, "Suppress progress lines on stderr")
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr,
			"Usage: %s condor-tarball [flags]\n\n", os.Args[0])
		fmt.Fprintln(os.Stderr,
			"Pack the local HTCondor install into a release-shaped tar.gz")
		fmt.Fprintln(os.Stderr,
			"that the factory can serve at /dl/condor (set")
		fmt.Fprintln(os.Stderr,
			"HTGOOSE_FACTORY_CONDOR_TARBALL to the resulting path).")
		fmt.Fprintln(os.Stderr, "\nFlags:")
		fs.PrintDefaults()
	}
	_ = fs.Parse(args)

	sbin := *sbinFlag
	libexec := *libexecFlag
	if sbin == "" {
		v, err := systemCondorConfigVal("SBIN")
		if err != nil {
			fmt.Fprintf(os.Stderr,
				"discover SBIN via condor_config_val: %v\n", err)
			return 1
		}
		sbin = v
	}
	if libexec == "" {
		v, err := systemCondorConfigVal("LIBEXEC")
		if err != nil {
			fmt.Fprintf(os.Stderr,
				"discover LIBEXEC via condor_config_val: %v\n", err)
			return 1
		}
		libexec = v
	}
	if _, err := os.Stat(sbin); err != nil {
		fmt.Fprintf(os.Stderr, "SBIN=%s: %v\n", sbin, err)
		return 1
	}
	if _, err := os.Stat(libexec); err != nil {
		fmt.Fprintf(os.Stderr, "LIBEXEC=%s: %v\n", libexec, err)
		return 1
	}
	if !*quiet {
		fmt.Fprintf(os.Stderr, "SBIN:    %s\n", sbin)
		fmt.Fprintf(os.Stderr, "LIBEXEC: %s\n", libexec)
	}

	// Stage into a temp file in the same directory as the target
	// so atomic os.Rename works (cross-filesystem moves would
	// degrade to copy-then-delete, defeating atomicity).
	dstDir := filepath.Dir(*out)
	if dstDir == "" {
		dstDir = "."
	}
	tmp, err := os.CreateTemp(dstDir, ".htgoose-condor-*.tar.gz")
	if err != nil {
		fmt.Fprintf(os.Stderr, "create temp file: %v\n", err)
		return 1
	}
	tmpPath := tmp.Name()
	// On any error below the temp file is left in dstDir; clean
	// it up explicitly in the failure paths.
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	// We stream sha256 alongside the gzip output so the operator
	// gets the same hash htgoose's /dl/condor handler will compute
	// — no need for a separate `sha256sum` invocation.
	hasher := sha256.New()
	gz := gzip.NewWriter(io.MultiWriter(tmp, hasher))
	tw := tar.NewWriter(gz)

	bytesWritten, fileCount := int64(0), 0
	count := func(n int64) { bytesWritten += n; fileCount++ }

	if err := packDir(tw, sbin, "sbin", *includePrefix, count, *quiet); err != nil {
		fmt.Fprintf(os.Stderr, "pack sbin: %v\n", err)
		_ = tw.Close()
		_ = gz.Close()
		_ = tmp.Close()
		return 1
	}
	if err := packDir(tw, libexec, "libexec", "", count, *quiet); err != nil {
		fmt.Fprintf(os.Stderr, "pack libexec: %v\n", err)
		_ = tw.Close()
		_ = gz.Close()
		_ = tmp.Close()
		return 1
	}
	if err := tw.Close(); err != nil {
		fmt.Fprintf(os.Stderr, "tar close: %v\n", err)
		return 1
	}
	if err := gz.Close(); err != nil {
		fmt.Fprintf(os.Stderr, "gzip close: %v\n", err)
		return 1
	}
	if err := tmp.Sync(); err != nil {
		fmt.Fprintf(os.Stderr, "tmp sync: %v\n", err)
		return 1
	}
	if err := tmp.Close(); err != nil {
		fmt.Fprintf(os.Stderr, "tmp close: %v\n", err)
		return 1
	}
	// Atomic rename — the daemon's tarball cache invalidates on
	// mtime change, so replacing the file is enough for a hot
	// daemon to pick up the new content.
	if err := os.Rename(tmpPath, *out); err != nil {
		fmt.Fprintf(os.Stderr, "rename to %s: %v\n", *out, err)
		return 1
	}
	cleanupTmp = false

	st, _ := os.Stat(*out)
	sum := hex.EncodeToString(hasher.Sum(nil))
	fmt.Fprintf(os.Stderr, "wrote %s (%d files, %s) sha256=%s\n",
		*out, fileCount, humanBytes(st.Size()), sum)
	fmt.Fprintln(os.Stderr, "")
	fmt.Fprintf(os.Stderr,
		"To serve this tarball at /dl/condor, set in your htgoose config:\n")
	fmt.Fprintf(os.Stderr,
		"  HTGOOSE_FACTORY_CONDOR_TARBALL = %s\n", absOr(*out))
	fmt.Fprintln(os.Stderr,
		"then restart htgoose (or send SIGHUP — the cache invalidates on file mtime).")
	return 0
}

// packDir walks src and writes every file under root/<dirInTar> in
// the tarball. Symlinks are followed (the resulting tarball is
// self-contained). nameFilter, when non-empty, restricts entries
// whose basename starts with it — used to keep sbin to condor_*
// since the rest of /usr/sbin includes setuid binaries we can't
// read as a non-root operator.
func packDir(tw *tar.Writer, src, dirInTar, nameFilter string,
	count func(int64), quiet bool,
) error {
	srcAbs, err := filepath.Abs(src)
	if err != nil {
		return err
	}
	return filepath.Walk(srcAbs, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(srcAbs, path)
		if err != nil {
			return err
		}
		// nameFilter applies to top-level entries only — we don't
		// want to filter "condor_master" out of a libexec subdir
		// just because the prefix matches.
		if rel != "." && nameFilter != "" {
			top := rel
			if i := strings.Index(top, string(filepath.Separator)); i >= 0 {
				top = top[:i]
			}
			if !strings.HasPrefix(top, nameFilter) {
				if info.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
		}
		// Dereference symlinks: stat (vs Lstat from Walk) gives
		// us the target's info. We rewrite typeflag accordingly.
		realInfo := info
		if info.Mode()&os.ModeSymlink != 0 {
			ri, err := os.Stat(path)
			if err != nil {
				// Broken symlink — skip rather than fail the
				// whole pack. Logs the rel-path so the operator
				// can investigate.
				if !quiet {
					fmt.Fprintf(os.Stderr,
						"  skip broken symlink %s/%s: %v\n",
						dirInTar, rel, err)
				}
				return nil
			}
			realInfo = ri
		}
		name := filepath.ToSlash(filepath.Join(dirInTar, rel))
		if rel == "." {
			name = dirInTar
		}
		hdr, err := tar.FileInfoHeader(realInfo, "")
		if err != nil {
			return err
		}
		hdr.Name = name
		// Reset times to a stable value so two runs against the
		// same install produce byte-identical tarballs (good for
		// the sha256 cache).
		hdr.ModTime = realInfo.ModTime()
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if !realInfo.Mode().IsRegular() {
			// Directories + others have no body.
			return nil
		}
		f, err := os.Open(path)
		if err != nil {
			// Permission-denied on a non-condor_* binary slipped
			// past the filter; skip with a note so the operator
			// sees they need root or read perms for completeness.
			if !quiet {
				fmt.Fprintf(os.Stderr,
					"  skip unreadable %s: %v\n", name, err)
			}
			return nil
		}
		n, err := io.Copy(tw, f)
		_ = f.Close()
		if err != nil {
			return err
		}
		count(n)
		if !quiet {
			fmt.Fprintf(os.Stderr, "  + %s (%s)\n", name, humanBytes(n))
		}
		return nil
	})
}

// systemCondorConfigVal returns `condor_config_val <key>` from the
// system's default config, ignoring any CONDOR_CONFIG override the
// operator might have set for a test harness. Mirrors the
// `probeSystemCondor` helper the integration tests use.
func systemCondorConfigVal(key string) (string, error) {
	bin, err := exec.LookPath("condor_config_val")
	if err != nil {
		return "", fmt.Errorf("condor_config_val not on PATH (is HTCondor installed?): %w", err)
	}
	cmd := exec.Command(bin, key)
	cmd.Env = nil
	for _, e := range os.Environ() {
		if strings.HasPrefix(e, "CONDOR_CONFIG=") ||
			strings.HasPrefix(e, "_CONDOR_CONDOR_CONFIG=") {
			continue
		}
		cmd.Env = append(cmd.Env, e)
	}
	out, err := cmd.Output()
	if err != nil {
		return "", err
	}
	s := strings.TrimSpace(string(out))
	if s == "" || strings.HasPrefix(s, "Not defined:") {
		return "", errors.New("not defined in system condor_config")
	}
	return s, nil
}

func humanBytes(n int64) string {
	const k = 1024
	if n < k {
		return fmt.Sprintf("%d B", n)
	}
	units := []string{"KiB", "MiB", "GiB"}
	v := float64(n)
	i := -1
	for v >= k && i < len(units)-1 {
		v /= k
		i++
	}
	return fmt.Sprintf("%.1f %s", v, units[i])
}

func absOr(p string) string {
	if a, err := filepath.Abs(p); err == nil {
		return a
	}
	return p
}

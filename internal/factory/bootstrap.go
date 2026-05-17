// Staging the remote agent over SSH.
//
// The "remote agent" is just the htgoose binary itself, invoked as
//
//   htgoose remote-agent --factory-url=… --bootstrap-token=…
//
// We ship the running htgoose executable (os.Executable()) to the
// target host once per content hash. The hashing + caching layout
// follows pelican's ssh_posixv2 pattern (see
// reference/pelican/ssh_posixv2/platform.go:setupRemoteBinaryPath):
//
//   1. Determine the target's $XDG_CACHE_HOME / $HOME/.cache and try
//      $XDG_CACHE_HOME/htgoose/binaries/htgoose-<sha256[:16]>.
//   2. Fall back to a `mktemp -d -t htgoose-tmp-XXXXXX` directory.
//   3. Before transferring, probe `test -x <path>` — if it already
//      exists with the right SHA-256 prefix we skip the transfer.
//   4. Transfer via the SCP source protocol over a fresh SSH session.
//
// Cached binaries (path 1) are left in place across reconnects; temp
// binaries (path 2) are removed on `Cleanup`.
package factory

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/ssh"
)

// shellQuote single-quote-escapes a path for the remote shell. We
// stick with the conservative POSIX rule: anything that's not in
// [A-Za-z0-9_./-] gets wrapped in single quotes and any embedded ' is
// closed with '\''.
func shellQuote(s string) string {
	if s == "" {
		return "''"
	}
	safe := true
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z':
		case r >= 'A' && r <= 'Z':
		case r >= '0' && r <= '9':
		case r == '_' || r == '/' || r == '.' || r == '-' || r == '+' || r == ',':
		default:
			safe = false
		}
		if !safe {
			break
		}
	}
	if safe {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + 4)
	b.WriteByte('\'')
	for _, r := range s {
		if r == '\'' {
			b.WriteString(`'\''`)
			continue
		}
		b.WriteRune(r)
	}
	b.WriteByte('\'')
	return b.String()
}

// Bootstrap stages a binary on a connected SSH target using a
// content-hashed XDG cache. The payload is either Bytes (preferred —
// from agentbin.BytesFor) or LocalBinary (a path; used as the dev
// fallback when no cross-compiled agent is embedded).
type Bootstrap struct {
	Client      *ssh.Client
	Bytes       []byte // preferred payload source
	LocalBinary string // fallback when Bytes is empty
	Name        string // basename of the staged file (default "htgoose-remote-agent")

	remotePath string
	cached     bool
	tempDir    string
	checksum   string
	size       int64
}

// resolvePayload computes the SHA-256 + size of the bytes we'll ship.
func (b *Bootstrap) resolvePayload() error {
	if b.checksum != "" {
		return nil
	}
	if len(b.Bytes) > 0 {
		h := sha256.New()
		h.Write(b.Bytes)
		b.checksum = hex.EncodeToString(h.Sum(nil))
		b.size = int64(len(b.Bytes))
		return nil
	}
	path := b.LocalBinary
	if path == "" {
		exe, err := os.Executable()
		if err != nil {
			return fmt.Errorf("factory: locate self: %w", err)
		}
		path = exe
		b.LocalBinary = path
	}
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("factory: open self: %w", err)
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil {
		return fmt.Errorf("factory: stat self: %w", err)
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return fmt.Errorf("factory: hash self: %w", err)
	}
	b.checksum = hex.EncodeToString(h.Sum(nil))
	b.size = st.Size()
	return nil
}

// LocalChecksum returns the SHA-256 hex of the staged payload. Kept
// for backward-compat with code/tests that called the old signature.
func (b *Bootstrap) LocalChecksum() (string, int64, error) {
	if err := b.resolvePayload(); err != nil {
		return "", 0, err
	}
	return b.checksum, b.size, nil
}

// RemotePlatform represents a (GOOS, GOARCH) probed from the target.
type RemotePlatform struct {
	OS   string // "linux", "darwin", "freebsd", ...
	Arch string // "amd64", "arm64", "386", ...
}

// DetectRemotePlatform runs `uname -s` + `uname -m` and maps the
// result into Go's GOOS/GOARCH vocabulary.
func (b *Bootstrap) DetectRemotePlatform(ctx context.Context) (RemotePlatform, error) {
	osOut, err := b.runCommand(ctx, "uname -s")
	if err != nil {
		return RemotePlatform{}, fmt.Errorf("factory: uname -s: %w", err)
	}
	archOut, err := b.runCommand(ctx, "uname -m")
	if err != nil {
		return RemotePlatform{}, fmt.Errorf("factory: uname -m: %w", err)
	}
	return RemotePlatform{
		OS:   normalizeRemoteOS(osOut),
		Arch: normalizeRemoteArch(archOut),
	}, nil
}

func normalizeRemoteOS(s string) string {
	s = strings.TrimSpace(strings.ToLower(s))
	switch s {
	case "linux":
		return "linux"
	case "darwin":
		return "darwin"
	case "freebsd":
		return "freebsd"
	case "windows", "cygwin", "mingw64_nt-10.0":
		return "windows"
	}
	return s
}

func normalizeRemoteArch(s string) string {
	s = strings.TrimSpace(strings.ToLower(s))
	switch s {
	case "x86_64", "amd64":
		return "amd64"
	case "aarch64", "arm64":
		return "arm64"
	case "i386", "i686", "x86":
		return "386"
	case "armv7l", "armhf":
		return "arm"
	case "ppc64le":
		return "ppc64le"
	case "s390x":
		return "s390x"
	}
	return s
}

// runCommand opens a fresh session on the SSH client and runs the
// given POSIX-shell command. Stdout is returned, trimmed of trailing
// whitespace. Stderr is appended to the error on failure.
func (b *Bootstrap) runCommand(ctx context.Context, cmd string) (string, error) {
	sess, err := b.Client.NewSession()
	if err != nil {
		return "", fmt.Errorf("factory: new session: %w", err)
	}
	defer func() { _ = sess.Close() }()

	var stdout, stderr bytes.Buffer
	sess.Stdout = &stdout
	sess.Stderr = &stderr

	done := make(chan error, 1)
	go func() { done <- sess.Run(cmd) }()
	select {
	case <-ctx.Done():
		_ = sess.Signal(ssh.SIGKILL)
		return "", ctx.Err()
	case err := <-done:
		if err != nil {
			return "", fmt.Errorf("factory: remote cmd %q failed: %w (stderr: %s)",
				cmd, err, strings.TrimSpace(stderr.String()))
		}
	}
	return strings.TrimSpace(stdout.String()), nil
}

// resolveRemotePath asks the remote host where to stage the binary.
// Returns (path, cached, tempDir).
// pickRemoteSocket picks a per-user-only filesystem path on the remote
// for the SSH reverse tunnel socket. Preference order:
//
//  1. $XDG_RUNTIME_DIR/htgoose-tunnel-<random>.sock  (usually mode-0700
//     dir owned by the user; only that user can dial the socket).
//  2. mktemp -u in $TMPDIR/htgoose-tunnel-XXXXXX.sock  (mode of the
//     socket itself defaults to the user's umask, typically 0600).
//
// The directory only needs to exist for OpenSSH's streamlocal-forward
// to bind successfully — sshd creates the socket file.
func (b *Bootstrap) pickRemoteSocket(ctx context.Context) (string, error) {
	if rt, err := b.runCommand(ctx, `printf '%s\n' "${XDG_RUNTIME_DIR:-}"`); err == nil && rt != "" {
		nonce, err := b.runCommand(ctx,
			"awk 'BEGIN{srand(); printf \"%06x\", int(rand()*16777216)}' </dev/null")
		if err == nil && nonce != "" {
			return filepath.Join(rt, "htgoose-tunnel-"+nonce+".sock"), nil
		}
	}
	path, err := b.runCommand(ctx, "mktemp -u -t htgoose-tunnel-XXXXXX.sock")
	if err != nil {
		return "", fmt.Errorf("factory: pick remote socket path: %w", err)
	}
	return path, nil
}

func (b *Bootstrap) resolveRemotePath(ctx context.Context, checksum string) (string, bool, string, error) {
	name := b.Name
	if name == "" {
		name = "htgoose-remote-agent"
	}
	cacheDir, err := b.runCommand(ctx, `printf '%s\n' "${XDG_CACHE_HOME:-$HOME/.cache}"`)
	if err == nil && cacheDir != "" && cacheDir != "/.cache" {
		htCache := filepath.Join(cacheDir, "htgoose", "binaries")
		quoted := shellQuote(htCache)
		if _, err := b.runCommand(ctx,
			"mkdir -p "+quoted+" && chmod 700 "+quoted); err == nil {
			binPath := filepath.Join(htCache, name+"-"+checksum[:16])
			return binPath, true, "", nil
		}
	}
	tmp, err := b.runCommand(ctx, "mktemp -d -t htgoose-tmp-XXXXXX")
	if err != nil {
		return "", false, "", fmt.Errorf("factory: mktemp on remote: %w", err)
	}
	_, _ = b.runCommand(ctx, "chmod 700 "+shellQuote(tmp))
	return filepath.Join(tmp, name), false, tmp, nil
}

// Transfer stages the payload on the remote host. Returns the
// absolute remote path. Idempotent: a cached binary whose checksum
// prefix matches is left in place.
func (b *Bootstrap) Transfer(ctx context.Context) (string, error) {
	if b.Client == nil {
		return "", errors.New("factory: bootstrap: no SSH client")
	}
	if err := b.resolvePayload(); err != nil {
		return "", err
	}
	remotePath, cached, tmp, err := b.resolveRemotePath(ctx, b.checksum)
	if err != nil {
		return "", err
	}
	b.remotePath = remotePath
	b.cached = cached
	b.tempDir = tmp

	if cached {
		out, err := b.runCommand(ctx,
			"test -x "+shellQuote(remotePath)+" && echo EXISTS || echo MISSING")
		if err == nil && out == "EXISTS" {
			return remotePath, nil
		}
	}

	var src io.Reader
	if len(b.Bytes) > 0 {
		src = bytes.NewReader(b.Bytes)
	} else {
		f, err := os.Open(b.LocalBinary)
		if err != nil {
			return "", fmt.Errorf("factory: open local binary: %w", err)
		}
		defer func() { _ = f.Close() }()
		src = f
	}
	if err := b.scpFile(ctx, src, remotePath, b.size, 0o755); err != nil {
		return "", err
	}
	if _, err := b.runCommand(ctx, "test -x "+shellQuote(remotePath)); err != nil {
		return "", fmt.Errorf("factory: staged binary not executable: %w", err)
	}
	return remotePath, nil
}

// scpFile pushes src to destPath using the OpenSSH `scp -t` sink
// protocol over a fresh SSH session.
func (b *Bootstrap) scpFile(ctx context.Context, src io.Reader, destPath string, size int64, mode os.FileMode) error {
	sess, err := b.Client.NewSession()
	if err != nil {
		return fmt.Errorf("factory: scp session: %w", err)
	}
	defer func() { _ = sess.Close() }()

	stdin, err := sess.StdinPipe()
	if err != nil {
		return fmt.Errorf("factory: scp stdin: %w", err)
	}
	var stderr bytes.Buffer
	sess.Stderr = &stderr

	destDir := filepath.Dir(destPath)
	destFile := filepath.Base(destPath)
	if strings.ContainsAny(destFile, "\n\r\x00") {
		return errors.New("factory: scp dest contains control chars")
	}
	if err := sess.Start("scp -t " + shellQuote(destDir)); err != nil {
		return fmt.Errorf("factory: scp start: %w", err)
	}
	header := fmt.Sprintf("C%04o %d %s\n", mode, size, destFile)
	if _, err := stdin.Write([]byte(header)); err != nil {
		return fmt.Errorf("factory: scp header: %w", err)
	}
	n, err := io.Copy(stdin, src)
	if err != nil {
		return fmt.Errorf("factory: scp copy: %w", err)
	}
	if n != size {
		return fmt.Errorf("factory: scp short copy: %d of %d", n, size)
	}
	if _, err := stdin.Write([]byte{0}); err != nil {
		return fmt.Errorf("factory: scp eom: %w", err)
	}
	_ = stdin.Close()

	done := make(chan error, 1)
	go func() { done <- sess.Wait() }()
	select {
	case <-ctx.Done():
		_ = sess.Signal(ssh.SIGKILL)
		return ctx.Err()
	case err := <-done:
		if err != nil {
			return fmt.Errorf("factory: scp failed: %w (stderr: %s)",
				err, strings.TrimSpace(stderr.String()))
		}
	}
	return nil
}

// Cleanup removes the staged binary if it was not in the cache (i.e.
// it lives in a temp dir we created). Idempotent.
func (b *Bootstrap) Cleanup(ctx context.Context) error {
	if b.remotePath == "" || b.cached {
		return nil
	}
	if b.tempDir == "" {
		return nil
	}
	_, err := b.runCommand(ctx, "rm -rf "+shellQuote(b.tempDir))
	return err
}

// RemotePath returns the absolute path of the staged binary, or "" if
// Transfer has not run yet.
func (b *Bootstrap) RemotePath() string { return b.remotePath }

// Cached reports whether the staged binary lives in the long-lived
// XDG cache (true) vs. a temp dir we created (false).
func (b *Bootstrap) Cached() bool { return b.cached }

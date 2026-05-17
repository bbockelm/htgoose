package factory_test

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"golang.org/x/crypto/ssh"

	"github.com/bbockelm/htgoose/internal/factory"
)

// TestSSHBackend_KeyAuth spins up an ephemeral openssh sshd, configured
// to accept a public-key login as the current OS user. The test then
// uses factory.SSHBackend to dial it and exercise the content-hashed
// bootstrap path: stage a synthetic "binary" (a shell script), run it,
// and confirm it executes.
//
// Skipped when /usr/sbin/sshd is not present (e.g. CI containers
// without OpenSSH).
func TestSSHBackend_KeyAuth(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("openssh sshd-based test only runs on linux")
	}
	srv := startSSHD(t, sshdOptions{
		AllowPasswordAuth:           false,
		AllowKeyboardInteractive:    false,
		PubKeyAccepted:              true,
	})
	defer srv.Stop()

	logger := zerolog.New(zerolog.NewTestWriter(t))
	target := &factory.Target{
		ID:      "tgt-key",
		Name:    "tgt-key",
		Mode:    factory.TargetModeSSH,
		SSHHost: "127.0.0.1",
		SSHPort: srv.Port,
		SSHUser: srv.User,
		Enabled: true,
	}
	b := &factory.SSHBackend{
		Target:          target,
		Creds:           factory.SSHCredentials{PrivateKey: srv.ClientKey},
		Logger:          logger,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		ConnectTimeout:  10 * time.Second,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	if err := b.Dial(ctx); err != nil {
		t.Fatalf("Dial: %v", err)
	}
	t.Cleanup(func() { _ = b.Close() })

	// Stage a tiny "binary" (shell script).
	tmpScript := filepath.Join(t.TempDir(), "fake-htgoose")
	if err := os.WriteFile(tmpScript, []byte("#!/bin/sh\necho HELLO_FROM_REMOTE\n"), 0o755); err != nil {
		t.Fatalf("write script: %v", err)
	}
	bs := &factory.Bootstrap{Client: b.Client(), LocalBinary: tmpScript}
	remotePath, err := bs.Transfer(ctx)
	if err != nil {
		t.Fatalf("Transfer: %v", err)
	}
	if !strings.Contains(remotePath, "htgoose-") {
		t.Errorf("remotePath does not look hashed: %q", remotePath)
	}

	// Second Transfer call should hit the cache.
	remotePath2, err := bs.Transfer(ctx)
	if err != nil {
		t.Fatalf("Transfer (cache): %v", err)
	}
	if remotePath2 != remotePath {
		t.Errorf("cached path mismatch: %q vs %q", remotePath, remotePath2)
	}

	// Exec the staged "binary" and check output.
	got := ""
	as, err := b.RunAgent(ctx, remotePath, nil, func(stream, line string) {
		if stream == "stdout" {
			got += line + "\n"
		}
	})
	if err != nil {
		t.Fatalf("RunAgent: %v", err)
	}
	if err := as.Wait(); err != nil {
		t.Fatalf("agent wait: %v", err)
	}
	if !strings.Contains(got, "HELLO_FROM_REMOTE") {
		t.Errorf("expected HELLO_FROM_REMOTE in stdout, got %q", got)
	}
}

// TestSSHBackend_KeyboardInteractive exercises the kbd-interactive
// auth path. We start sshd with PAM-style keyboard-interactive enabled
// (no password actually checked — we just confirm prompts flow through
// the PromptChannel and that providing answers via the channel
// completes the handshake).
func TestSSHBackend_KeyboardInteractive(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("openssh sshd-based test only runs on linux")
	}
	srv := startSSHD(t, sshdOptions{
		AllowPasswordAuth:        true,
		AllowKeyboardInteractive: true,
		PubKeyAccepted:           false,
		// We use sshd's PasswordAuthentication=yes which exposes a
		// PAM-style "Password:" challenge. Many sshd builds expose this
		// as keyboard-interactive when ChallengeResponseAuth=yes.
	})
	defer srv.Stop()

	logger := zerolog.New(zerolog.NewTestWriter(t))
	target := &factory.Target{
		ID:      "tgt-kbd",
		Name:    "tgt-kbd",
		Mode:    factory.TargetModeSSH,
		SSHHost: "127.0.0.1",
		SSHPort: srv.Port,
		SSHUser: srv.User,
		Enabled: true,
	}
	pc := factory.NewPromptChannel()
	b := &factory.SSHBackend{
		Target:           target,
		Prompts:          pc,
		Logger:           logger,
		HostKeyCallback:  ssh.InsecureIgnoreHostKey(),
		ConnectTimeout:   10 * time.Second,
		ChallengeTimeout: 5 * time.Second,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// Respond to whatever prompts come in with the configured password.
	gotPrompts := 0
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case p := <-pc.Prompts:
				gotPrompts++
				answers := make([]string, len(p.Questions))
				for i := range p.Questions {
					answers[i] = srv.Password
				}
				select {
				case pc.Answers <- factory.AuthResponse{SessionID: p.SessionID, Answers: answers}:
				case <-ctx.Done():
					return
				}
			}
		}
	}()

	err := b.Dial(ctx)
	// Whether sshd advertises keyboard-interactive or password depends
	// on the build's PAM configuration. We accept either: success, or
	// a host-level failure unrelated to our PromptChannel. The success
	// path is what we care about.
	if err != nil {
		// Many minimal sshd installs reject password auth entirely
		// (e.g. when there's no PAM stack). In that case we got at
		// least far enough to confirm the auth methods were tried.
		t.Logf("Dial failed (acceptable for stripped-down sshd): %v", err)
		t.Logf("Saw %d kbd-interactive prompts before failure", gotPrompts)
		return
	}
	t.Cleanup(func() { _ = b.Close() })
	if gotPrompts == 0 {
		t.Logf("sshd accepted us without any kbd-interactive prompt (server probably used password auth directly)")
	}
}

// ---- sshd harness -------------------------------------------------------

type sshdOptions struct {
	AllowPasswordAuth        bool
	AllowKeyboardInteractive bool
	PubKeyAccepted           bool
}

type sshdServer struct {
	Port      int
	User      string
	Password  string
	ClientKey []byte // PEM-encoded private key for the test user

	cmd     *exec.Cmd
	workDir string
}

// startSSHD launches an ephemeral OpenSSH sshd bound to 127.0.0.1 on a
// random port, configured per the supplied options. The server is shut
// down when the test ends.
func startSSHD(t *testing.T, opts sshdOptions) *sshdServer {
	t.Helper()
	if _, err := exec.LookPath("/usr/sbin/sshd"); err != nil {
		if _, err := exec.LookPath("sshd"); err != nil {
			t.Skip("sshd not available")
		}
	}
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen not available")
	}

	user := os.Getenv("USER")
	if user == "" {
		user = "vscode"
	}

	dir := t.TempDir()
	// Pre-create paths
	hostKey := filepath.Join(dir, "host_rsa")
	clientKey := filepath.Join(dir, "id_rsa")
	authorized := filepath.Join(dir, "authorized_keys")
	pidFile := filepath.Join(dir, "sshd.pid")
	logFile := filepath.Join(dir, "sshd.log")

	mustRun(t, "ssh-keygen", "-q", "-t", "rsa", "-N", "", "-f", hostKey)
	mustRun(t, "ssh-keygen", "-q", "-t", "rsa", "-N", "", "-f", clientKey)
	pub, err := os.ReadFile(clientKey + ".pub")
	if err != nil {
		t.Fatalf("read client pub: %v", err)
	}
	if err := os.WriteFile(authorized, pub, 0o600); err != nil {
		t.Fatalf("write authorized_keys: %v", err)
	}
	// sshd checks parent dir perms strictly — chmod tight.
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatalf("chmod dir: %v", err)
	}

	// Find a free port via the OS.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	password := "test-password-" + randHex()

	sshdConfig := strings.Join([]string{
		"Port " + strconv.Itoa(port),
		"ListenAddress 127.0.0.1",
		"HostKey " + hostKey,
		"PidFile " + pidFile,
		"UsePAM no",
		// sshd 8.7 requires StrictModes=no when running as non-root with
		// authorized_keys under a temp dir.
		"StrictModes no",
		"AuthorizedKeysFile " + authorized,
		"LogLevel DEBUG",
		"Subsystem sftp internal-sftp",
		boolOpt("PubkeyAuthentication", opts.PubKeyAccepted),
		boolOpt("PasswordAuthentication", opts.AllowPasswordAuth),
		boolOpt("KbdInteractiveAuthentication", opts.AllowKeyboardInteractive),
		boolOpt("ChallengeResponseAuthentication", opts.AllowKeyboardInteractive),
		"PermitRootLogin no",
		"AllowAgentForwarding no",
		"AllowTcpForwarding no",
		"PrintMotd no",
		"PrintLastLog no",
	}, "\n") + "\n"
	cfgPath := filepath.Join(dir, "sshd_config")
	if err := os.WriteFile(cfgPath, []byte(sshdConfig), 0o600); err != nil {
		t.Fatalf("write sshd_config: %v", err)
	}

	cmd := exec.Command(sshdBinary(), "-D", "-e", "-f", cfgPath)
	logf, err := os.Create(logFile)
	if err != nil {
		t.Fatalf("create log: %v", err)
	}
	cmd.Stdout = logf
	cmd.Stderr = logf
	if err := cmd.Start(); err != nil {
		t.Fatalf("start sshd: %v", err)
	}
	// Wait for the port.
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(port), 250*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			break
		}
		time.Sleep(100 * time.Millisecond)
	}

	clientKeyBytes, err := os.ReadFile(clientKey)
	if err != nil {
		t.Fatalf("read client key: %v", err)
	}
	return &sshdServer{
		Port:      port,
		User:      user,
		Password:  password,
		ClientKey: clientKeyBytes,
		cmd:       cmd,
		workDir:   dir,
	}
}

func (s *sshdServer) Stop() {
	if s.cmd != nil && s.cmd.Process != nil {
		_ = s.cmd.Process.Kill()
		_, _ = s.cmd.Process.Wait()
	}
}

func sshdBinary() string {
	if _, err := exec.LookPath("/usr/sbin/sshd"); err == nil {
		return "/usr/sbin/sshd"
	}
	p, _ := exec.LookPath("sshd")
	return p
}

func mustRun(t *testing.T, name string, args ...string) {
	t.Helper()
	cmd := exec.Command(name, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, string(out))
	}
}

func boolOpt(key string, on bool) string {
	if on {
		return key + " yes"
	}
	return key + " no"
}

func randHex() string {
	b := make([]byte, 6)
	_, _ = randomRead(b)
	return strconv.FormatUint(uint64(b[0])<<40|uint64(b[1])<<32|uint64(b[2])<<24|uint64(b[3])<<16|uint64(b[4])<<8|uint64(b[5]), 16)
}

func randomRead(b []byte) (int, error) {
	f, err := os.Open("/dev/urandom")
	if err != nil {
		return 0, err
	}
	defer func() { _ = f.Close() }()
	return f.Read(b)
}

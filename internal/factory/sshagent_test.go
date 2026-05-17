package factory_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"io"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/bbockelm/htgoose/internal/factory"
)

// TestSSHAgent_ListKeys spins up a Go-side ssh-agent on a unix socket
// with one RSA key loaded, points the Factory at that socket, and
// confirms ListAgentKeys returns the key.
func TestSSHAgent_ListKeys(t *testing.T) {
	sock := startTestAgent(t, 1) // 1 key

	f := &factory.Factory{SSHAgentSocket: sock}
	keys, err := f.ListAgentKeys(context.Background())
	if err != nil {
		t.Fatalf("ListAgentKeys: %v", err)
	}
	if len(keys) != 1 {
		t.Fatalf("expected 1 key, got %d", len(keys))
	}
	k := keys[0]
	if k.Type != "ssh-rsa" {
		t.Errorf("key type = %q, want ssh-rsa", k.Type)
	}
	if k.Comment != "test-agent-key-0" {
		t.Errorf("key comment = %q, want test-agent-key-0", k.Comment)
	}
	if k.Fingerprint == "" || k.Fingerprint[:7] != "SHA256:" {
		t.Errorf("fingerprint missing SHA256: prefix: %q", k.Fingerprint)
	}
}

// TestSSHAgent_NoSocket confirms that ListAgentKeys returns (nil, nil)
// when no agent is configured.
func TestSSHAgent_NoSocket(t *testing.T) {
	f := &factory.Factory{}
	t.Setenv("SSH_AUTH_SOCK", "") // make sure ambient env doesn't leak in
	keys, err := f.ListAgentKeys(context.Background())
	if err != nil {
		t.Fatalf("ListAgentKeys: %v", err)
	}
	if keys != nil {
		t.Errorf("expected nil keys, got %v", keys)
	}
}

// TestSSHBackend_AgentAuth dials an in-process SSH server that *only*
// accepts the test agent key, configured with an empty SSHCredentials.
// This is the "operator has no stored cred, only a Yubikey-fronted
// agent" path Brian described.
func TestSSHBackend_AgentAuth(t *testing.T) {
	sock := startTestAgent(t, 1)
	pubKey := agentPubKey(t, sock)

	srv, addr := startInprocSSHServerKeyOnly(t, pubKey)
	defer srv.Close()

	target := &factory.Target{
		ID:      "tgt-agent",
		Name:    "tgt-agent",
		Mode:    factory.TargetModeSSH,
		SSHHost: addr.IP.String(),
		SSHPort: addr.Port,
		SSHUser: "alice",
		Enabled: true,
	}
	f := &factory.Factory{SSHAgentSocket: sock}
	b := &factory.SSHBackend{
		Target:          target,
		Factory:         f,
		Logger:          zerolog.New(zerolog.NewTestWriter(t)),
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		ConnectTimeout:  5 * time.Second,
		// Note: zero Creds, no Prompts. The only auth method is the agent.
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := b.Dial(ctx); err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer func() { _ = b.Close() }()

	got := ""
	as, err := b.RunAgent(ctx, "/bin/echo", []string{"OK_AGENT"},
		func(stream, line string) {
			if stream == "stdout" {
				got += line
			}
		})
	if err != nil {
		t.Fatalf("RunAgent: %v", err)
	}
	_ = as.Wait()
	if got != "OK_AGENT" {
		t.Errorf("stdout = %q, want OK_AGENT", got)
	}
}

// TestSSHBackend_ZeroAuth verifies that when nothing at all is
// configured (no creds, no agent, no PromptChannel) Dial fails with
// the actionable error rather than panicking.
func TestSSHBackend_ZeroAuth(t *testing.T) {
	b := &factory.SSHBackend{
		Target: &factory.Target{
			ID:      "tgt-zero",
			Name:    "tgt-zero",
			Mode:    factory.TargetModeSSH,
			SSHHost: "127.0.0.1",
			SSHPort: 22,
			SSHUser: "nobody",
		},
		Logger:          zerolog.New(zerolog.NewTestWriter(t)),
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
	}
	err := b.Dial(context.Background())
	if err == nil {
		t.Fatalf("expected Dial to fail with no auth methods")
	}
	if !contains(err.Error(), "no SSH auth methods available") {
		t.Errorf("error %q should mention no auth methods", err.Error())
	}
}

func contains(haystack, needle string) bool {
	return len(haystack) >= len(needle) && (haystack == needle || (len(haystack) > len(needle) && indexOf(haystack, needle) >= 0))
}
func indexOf(haystack, needle string) int {
	for i := 0; i+len(needle) <= len(haystack); i++ {
		if haystack[i:i+len(needle)] == needle {
			return i
		}
	}
	return -1
}

// ---- in-process agent ---------------------------------------------------

// startTestAgent binds a unix socket, hosts a keyring agent with N
// freshly-minted RSA keys, and returns the socket path.
func startTestAgent(t *testing.T, nKeys int) string {
	t.Helper()
	dir := t.TempDir()
	sock := filepath.Join(dir, "agent.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen agent: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	keyring := agent.NewKeyring()
	for i := 0; i < nKeys; i++ {
		priv, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatalf("genkey: %v", err)
		}
		if err := keyring.Add(agent.AddedKey{
			PrivateKey: priv,
			Comment:    "test-agent-key-" + itoaSmall(i),
		}); err != nil {
			t.Fatalf("agent add: %v", err)
		}
	}

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				_ = agent.ServeAgent(keyring, c)
				_ = c.Close()
			}()
		}
	}()
	return sock
}

// agentPubKey returns the public key of the first key the agent at
// sock holds. Used to wire the test SSH server's accept list.
func agentPubKey(t *testing.T, sock string) ssh.PublicKey {
	t.Helper()
	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatalf("dial agent: %v", err)
	}
	defer func() { _ = c.Close() }()
	cli := agent.NewClient(c)
	keys, err := cli.List()
	if err != nil || len(keys) == 0 {
		t.Fatalf("agent list: keys=%d err=%v", len(keys), err)
	}
	return keys[0]
}

// startInprocSSHServerKeyOnly starts a single-connection-listening SSH
// server that *only* accepts public-key auth and only allows the
// supplied marshalled key. After auth, exec sessions are mirrored
// via the same trivial /bin/echo parser as startInprocSSHServer.
func startInprocSSHServerKeyOnly(t *testing.T, accepted ssh.PublicKey) (*inprocSSHServer, *net.TCPAddr) {
	t.Helper()
	hostKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("hostkey: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(hostKey)
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	wantBlob := accepted.Marshal()

	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if string(key.Marshal()) != string(wantBlob) {
				return nil, errors.New("unauthorized key")
			}
			return &ssh.Permissions{}, nil
		},
	}
	cfg.AddHostKey(signer)
	srv := &inprocSSHServer{ln: ln}
	go srv.accept(t, cfg)
	return srv, ln.Addr().(*net.TCPAddr)
}

func itoaSmall(i int) string {
	if i == 0 {
		return "0"
	}
	out := make([]byte, 0, 4)
	for i > 0 {
		out = append([]byte{byte('0' + i%10)}, out...)
		i /= 10
	}
	return string(out)
}

var _ = io.EOF // keep io referenced

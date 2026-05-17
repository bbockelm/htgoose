// SSH-agent integration.
//
// htgoose can dial SSH targets without any locally-stored credential
// when the operator has an SSH agent reachable to the daemon process —
// e.g. gpg-agent fronting a Yubikey, ssh-agent with key material loaded
// from disk, etc. Two surfaces:
//
//   - Operator-facing: GET /api/v1/factory/ssh-agent/keys returns the
//     list of keys the agent currently exposes. The UI uses this to
//     show "we can also reach you via the SSH agent (4 keys loaded)"
//     when creating a target.
//
//   - SSH backend: when buildAuth() finds a reachable agent, it adds
//     ssh.PublicKeysCallback that pulls signers from the agent. The
//     agent is offered *first* so an operator who only has a Yubikey
//     can dial without uploading anything.
//
// We do NOT proxy the agent through the SSH session (no agent
// forwarding). The agent only signs the initial handshake on the
// daemon host.
package factory

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// AgentKey is the public-key info we surface to the UI.
type AgentKey struct {
	Type        string `json:"type"`         // e.g. "ssh-ed25519", "ssh-rsa", "sk-ecdsa-sha2-nistp256@openssh.com"
	Comment     string `json:"comment"`      // operator-set comment, often "user@host" or "yubikey"
	Fingerprint string `json:"fingerprint"`  // SHA256:… form, the same shape ssh -E uses
}

// AgentSocket returns the agent socket the factory should use. Lookup
// order:
//   1. Explicit override via the configured socket path (passed to New).
//   2. SSH_AUTH_SOCK env var inherited by the daemon process.
//   3. "" → no agent.
func (f *Factory) AgentSocket() string {
	if f.SSHAgentSocket != "" {
		return f.SSHAgentSocket
	}
	return os.Getenv("SSH_AUTH_SOCK")
}

// dialAgent opens a connection to the configured agent socket. The
// caller is responsible for closing the underlying conn (the returned
// agent client wraps it).
func dialAgent(ctx context.Context, sock string) (agent.ExtendedAgent, net.Conn, error) {
	if sock == "" {
		return nil, nil, errors.New("factory: no SSH agent socket configured")
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", sock)
	if err != nil {
		return nil, nil, fmt.Errorf("factory: dial agent at %s: %w", sock, err)
	}
	return agent.NewClient(conn), conn, nil
}

// ListAgentKeys queries the configured SSH agent and returns the
// keys it exposes. Returns (nil, nil) when no agent is configured;
// returns ([], nil) when the agent is reachable but holds no keys.
// Any I/O error is propagated.
func (f *Factory) ListAgentKeys(ctx context.Context) ([]AgentKey, error) {
	sock := f.AgentSocket()
	if sock == "" {
		return nil, nil
	}
	cli, conn, err := dialAgent(ctx, sock)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	keys, err := cli.List()
	if err != nil {
		return nil, fmt.Errorf("factory: list agent keys: %w", err)
	}
	out := make([]AgentKey, 0, len(keys))
	for _, k := range keys {
		out = append(out, AgentKey{
			Type:        k.Type(),
			Comment:     k.Comment,
			Fingerprint: ssh.FingerprintSHA256(k),
		})
	}
	return out, nil
}

// agentAuthMethod builds an ssh.AuthMethod that, on demand, dials the
// configured agent and offers all of its keys. Returns nil when no
// agent is available (so callers can append unconditionally).
func (f *Factory) agentAuthMethod(ctx context.Context) ssh.AuthMethod {
	sock := f.AgentSocket()
	if sock == "" {
		return nil
	}
	return ssh.PublicKeysCallback(func() ([]ssh.Signer, error) {
		cli, conn, err := dialAgent(ctx, sock)
		if err != nil {
			return nil, err
		}
		// The signers returned by agent.Client are usable until the
		// underlying conn is closed; we intentionally hold the conn
		// open for the lifetime of the SSH handshake. The Go ssh
		// package holds onto the AuthMethod across attempts so the
		// conn will be closed when the *ssh.Client is closed (the
		// agent conn is GC'd along with the closure). For safety we
		// don't defer-close.
		_ = conn
		return cli.Signers()
	})
}

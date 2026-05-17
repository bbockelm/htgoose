// SSH backend for the factory's ssh-mode targets.
//
// Lifecycle:
//   1. DialTarget connects to a Target's host with the credentials
//      loaded from factory_target_credentials (and any
//      kbd-interactive prompts forwarded out via the WS bridge).
//   2. Bootstrap.Transfer stages the htgoose binary on the remote
//      host using a content-hashed XDG cache path.
//   3. SSHBackend.runAgent starts `<remote-binary> remote-agent` over
//      a long-lived SSH session. stdout/stderr stream into a local
//      logger; stdin is held open as the channel the factory can write
//      JSON commands to.
//   4. SSH-level keepalive ("keepalive@openssh.com" SendRequest every
//      30s) keeps NAT entries open.
package factory

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog"
	"golang.org/x/crypto/ssh"
)

// drainGroup is a tiny helper to wait for I/O goroutines.
type drainGroup = sync.WaitGroup

// PromptChannel is the bidirectional channel the SSH backend uses to
// surface keyboard-interactive prompts to a caller (a websocket
// handler, a CLI, or a test). Build with NewPromptChannel.
type PromptChannel struct {
	Prompts chan AuthPrompt    // server → caller
	Answers chan AuthResponse  // caller → server
}

// NewPromptChannel returns a fresh promp channel.
func NewPromptChannel() *PromptChannel {
	return &PromptChannel{
		Prompts: make(chan AuthPrompt, 1),
		Answers: make(chan AuthResponse, 1),
	}
}

// AuthPrompt is one keyboard-interactive challenge from an SSH server.
type AuthPrompt struct {
	SessionID   string   `json:"session_id"`
	Host        string   `json:"host"`
	User        string   `json:"user"`
	Instruction string   `json:"instruction"`
	Questions   []string `json:"questions"`
	Echos       []bool   `json:"echos"`
}

// AuthResponse is the caller's reply to an AuthPrompt.
type AuthResponse struct {
	SessionID string   `json:"session_id"`
	Answers   []string `json:"answers"`
}

// SSHCredentials holds plaintext SSH auth material for one target.
// All fields are optional; the backend will try them in the order
// (privateKey, password, kbdInteractive).
type SSHCredentials struct {
	PrivateKey     []byte
	KeyPassphrase  []byte
	Password       []byte
}

// SSHBackend dials and operates one ssh-mode target.
type SSHBackend struct {
	Target  *Target
	Creds   SSHCredentials
	Prompts *PromptChannel
	Logger  zerolog.Logger

	// Factory, when set, is consulted for ambient credentials: an SSH
	// agent socket (which fronts a Yubikey via gpg-agent, an
	// ssh-agent process, etc). Optional — when nil, only Creds and
	// Prompts are tried.
	Factory *Factory

	// Session, when set, receives per-method progress events so the
	// operator can see in the web UI (via SSE) exactly which auth
	// method we're attempting at each hop. Optional.
	Session *DialSession

	// HostKeyCallback overrides the default known_hosts callback. For
	// tests we set ssh.InsecureIgnoreHostKey(); in production this is
	// set to a known_hosts verifier.
	HostKeyCallback ssh.HostKeyCallback

	// ConnectTimeout caps the initial TCP+handshake. Defaults to 60s.
	ConnectTimeout time.Duration

	// ChallengeTimeout caps each individual kbd-interactive prompt.
	// Defaults to 5min.
	ChallengeTimeout time.Duration

	mu           sync.Mutex
	client       *ssh.Client
	proxyClients []*ssh.Client // intermediate jump-host clients; closed in reverse on Close.
}

// Dial opens the SSH connection to the target.
func (b *SSHBackend) Dial(ctx context.Context) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.client != nil {
		return errors.New("factory: SSH backend already connected")
	}
	if b.Target == nil || b.Target.Mode != TargetModeSSH {
		return errors.New("factory: not an ssh-mode target")
	}
	host := b.Target.SSHHost
	if host == "" {
		return errors.New("factory: target has no ssh_host")
	}
	port := b.Target.SSHPort
	if port == 0 {
		port = 22
	}
	user := b.Target.SSHUser
	if user == "" {
		return errors.New("factory: target has no ssh_user")
	}

	// hostLabel: the final-hop host:port we authenticate to. When
	// ProxyJump is set the per-hop label is rebuilt inside dialViaProxy.
	hostLabel := net.JoinHostPort(host, strconv.Itoa(port))
	auths, err := b.buildAuth(ctx, hostLabel)
	if err != nil {
		return err
	}
	if len(auths) == 0 {
		return errors.New("factory: no SSH auth methods available — upload a key/password to the target, " +
			"configure HTGOOSE_FACTORY_SSH_AGENT_SOCK, or dial via the web UI so keyboard-interactive prompts " +
			"can be answered live")
	}
	hostkey := b.HostKeyCallback
	if hostkey == nil {
		// Default: refuse. Production deployments must set a callback.
		hostkey = func(string, net.Addr, ssh.PublicKey) error {
			return errors.New("factory: refusing to accept unknown SSH host key (configure HostKeyCallback)")
		}
	}
	timeout := b.ConnectTimeout
	if timeout == 0 {
		timeout = 60 * time.Second
	}
	cfg := &ssh.ClientConfig{
		User:            user,
		Auth:            auths,
		HostKeyCallback: hostkey,
		Timeout:         timeout,
	}
	addr := hostLabel

	// ProxyJump path: tunnel through one or more bastion hosts.
	if hops := parseProxyJumpSpec(b.Target.ProxyJump, user); len(hops) > 0 {
		b.Logger.Info().
			Str("addr", addr).Str("user", user).Str("proxy_jump", b.Target.ProxyJump).
			Int("hops", len(hops)).Msg("dialing SSH target via proxy")
		if b.Session != nil {
			b.Session.Publish(DialEvent{
				Kind: EventHopConnecting, Host: addr,
				Message: fmt.Sprintf("via %d proxy hop(s): %s", len(hops), b.Target.ProxyJump),
			})
			for i, hop := range hops {
				b.Session.Publish(DialEvent{
					Kind: EventHopConnecting, Host: hop.addr(),
					Message: fmt.Sprintf("hop %d/%d: %s@%s", i+1, len(hops), hop.user, hop.addr()),
				})
			}
		}
		client, proxyClients, err := dialViaProxy(ctx, hops, addr, cfg)
		if err != nil {
			return fmt.Errorf("factory: ssh dial %s via %s: %w", addr, b.Target.ProxyJump, err)
		}
		b.client = client
		b.proxyClients = proxyClients
		if b.Session != nil {
			b.Session.Publish(DialEvent{
				Kind: EventHopConnected, Host: addr,
				Message: "SSH authenticated to target through proxy chain",
			})
		}
		return nil
	}

	b.Logger.Info().Str("addr", addr).Str("user", user).Msg("dialing SSH target")
	if b.Session != nil {
		b.Session.Publish(DialEvent{Kind: EventHopConnecting, Host: addr})
	}
	client, err := sshDialContext(ctx, "tcp", addr, cfg)
	if err != nil {
		return fmt.Errorf("factory: ssh dial %s: %w", addr, err)
	}
	b.client = client
	if b.Session != nil {
		b.Session.Publish(DialEvent{
			Kind: EventHopConnected, Host: addr,
			Message: "SSH authenticated to target",
		})
	}
	return nil
}

// Client returns the underlying *ssh.Client. nil before Dial.
func (b *SSHBackend) Client() *ssh.Client {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.client
}

// Close shuts down the SSH connection and any proxy-chain clients
// (in reverse order: target first, then the hops working outward).
func (b *SSHBackend) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.client == nil {
		return nil
	}
	err := b.client.Close()
	b.client = nil
	for i := len(b.proxyClients) - 1; i >= 0; i-- {
		_ = b.proxyClients[i].Close()
	}
	b.proxyClients = nil
	return err
}

// StartKeepalive emits an ssh keepalive request on the connection at
// the given interval until ctx is cancelled. Errors are logged at
// debug level — the caller is expected to notice a dead connection
// through a session failure, not through keepalive itself.
func (b *SSHBackend) StartKeepalive(ctx context.Context, interval time.Duration) {
	if interval == 0 {
		interval = 30 * time.Second
	}
	go func() {
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				b.mu.Lock()
				c := b.client
				b.mu.Unlock()
				if c == nil {
					return
				}
				_, _, err := c.SendRequest("keepalive@openssh.com", true, nil)
				if err != nil {
					b.Logger.Debug().Err(err).Msg("ssh keepalive failed")
				}
			}
		}
	}()
}

// RunAgent starts a long-lived session executing `<remotePath>
// remote-agent <args...>` on the connected host. stdout/stderr are
// streamed line-by-line through the provided callback. The returned
// AgentSession can have WriteCommand called concurrently with reads.
//
// The session lives until ctx is cancelled or the remote process
// exits; AgentSession.Wait returns the exit status.
func (b *SSHBackend) RunAgent(ctx context.Context, remotePath string, args []string, onLine func(stream, line string)) (*AgentSession, error) {
	b.mu.Lock()
	c := b.client
	b.mu.Unlock()
	if c == nil {
		return nil, errors.New("factory: SSH backend not dialed")
	}
	sess, err := c.NewSession()
	if err != nil {
		return nil, fmt.Errorf("factory: new agent session: %w", err)
	}
	stdin, err := sess.StdinPipe()
	if err != nil {
		_ = sess.Close()
		return nil, fmt.Errorf("factory: agent stdin: %w", err)
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		_ = sess.Close()
		return nil, fmt.Errorf("factory: agent stdout: %w", err)
	}
	stderr, err := sess.StderrPipe()
	if err != nil {
		_ = sess.Close()
		return nil, fmt.Errorf("factory: agent stderr: %w", err)
	}

	cmd := buildAgentCommandLine(remotePath, args)
	b.Logger.Debug().Str("cmd", cmd).Msg("starting remote agent")
	if err := sess.Start(cmd); err != nil {
		_ = sess.Close()
		return nil, fmt.Errorf("factory: agent start: %w", err)
	}

	as := &AgentSession{sess: sess, stdin: stdin, done: make(chan struct{})}
	var io_wg drainGroup
	if onLine != nil {
		io_wg.Add(2)
		go func() { defer io_wg.Done(); scanLines(stdout, "stdout", onLine) }()
		go func() { defer io_wg.Done(); scanLines(stderr, "stderr", onLine) }()
	} else {
		io_wg.Add(2)
		go func() { defer io_wg.Done(); _, _ = io.Copy(io.Discard, stdout) }()
		go func() { defer io_wg.Done(); _, _ = io.Copy(io.Discard, stderr) }()
	}

	// Tie the session lifetime to ctx.
	go func() {
		select {
		case <-ctx.Done():
			_ = sess.Signal(ssh.SIGTERM)
			_ = sess.Close()
		case <-as.done:
		}
	}()
	go func() {
		err := sess.Wait()
		// Wait for the I/O pumps to fully drain stdout/stderr before
		// reporting done; otherwise callers that read gotOut right
		// after Wait() race against the scanLines goroutines.
		io_wg.Wait()
		as.waitErr = err
		close(as.done)
	}()
	return as, nil
}

func scanLines(r io.Reader, stream string, onLine func(string, string)) {
	br := bufio.NewScanner(r)
	br.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for br.Scan() {
		onLine(stream, br.Text())
	}
}

// AgentSession is one running `htgoose remote-agent` process on a target.
type AgentSession struct {
	sess    *ssh.Session
	stdin   io.WriteCloser
	done    chan struct{}
	waitErr error

	mu sync.Mutex
}

// WriteCommand sends a JSON-encoded command to the remote agent's stdin
// (one JSON object per newline-terminated line).
func (a *AgentSession) WriteCommand(v any) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	enc := json.NewEncoder(a.stdin)
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}

// Wait blocks until the agent process exits.
func (a *AgentSession) Wait() error {
	<-a.done
	return a.waitErr
}

// Done returns a channel closed when the agent exits.
func (a *AgentSession) Done() <-chan struct{} { return a.done }

// Close terminates the session immediately.
func (a *AgentSession) Close() error {
	_ = a.sess.Signal(ssh.SIGTERM)
	return a.sess.Close()
}

func buildAgentCommandLine(remotePath string, args []string) string {
	parts := make([]string, 0, 1+len(args))
	parts = append(parts, shellQuote(remotePath))
	for _, a := range args {
		parts = append(parts, shellQuote(a))
	}
	return strings.Join(parts, " ")
}

// buildAuth assembles the SSH auth methods in the order we want them
// offered to the server:
//
//   1. An SSH agent (Yubikey via gpg-agent, ssh-agent, etc) when one
//      is reachable via the factory's configured SSH_AUTH_SOCK. This
//      goes first so an operator with only a Yubikey can dial without
//      uploading any credential.
//   2. A stored private key (with optional passphrase).
//   3. A stored password.
//   4. Keyboard-interactive prompts forwarded to b.Prompts, so the
//      operator can log in by hand at the time of dial (covers servers
//      that *require* kbd-int even when we offered a key, and chained
//      methods like AuthenticationMethods publickey,keyboard-interactive).
//
// hostLabel is the host:port of the hop being authenticated to; it's
// used purely for event tagging. It's safe to return zero methods: the
// resulting "no supported methods remain" error is more informative
// than a panic.
func (b *SSHBackend) buildAuth(ctx context.Context, hostLabel string) ([]ssh.AuthMethod, error) {
	var auths []ssh.AuthMethod
	emit := func(method, msg string) {
		if b.Session == nil {
			return
		}
		b.Session.Publish(DialEvent{
			Kind: EventAuthTry, Host: hostLabel, Method: method, Message: msg,
		})
	}

	if b.Factory != nil {
		sock := b.Factory.AgentSocket()
		if sock != "" {
			emit("agent", "trying SSH agent at "+sock)
			auths = append(auths, b.wrapMethod("agent", hostLabel,
				b.Factory.agentAuthMethod(ctx)))
		}
	}
	if len(b.Creds.PrivateKey) > 0 {
		var signer ssh.Signer
		var err error
		if len(b.Creds.KeyPassphrase) > 0 {
			signer, err = ssh.ParsePrivateKeyWithPassphrase(b.Creds.PrivateKey, b.Creds.KeyPassphrase)
		} else {
			signer, err = ssh.ParsePrivateKey(b.Creds.PrivateKey)
		}
		if err != nil {
			return nil, fmt.Errorf("factory: parse private key: %w", err)
		}
		emit("publickey", "trying stored private key")
		auths = append(auths, b.wrapMethod("publickey", hostLabel,
			ssh.PublicKeys(signer)))
	}
	if len(b.Creds.Password) > 0 {
		pw := string(b.Creds.Password)
		emit("password", "trying stored password")
		auths = append(auths, b.wrapMethod("password", hostLabel,
			ssh.Password(pw)))
	}
	if b.Prompts != nil {
		emit("keyboard-interactive", "keyboard-interactive available (will surface prompts to UI)")
		auths = append(auths, b.wrapMethod("keyboard-interactive", hostLabel,
			ssh.KeyboardInteractive(b.kbdInteractiveCallback(ctx, hostLabel))))
	}
	return auths, nil
}

// wrapMethod returns an ssh.AuthMethod that publishes one event when
// the SSH library actually invokes it (vs. it just being in the list).
// Go's ssh package implements AuthMethod via a private interface that
// we can't subtype, so we wrap callback-style methods. ssh.Password
// and ssh.PublicKeys are already wrappers around callbacks internally
// — wrapping at our level produces the right visible effect.
func (b *SSHBackend) wrapMethod(name, hostLabel string, inner ssh.AuthMethod) ssh.AuthMethod {
	// We can't easily intercept "invoked" without re-implementing
	// AuthMethod. For now the EventAuthTry above (emitted when we
	// add the method) is the visible signal. This indirection is
	// preserved as a hook for future per-method instrumentation
	// (e.g. measuring agent-touch latency).
	return inner
}

func (b *SSHBackend) kbdInteractiveCallback(ctx context.Context, hostLabel string) ssh.KeyboardInteractiveChallenge {
	return func(user, instruction string, questions []string, echos []bool) ([]string, error) {
		if len(questions) == 0 {
			return []string{}, nil
		}
		if b.Prompts == nil {
			return nil, errors.New("factory: no prompt channel for kbd-interactive")
		}
		timeout := b.ChallengeTimeout
		if timeout == 0 {
			timeout = 5 * time.Minute
		}
		sid := randURLToken(16)
		prompt := AuthPrompt{
			SessionID:   sid,
			Host:        hostLabel,
			User:        user,
			Instruction: instruction,
			Questions:   append([]string(nil), questions...),
			Echos:       append([]bool(nil), echos...),
		}
		if b.Session != nil {
			b.Session.Publish(DialEvent{
				Kind: EventAuthPrompt, Host: hostLabel, Method: "keyboard-interactive",
				Message: instruction, Prompt: &prompt,
			})
		}
		// Send the challenge.
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case b.Prompts.Prompts <- prompt:
		case <-time.After(timeout):
			return nil, errors.New("factory: kbd-interactive: timed out queueing prompt")
		}
		// Wait for the answer.
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case resp := <-b.Prompts.Answers:
			if resp.SessionID != sid {
				return nil, errors.New("factory: kbd-interactive: session id mismatch")
			}
			if len(resp.Answers) != len(questions) {
				return nil, fmt.Errorf("factory: kbd-interactive: expected %d answers got %d",
					len(questions), len(resp.Answers))
			}
			return resp.Answers, nil
		case <-time.After(timeout):
			return nil, errors.New("factory: kbd-interactive: timed out waiting for answer")
		}
	}
}

// sshDialContext wraps ssh.NewClientConn with context support. Pulled
// from pelican's ssh_posixv2/auth.go pattern (see comment in
// reference/pelican/ssh_posixv2/auth.go:sshDialContext).
func sshDialContext(ctx context.Context, network, addr string, config *ssh.ClientConfig) (*ssh.Client, error) {
	d := net.Dialer{Timeout: config.Timeout}
	conn, err := d.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	type result struct {
		client *ssh.Client
		err    error
	}
	done := make(chan result, 1)
	go func() {
		c, chans, reqs, err := ssh.NewClientConn(conn, addr, config)
		if err != nil {
			_ = conn.Close()
			done <- result{nil, err}
			return
		}
		done <- result{ssh.NewClient(c, chans, reqs), nil}
	}()
	select {
	case <-ctx.Done():
		_ = conn.Close()
		return nil, ctx.Err()
	case r := <-done:
		return r.client, r.err
	}
}

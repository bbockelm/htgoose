package factory

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/rs/zerolog"
	"golang.org/x/crypto/ssh"

	"github.com/bbockelm/htgoose/internal/factory/agentbin"
)

// Factory wires together the persistent store, bootstrap-token
// tracker, prompt channels, and (later) the active SSH backends. One
// Factory is instantiated per htgoose process and shared across the
// HTTP API handlers and the daemon's lifecycle hooks.
type Factory struct {
	Store       *Store
	Logger      zerolog.Logger
	ExternalURL string

	// SSHAgentSocket is the absolute path of the SSH agent socket the
	// factory should use when dialing ssh-mode targets. Empty means
	// fall back to the SSH_AUTH_SOCK env var inherited by the daemon.
	// Set by main.go from HTGOOSE_FACTORY_SSH_AGENT_SOCK.
	SSHAgentSocket string

	// AgentHandler is the HTTP handler served to remote agents over
	// the SSH reverse tunnel. Set by main.go to factoryAPI.Routes()
	// after both are built. When nil, dial falls back to ExternalURL.
	AgentHandler http.Handler

	// PostTaskHook fires after handleTaskResult has persisted an
	// agent's result. It receives the finalized Task, the agent's
	// OK flag, and the result JSON. Used by the daemon to create
	// glidein_lifecycle rows after submit_glidein returns, mark
	// lifecycle rows archived after archive_glidein_logs returns,
	// etc. Errors are the hook's problem — we never fail the
	// agent's POST on its account.
	PostTaskHook func(ctx context.Context, t *Task, ok bool, resultJSON []byte)

	bootstrap *bootstrapTokens
	dials     *dialRegistry
}

// New builds a Factory.
func New(s *Store, externalURL string, logger zerolog.Logger) *Factory {
	return &Factory{
		Store:       s,
		Logger:      logger,
		ExternalURL: externalURL,
		bootstrap:   newBootstrapTokens(),
		dials:       newDialRegistry(),
	}
}

// DialSessionFor returns the current dial session for targetID, or
// nil if none is active. Used by the SSE + answer endpoints.
func (f *Factory) DialSessionFor(targetID string) *DialSession {
	if f.dials == nil {
		return nil
	}
	return f.dials.get(targetID)
}

// MintBootstrap is called by the SSH backend just before launching the
// agent over an SSH session. The returned token is passed to the agent
// via the command-line; the agent uses it to authenticate its
// /clients/register call.
func (f *Factory) MintBootstrap(clientID, targetID string) string {
	return f.bootstrap.Mint(clientID, targetID, 5*time.Minute)
}

// VerifyAPIKey returns the *RemoteClient whose stored api_key_hash
// matches the raw bearer key. Useful for handlers gating agent-facing
// endpoints.
func (f *Factory) VerifyAPIKey(ctx context.Context, raw string) (*RemoteClient, error) {
	if raw == "" {
		return nil, ErrNotFound
	}
	c, err := f.Store.LookupClientByAPIKey(ctx, raw)
	if err != nil {
		return nil, err
	}
	return c, nil
}

// BearerFromRequest pulls a bearer token out of an Authorization header.
func BearerFromRequest(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if h == "" {
		return ""
	}
	const prefix = "Bearer "
	if len(h) < len(prefix) || !strings.EqualFold(h[:len(prefix)], prefix) {
		return ""
	}
	return strings.TrimSpace(h[len(prefix):])
}

// ErrUnauthorized is returned when an agent-facing call has no/bad
// API key.
var ErrUnauthorized = errors.New("factory: unauthorized")

// Dial brings up the remote agent on an ssh-mode target.
//
// Returns the DialSession synchronously *before* doing any actual
// work. The caller can immediately attach SSE subscribers; the dial
// itself runs in a background goroutine bounded by ~2 minutes.
// Progress + final disposition are published on the returned
// session.
//
// Lifecycle inside the goroutine:
//   1. Load target + bound client + any stored credentials.
//   2. SSHBackend.Dial (proxy chain if target.ProxyJump != "").
//   3. Bootstrap.Transfer → content-hashed staged binary.
//   4. Set up a reverse SSH UDS tunnel for the agent's HTTP traffic.
//   5. RunAgent — agent registers via the tunnel, heartbeats.
//   6. When the agent exits, close the session.
func (f *Factory) Dial(targetID string) *DialSession {
	sess := f.dials.start(targetID)
	go f.dialBlocking(targetID, sess)
	return sess
}

func (f *Factory) dialBlocking(targetID string, sess *DialSession) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if f.Store == nil {
		sess.Publish(DialEvent{Kind: EventDialError, Message: "no store configured"})
		f.dials.finish(targetID, sess)
		return
	}

	// Session ownership transfers to the agent-wait goroutine at the
	// end of dialBlocking on success; until then, any early return
	// closes the session so subscribers see the final dial.error event.
	sessionTransferred := false
	defer func() {
		if !sessionTransferred {
			f.dials.finish(targetID, sess)
		}
	}()

	fail := func(stage string, err error) {
		sess.Publish(DialEvent{Kind: EventDialError, Message: stage + ": " + err.Error()})
		f.Logger.Warn().Err(err).Str("target", targetID).Str("stage", stage).Msg("dial failed")
	}

	tgt, err := f.Store.GetTarget(ctx, targetID)
	if err != nil {
		fail("get target", err); return
	}
	if tgt.Mode != TargetModeSSH {
		fail("validate", fmt.Errorf("target %q is mode=%s (only ssh is dialable)", tgt.Name, tgt.Mode))
		return
	}
	client, err := f.Store.ClientForSSHTarget(ctx, targetID)
	if err != nil {
		fail("get client", err); return
	}

	sess.Publish(DialEvent{
		Kind: EventDialStart, Host: tgt.SSHHost,
		Message: fmt.Sprintf("dialing %s@%s:%d (proxy_jump=%q)",
			tgt.SSHUser, tgt.SSHHost, tgt.SSHPort, tgt.ProxyJump),
	})

	creds, err := f.loadCreds(ctx, targetID)
	if err != nil {
		_ = f.Store.HeartbeatClient(ctx, client.ID, ClientStatusError, dialErrorDetail(err))
		fail("load creds", err); return
	}

	backend := &SSHBackend{
		Target:          tgt,
		Creds:           creds,
		Factory:         f,
		Prompts:         sess.PromptChannel(),
		Session:         sess,
		Logger:          f.Logger.With().Str("target", tgt.Name).Logger(),
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
	}
	if err := backend.Dial(ctx); err != nil {
		_ = f.Store.HeartbeatClient(ctx, client.ID, ClientStatusError, dialErrorDetail(err))
		fail("ssh", err); return
	}

	bs := &Bootstrap{Client: backend.Client()}
	plat, err := bs.DetectRemotePlatform(ctx)
	if err != nil {
		_ = backend.Close()
		_ = f.Store.HeartbeatClient(ctx, client.ID, ClientStatusError, dialErrorDetail(err))
		fail("detect platform", err); return
	}
	sess.Publish(DialEvent{Kind: EventInfo, Host: tgt.SSHHost,
		Message: fmt.Sprintf("remote platform: %s/%s", plat.OS, plat.Arch)})

	agentBytes, agentErr := agentbin.BytesFor(plat.OS, plat.Arch)
	if agentErr != nil {
		// Fall back to shipping the running htgoose binary. Works only
		// when the remote matches the daemon's GOOS+GOARCH.
		sess.Publish(DialEvent{Kind: EventInfo, Host: tgt.SSHHost,
			Message: "no embedded agent for " + plat.OS + "/" + plat.Arch +
				" (" + agentErr.Error() + "); falling back to local htgoose binary"})
	} else {
		bs.Bytes = agentBytes
	}

	sess.Publish(DialEvent{Kind: EventStageStart, Host: tgt.SSHHost,
		Message: fmt.Sprintf("staging remote agent binary (%s/%s, %d bytes)",
			plat.OS, plat.Arch, len(agentBytes))})
	remotePath, err := bs.Transfer(ctx)
	if err != nil {
		_ = backend.Close()
		_ = f.Store.HeartbeatClient(ctx, client.ID, ClientStatusError, dialErrorDetail(err))
		fail("stage binary", err); return
	}
	stageNote := "transferred"
	if bs.Cached() {
		stageNote = "cached"
	}
	sess.Publish(DialEvent{Kind: EventStageDone, Host: tgt.SSHHost,
		Message: fmt.Sprintf("agent ready at %s (%s)", remotePath, stageNote)})

	tok := f.MintBootstrap(client.ID, targetID)

	// Reverse SSH tunnel: ask the remote sshd to bind a Unix socket
	// (via `streamlocal-forward@openssh.com`) and forward incoming
	// connections back to us through the existing SSH channel. The
	// agent dials that UDS for every HTTP request — no other user on
	// the remote host can reach the factory and no network path from
	// the remote to htgoose is required.
	//
	// When the remote sshd refuses the forward (no AllowStreamLocalForwarding,
	// old OpenSSH, etc.) we fall back to ExternalURL and surface the
	// reason as an info event.
	factoryURL := f.ExternalURL
	factorySocket := ""
	var tunnelSrv *http.Server
	var tunnelLn net.Listener
	cleanupSocketPath := ""
	if f.AgentHandler != nil {
		remoteSock, perr := bs.pickRemoteSocket(ctx)
		if perr != nil {
			sess.Publish(DialEvent{Kind: EventInfo, Host: tgt.SSHHost,
				Message: "reverse SSH tunnel: could not pick remote socket path (" +
					perr.Error() + "); falling back to external URL " + factoryURL})
		} else {
			ln, lerr := backend.Client().ListenUnix(remoteSock)
			if lerr != nil {
				sess.Publish(DialEvent{Kind: EventInfo, Host: tgt.SSHHost,
					Message: "reverse SSH tunnel unavailable (" + lerr.Error() +
						"); falling back to external URL " + factoryURL})
			} else {
				tunnelLn = ln
				tunnelSrv = &http.Server{Handler: f.AgentHandler}
				go func() {
					if err := tunnelSrv.Serve(ln); err != nil && err != http.ErrServerClosed {
						f.Logger.Warn().Err(err).Msg("reverse-tunnel http serve")
					}
				}()
				factorySocket = remoteSock
				factoryURL = "http://unix"
				cleanupSocketPath = remoteSock
				sess.Publish(DialEvent{Kind: EventInfo, Host: tgt.SSHHost,
					Message: "reverse SSH tunnel ready: agent dials unix:" + remoteSock +
						" — HTTP rides the SSH channel"})
			}
		}
	} else {
		sess.Publish(DialEvent{Kind: EventInfo, Host: tgt.SSHHost,
			Message: "no AgentHandler wired; agent will reach factory via external URL " + factoryURL})
	}

	args := []string{
		"--factory-url=" + factoryURL,
		"--bootstrap-token=" + tok,
		"--target-id=" + targetID,
	}
	if factorySocket != "" {
		args = append(args, "--factory-socket="+factorySocket)
	}
	sess.Publish(DialEvent{Kind: EventAgentLaunching, Host: tgt.SSHHost,
		Message: "launching: " + remotePath + " " + strings.Join(args, " ")})

	sessLogger := backend.Logger
	agentSess, err := backend.RunAgent(context.Background(), remotePath, args, func(stream, line string) {
		sessLogger.Info().Str("stream", stream).Msg(line)
		sess.Publish(DialEvent{Kind: EventInfo, Host: tgt.SSHHost,
			Message: "[" + stream + "] " + line})
	})
	if err != nil {
		if tunnelSrv != nil {
			_ = tunnelSrv.Close()
		}
		if tunnelLn != nil {
			_ = tunnelLn.Close()
		}
		_ = backend.Close()
		_ = f.Store.HeartbeatClient(ctx, client.ID, ClientStatusError, dialErrorDetail(err))
		fail("run agent", err); return
	}

	sess.Publish(DialEvent{Kind: EventAgentStarted, Host: tgt.SSHHost,
		Message: "remote agent started; expect a heartbeat shortly"})
	sess.Publish(DialEvent{Kind: EventDialSuccess, Host: tgt.SSHHost,
		Message: "dial complete"})

	// Hand session ownership to the agent-wait goroutine: it stays
	// open as long as the agent runs, then closes when the SSH
	// session ends. Subscribers see every stderr line and the final
	// EventAgentExited.
	sessionTransferred = true
	go func() {
		defer f.dials.finish(targetID, sess)
		err := agentSess.Wait()
		if err != nil {
			sessLogger.Warn().Err(err).Msg("remote agent exited with error")
			sess.Publish(DialEvent{Kind: EventAgentExited, Host: tgt.SSHHost,
				Message: "agent exited: " + err.Error()})
		} else {
			sessLogger.Info().Msg("remote agent exited cleanly")
			sess.Publish(DialEvent{Kind: EventAgentExited, Host: tgt.SSHHost,
				Message: "agent exited cleanly"})
		}
		if tunnelSrv != nil {
			_ = tunnelSrv.Close()
		}
		// Best-effort cleanup of the remote forwarded socket. sshd
		// usually unlinks it itself on disconnect, but rm -f is cheap.
		if cleanupSocketPath != "" {
			cctx, ccancel := context.WithTimeout(context.Background(), 5*time.Second)
			_, _ = bs.runCommand(cctx, "rm -f "+shellQuote(cleanupSocketPath))
			ccancel()
		}
		_ = backend.Close()
	}()
}

// loadCreds reads (and decrypts) every stored credential kind for a
// target, returning whichever are present.
func (f *Factory) loadCreds(ctx context.Context, targetID string) (SSHCredentials, error) {
	var c SSHCredentials
	if f.Store.KEK() == nil {
		return c, nil
	}
	kinds, err := f.Store.ListCredentialKinds(ctx, targetID)
	if err != nil {
		return c, err
	}
	for _, k := range kinds {
		b, err := f.Store.GetCredential(ctx, targetID, k)
		if err != nil {
			return c, fmt.Errorf("load %s: %w", k, err)
		}
		switch k {
		case CredKindPrivateKey:
			c.PrivateKey = b
		case CredKindKeyPassphrase:
			c.KeyPassphrase = b
		case CredKindPassword:
			c.Password = b
		}
	}
	return c, nil
}

func dialErrorDetail(err error) string {
	if err == nil {
		return "{}"
	}
	// JSON-safe quote the error message via fmt.Sprintf("%q", ...).
	return fmt.Sprintf(`{"last_error":%q}`, err.Error())
}

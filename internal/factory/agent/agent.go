// Package agent implements the remote-agent half of htgoose's factory.
//
// When invoked as `htgoose remote-agent`, the binary calls this
// package's Run function which:
//
//   1. Detects platform info (user / hostname / OS / arch / agent
//      checksum) to report back.
//   2. POSTs /api/v1/factory/clients/register with that info. The
//      factory responds with one of:
//        - {mode:"ssh", api_key: "..."} when the factory dialed us
//          (i.e. the bootstrap token verified). The agent caches the
//          key and proceeds to the heartbeat loop.
//        - {mode:"manual", device_code: "...", user_code: "...",
//          verification_uri: "..."} when the agent was launched from
//          a one-time bootstrap snippet. The agent prints the
//          user_code + URL on stdout, then polls
//          /api/v1/factory/clients/activate?device_code=… until
//          status==consumed (or denied/expired), at which point the
//          response carries the API key.
//   3. Heartbeats /api/v1/factory/clients/{id}/heartbeat every
//      ~15 seconds with a status JSON.
//
// The agent does NOT yet drive the local batch system — that's the
// next phase. For now the heartbeat loop is the proof-of-life that
// proves the connect-back works end-to-end.
package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"runtime"
	"strings"
	"time"
)

// Options configures Run.
type Options struct {
	// FactoryURL is the base URL of the factory. When FactorySocket
	// is empty, this is dialed normally (e.g.
	// https://h.example.org). When FactorySocket is set, the URL's
	// host is ignored — every request dials the UDS — and an empty
	// FactoryURL is fine.
	FactoryURL string

	// FactorySocket is the absolute path to a Unix socket the agent
	// should dial for *every* factory request. Set when launched
	// over SSH against an htgoose reverse tunnel.
	FactorySocket string

	// BootstrapToken is the one-time token the factory included when
	// dialing us over SSH. Empty when the agent was hand-launched
	// (device-code flow).
	BootstrapToken string

	// APIKey is a previously-issued API key (used for reconnects).
	// Empty on first launch.
	APIKey string

	// TargetID, when set, hints which target this agent belongs to.
	// The factory may override.
	TargetID string

	// HeartbeatInterval (default 15s).
	HeartbeatInterval time.Duration

	// PollInterval is how often the agent polls /activate during the
	// device-code dance (default 3s).
	PollInterval time.Duration

	// HTTPClient lets tests inject a stub. nil → http.DefaultClient.
	HTTPClient *http.Client

	// Version is the agent version string the factory will record.
	Version string

	// Stdout/Stderr for printing the device-code activation message.
	// Defaults to os.Stdout / os.Stderr.
	Stdout io.Writer
	Stderr io.Writer

	// Creds is the optional persistent credential store. When set,
	// Run looks up a cached (client_id, api_key) for FactoryURL on
	// startup, smoke-tests it with a heartbeat, and either reuses
	// (skipping device-code activation) or purges-and-falls-through
	// to activation. New successful activations are persisted here
	// on the way out. Nil disables persistence — the agent runs as
	// before, re-activating on every launch.
	//
	// The cmd/htgoose-remote-agent wrapper hands in a CredStore
	// rooted at $XDG_CONFIG_HOME/htgoose-remote-agent/. Tests can
	// supply a t.TempDir-based one for hermeticity.
	Creds *CredStore

	// OnRegistered, when non-nil, is called after the agent has
	// completed register/activate and has an API key. Useful for tests.
	OnRegistered func(clientID, apiKey string)

	// KindConcurrency caps the number of in-flight tasks per kind
	// for this agent. Each entry spawns that many worker goroutines
	// all claiming `kind=<name>` tasks via the factory API. The
	// agent only runs workers for kinds present in this map — a
	// missing kind means "I don't process that". Empty/nil falls
	// back to DefaultKindConcurrency so existing deployments keep
	// working without configuration changes.
	//
	// Why this matters: HTCondor schedds have a global write lock
	// for submits and fork+exec for queries. The agent caps its
	// fan-out at the agent boundary; on top of that, schedrl caps
	// it at the schedd boundary. Both layers are belts-and-
	// suspenders against schedd overload.
	KindConcurrency map[string]int

	// TaskPollInterval is how long each worker waits between
	// "give me the next task of my kind" requests. Default 5s.
	TaskPollInterval time.Duration
}

// DefaultKindConcurrency returns sensible defaults: one slot for
// probes / submit_test (rare and short), several for submit_glidein
// (the workhorse) so the agent can have multiple glideins in flight.
// run_probe is cheap (5–60 s of subprocess calls) but globally
// serialised so the operator clicking "Re-run probe" repeatedly
// doesn't pile up.
func DefaultKindConcurrency() map[string]int {
	return map[string]int{
		"submit_glidein": 4,
		"submit_test":  1,
		"run_probe":    1,
	}
}

// Run starts the agent loop. Blocks until ctx is cancelled or a fatal
// error occurs.
func Run(ctx context.Context, opt Options) error {
	if opt.FactoryURL == "" && opt.FactorySocket == "" {
		return errors.New("agent: --factory-url or --factory-socket is required")
	}
	if opt.HeartbeatInterval == 0 {
		opt.HeartbeatInterval = 15 * time.Second
	}
	if opt.PollInterval == 0 {
		opt.PollInterval = 3 * time.Second
	}
	if opt.FactorySocket != "" {
		if opt.FactoryURL == "" {
			opt.FactoryURL = "http://unix"
		}
		opt.HTTPClient = unixHTTPClient(opt.FactorySocket)
	} else if opt.HTTPClient == nil {
		opt.HTTPClient = http.DefaultClient
	}
	if opt.Stdout == nil {
		opt.Stdout = os.Stdout
	}
	if opt.Stderr == nil {
		opt.Stderr = os.Stderr
	}

	// Cached-credential fast path. When the operator has activated
	// this agent against this factory before, we have the
	// (client_id, api_key) on disk. Verify the key is still good
	// via a heartbeat probe; if it 401/403s, drop the cache and
	// fall through to the normal register/activate flow. On
	// network errors we keep the cache and let the heartbeat loop
	// retry — better than spamming device codes during a transient
	// outage.
	if opt.Creds != nil && opt.BootstrapToken == "" && opt.APIKey == "" {
		cached, err := opt.Creds.Load(opt.FactoryURL)
		if err != nil {
			fmt.Fprintf(opt.Stderr,
				"credstore load: %v (continuing with fresh activation)\n", err)
		} else if cached != nil {
			fmt.Fprintf(opt.Stdout,
				"Found cached credentials for %s (client_id=%s); verifying…\n",
				opt.FactoryURL, cached.ClientID)
			switch opt.verifyCachedKey(ctx, cached.ClientID, cached.APIKey) {
			case cacheOK:
				fmt.Fprintf(opt.Stdout,
					"Cached API key accepted; skipping device-code activation.\n")
				if opt.OnRegistered != nil {
					opt.OnRegistered(cached.ClientID, cached.APIKey)
				}
				if err := opt.submitProbeReport(ctx, cached.ClientID, cached.APIKey); err != nil {
					fmt.Fprintf(opt.Stderr, "probe report: %v\n", err)
				}
				opt.startTaskWorkers(ctx, cached.ClientID, cached.APIKey)
				return opt.heartbeatLoop(ctx, cached.ClientID, cached.APIKey)
			case cacheInvalid:
				fmt.Fprintf(opt.Stdout,
					"Cached API key rejected (401/403); purging and re-activating.\n")
				if err := opt.Creds.Forget(opt.FactoryURL); err != nil {
					fmt.Fprintf(opt.Stderr, "credstore forget: %v\n", err)
				}
				// fall through to the normal register flow
			case cacheUnknown:
				fmt.Fprintf(opt.Stderr,
					"Could not verify cached API key (network error); keeping cache and proceeding with fresh activation.\n")
				// fall through; the new activation will overwrite
				// the cache, which is correct.
			}
		}
	}

	platform := collectPlatform(opt.Version)
	regResp, err := opt.register(ctx, platform)
	if err != nil {
		return fmt.Errorf("agent: register: %w", err)
	}
	clientID := regResp.ClientID
	apiKey := opt.APIKey
	if regResp.APIKey != "" {
		apiKey = regResp.APIKey
	} else if regResp.DeviceCode != "" {
		fmt.Fprintf(opt.Stdout,
			"\nFactory activation required.\n\n  User code:        %s\n  Verification URL: %s\n\nPaste the user code into the htgoose web UI to activate this agent.\nWaiting for operator approval (polling every %s)…\n\n",
			regResp.UserCode, regResp.VerificationURI, opt.PollInterval,
		)
		var activated *activateResponse
		activated, err = opt.pollActivate(ctx, regResp.DeviceCode)
		if err != nil {
			// Hand the operator a clear stderr line in addition to
			// the wrapped error main() prints. "Activation denied"
			// is one of the few states where the agent will exit
			// non-zero on a brand-new launch; the operator
			// shouldn't have to grep agent code to understand it.
			fmt.Fprintf(opt.Stderr,
				"\nFactory activation failed: %s\n", err.Error())
			return fmt.Errorf("agent: activate: %w", err)
		}
		apiKey = activated.APIKey
		fmt.Fprintf(opt.Stdout,
			"\nFactory activation approved — API key received (client_id=%s).\n"+
				"Agent is now online; entering heartbeat + task-worker loops.\n\n",
			regResp.ClientID,
		)
	}
	if apiKey == "" {
		return errors.New("agent: factory did not return an API key")
	}
	// Persist the fresh credentials so the next agent start can
	// skip the device-code dance. Save failure is non-fatal — the
	// agent runs fine without persistence, just re-activates on
	// next launch. We log to stderr so the operator can investigate
	// (typical cause: $HOME not writable for whatever uid the
	// agent runs as).
	if opt.Creds != nil {
		if err := opt.Creds.Save(opt.FactoryURL, clientID, apiKey); err != nil {
			fmt.Fprintf(opt.Stderr,
				"credstore save: %v (agent will run, but next launch will re-activate)\n",
				err)
		}
	}
	if opt.OnRegistered != nil {
		opt.OnRegistered(clientID, apiKey)
	}
	// Probe the local environment once at startup and ship the report
	// back. Best-effort — failures don't block the heartbeat loop.
	if err := opt.submitProbeReport(ctx, clientID, apiKey); err != nil {
		fmt.Fprintf(opt.Stderr, "probe report: %v\n", err)
	}
	// Task workers run alongside the heartbeat. Each declared kind
	// gets N concurrent workers, each pulling kind-filtered tasks
	// via the factory API. The agent never blocks a fast probe on
	// a slow submit_glidein — the worker pools are independent.
	opt.startTaskWorkers(ctx, clientID, apiKey)
	return opt.heartbeatLoop(ctx, clientID, apiKey)
}

// startTaskWorkers fans out goroutines per (kind, concurrency).
// Returns immediately; the goroutines live until ctx cancels.
func (o *Options) startTaskWorkers(ctx context.Context, clientID, apiKey string) {
	cfg := o.KindConcurrency
	if len(cfg) == 0 {
		cfg = DefaultKindConcurrency()
	}
	for kind, n := range cfg {
		if n <= 0 {
			continue
		}
		for i := 0; i < n; i++ {
			go o.taskWorker(ctx, clientID, apiKey, kind)
		}
	}
}

// taskWorker is one goroutine in a per-kind pool. It claims a task
// of `kind`, runs it through DispatchAction, posts the result, and
// loops. Each worker spaces its claims by TaskPollInterval; with N
// workers the agent effectively polls at N×(1/interval) Hz, but
// only when there's work — an empty queue (HTTP 204) backs off the
// same way.
//
// We intentionally don't add jitter here. The factory's Claim is
// already an atomic RETURNING flip so concurrent claims serialise
// at the DB; jitter would slow the steady-state without improving
// fairness.
func (o *Options) taskWorker(ctx context.Context, clientID, apiKey, kind string) {
	interval := o.TaskPollInterval
	if interval <= 0 {
		interval = 5 * time.Second
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		task, err := o.claimNextTask(ctx, clientID, apiKey, kind)
		if err != nil {
			fmt.Fprintf(o.Stderr, "task claim (%s): %v\n", kind, err)
			continue
		}
		if task == nil {
			continue
		}
		var payload json.RawMessage = []byte(task.Payload)
		if len(payload) == 0 {
			payload = json.RawMessage("{}")
		}
		// Every action runs with the agent's identity tag bound to
		// the context. submit_glidein stamps it onto outgoing glidein
		// submissions so the GlideinTracker can query by tag rather
		// than by an OR-chain of job IDs.
		dispatchCtx := WithAgentTag(ctx, clientID)
		// The same context carries a ProbePoster so the run_probe
		// action can push reports through /clients/{id}/probe
		// using the worker's already-authenticated API key
		// without re-implementing the HTTP path.
		dispatchCtx = WithProbePoster(dispatchCtx,
			func(pCtx context.Context, body []byte) error {
				return o.postProbeBody(pCtx, clientID, apiKey, body)
			})
		// Progress poster: long-running actions (submit_test,
		// submit_glidein) emit intermediate ActionResults so the UI
		// can show the state machine as it advances rather than
		// waiting for the final result.
		dispatchCtx = WithProgressPoster(dispatchCtx,
			func(pCtx context.Context, r ActionResult) {
				_ = o.postTaskProgress(pCtx, apiKey, task.ID, r)
			})
		result := DispatchAction(dispatchCtx, task.Kind, payload)
		if err := o.postTaskResult(ctx, apiKey, task.ID, result); err != nil {
			fmt.Fprintf(o.Stderr, "task %s post result: %v\n", task.ID, err)
		}
	}
}

type taskFromFactory struct {
	ID      string `json:"id"`
	Kind    string `json:"kind"`
	Payload string `json:"payload"`
}

func (o *Options) claimNextTask(ctx context.Context, clientID, apiKey, kind string) (*taskFromFactory, error) {
	url := o.FactoryURL + "/api/v1/factory/clients/" + clientID + "/tasks/next"
	if kind != "" {
		url += "?kind=" + kind
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+apiKey)
	resp, err := o.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNoContent {
		return nil, nil
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("status %d: %s", resp.StatusCode, string(b))
	}
	var t taskFromFactory
	if err := json.NewDecoder(resp.Body).Decode(&t); err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}
	if t.ID == "" {
		return nil, nil
	}
	return &t, nil
}

// postTaskProgress writes an in-flight ActionResult to
// /tasks/{id}/progress. The endpoint overwrites the task's result
// column without changing its status, so the UI's poll loop sees
// the state machine advance during a long submit_test / submit_glidein
// run. Errors are swallowed at the call site (see WithProgressPoster);
// a transient progress flake must not abort the underlying action,
// and the final state is still written by postTaskResult.
func (o *Options) postTaskProgress(ctx context.Context, apiKey, taskID string, result ActionResult) error {
	body, err := json.Marshal(result)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		o.FactoryURL+"/api/v1/factory/tasks/"+taskID+"/progress",
		bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+apiKey)
	resp, err := o.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("status %d: %s", resp.StatusCode, string(b))
	}
	return nil
}

func (o *Options) postTaskResult(ctx context.Context, apiKey, taskID string, result ActionResult) error {
	body, err := json.Marshal(result)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		o.FactoryURL+"/api/v1/factory/tasks/"+taskID+"/result",
		bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+apiKey)
	resp, err := o.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("status %d: %s", resp.StatusCode, string(b))
	}
	return nil
}

// submitProbeReport runs every registered probe (5s per probe) and
// POSTs the aggregated report. Called once at startup. The
// on-demand re-run path lives in the run_probe action and shares
// postProbeBody for the actual HTTP.
func (o *Options) submitProbeReport(ctx context.Context, clientID, apiKey string) error {
	probeCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	report := RunProbes(probeCtx, o.Version, nil, 5*time.Second)
	body, err := json.Marshal(report)
	if err != nil {
		return err
	}
	return o.postProbeBody(ctx, clientID, apiKey, body)
}

// postProbeBody is the shared POST → /clients/{id}/probe path,
// extracted so both the startup probe and the run_probe action's
// ProbePoster callback funnel through one bit of code.
func (o *Options) postProbeBody(ctx context.Context, clientID, apiKey string,
	body []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		o.FactoryURL+"/api/v1/factory/clients/"+clientID+"/probe",
		bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+apiKey)
	resp, err := o.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("probe POST: status %d: %s", resp.StatusCode, string(b))
	}
	return nil
}

type registerRequest struct {
	BootstrapToken string         `json:"bootstrap_token,omitempty"`
	TargetID       string         `json:"target_id,omitempty"`
	Platform       PlatformReport `json:"platform"`
}

type registerResponse struct {
	ClientID         string `json:"client_id"`
	APIKey           string `json:"api_key,omitempty"`            // SSH-mode short-circuit
	DeviceCode       string `json:"device_code,omitempty"`        // manual-mode
	UserCode         string `json:"user_code,omitempty"`
	VerificationURI  string `json:"verification_uri,omitempty"`
}

type activateResponse struct {
	Status string `json:"status"`            // pending | approved | consumed | denied
	APIKey string `json:"api_key,omitempty"` // only when status==consumed
}

// PlatformReport is the set of facts about the agent's environment
// that the factory persists on factory_remote_clients. The OS /
// OSVersion / KernelArch fields come from /etc/os-release and
// uname when available; they feed the tarballs subpackage's
// per-platform selector so glideins receive a release built for
// their actual worker, not whatever the daemon was hard-configured
// to serve.
//
// The Go-runtime fields (OS == runtime.GOOS, Arch == runtime.GOARCH)
// are kept for backwards compatibility with the older single-tarball
// path; the tarball selector uses KernelArch + DistroID +
// DistroVersionID exclusively because those are what /etc/os-release
// publishes and what the HTCSS filename convention encodes.
type PlatformReport struct {
	User     string `json:"user"`
	Host     string `json:"host"`
	OS       string `json:"os"`
	Arch     string `json:"arch"`
	Version  string `json:"version"`
	Checksum string `json:"checksum"`

	// KernelArch is uname -m output ("x86_64", "aarch64"). May
	// differ from Arch on niche platforms (32-bit Go binary on a
	// 64-bit host); the tarball selector uses KernelArch.
	KernelArch string `json:"kernel_arch,omitempty"`
	// DistroID mirrors /etc/os-release ID. Empty on minimal
	// containers / non-systemd hosts.
	DistroID string `json:"distro_id,omitempty"`
	// DistroVersionID mirrors /etc/os-release VERSION_ID.
	DistroVersionID string `json:"distro_version_id,omitempty"`
	// DistroPrettyName is /etc/os-release PRETTY_NAME, surfaced
	// in the Clients tab for human readers.
	DistroPrettyName string `json:"distro_pretty_name,omitempty"`
}

func collectPlatform(version string) PlatformReport {
	host, _ := os.Hostname()
	u := ""
	if cur, err := user.Current(); err == nil {
		u = cur.Username
	}
	rep := PlatformReport{
		User:     u,
		Host:     host,
		OS:       runtime.GOOS,
		Arch:     runtime.GOARCH,
		Version:  version,
		Checksum: selfChecksum(),
	}
	if osr := readOSRelease("/etc/os-release"); osr != nil {
		rep.DistroID = strings.ToLower(strings.TrimSpace(osr["ID"]))
		rep.DistroVersionID = strings.TrimSpace(osr["VERSION_ID"])
		rep.DistroPrettyName = strings.TrimSpace(osr["PRETTY_NAME"])
	}
	if arch := readUnameMachine(); arch != "" {
		rep.KernelArch = arch
	} else {
		// Fallback so the selector never sees an empty arch — Go
		// arch names match Linux uname for x86_64 / aarch64 /
		// ppc64le, the common platforms HTCondor builds for.
		rep.KernelArch = runtime.GOARCH
	}
	return rep
}

// readOSRelease parses an /etc/os-release-shaped file. Returns nil
// when the file is absent (minimal containers; non-Linux hosts) —
// the caller treats absent fields as "no platform info" and the
// tarball selector falls back to OS-agnostic builds.
func readOSRelease(path string) map[string]string {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	out := map[string]string{}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq < 0 {
			continue
		}
		k := strings.TrimSpace(line[:eq])
		v := strings.TrimSpace(line[eq+1:])
		v = strings.Trim(v, `"'`)
		out[k] = v
	}
	return out
}

// readUnameMachine runs `uname -m` and trims the output. Empty on
// non-Linux hosts / when uname is missing.
func readUnameMachine() string {
	cmd := exec.Command("uname", "-m")
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func selfChecksum() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	f, err := os.Open(exe)
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (o *Options) register(ctx context.Context, p PlatformReport) (*registerResponse, error) {
	body, _ := json.Marshal(registerRequest{
		BootstrapToken: o.BootstrapToken,
		TargetID:       o.TargetID,
		Platform:       p,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		o.FactoryURL+"/api/v1/factory/clients/register",
		bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if o.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+o.APIKey)
	}
	resp, err := o.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("register: status %d: %s", resp.StatusCode, string(b))
	}
	var r registerResponse
	if err := json.NewDecoder(resp.Body).Decode(&r); err != nil {
		return nil, fmt.Errorf("register: decode: %w", err)
	}
	if r.ClientID == "" {
		return nil, errors.New("register: factory did not return client_id")
	}
	return &r, nil
}

func (o *Options) pollActivate(ctx context.Context, deviceCode string) (*activateResponse, error) {
	t := time.NewTicker(o.PollInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-t.C:
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost,
			o.FactoryURL+"/api/v1/factory/clients/activate",
			bytes.NewReader([]byte(fmt.Sprintf(`{"device_code":%q}`, deviceCode))))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := o.HTTPClient.Do(req)
		if err != nil {
			return nil, err
		}
		var r activateResponse
		_ = json.NewDecoder(resp.Body).Decode(&r)
		_ = resp.Body.Close()
		switch r.Status {
		case "consumed":
			if r.APIKey == "" {
				return nil, errors.New("activate: consumed but no api_key")
			}
			return &r, nil
		case "approved":
			// The /activate handler consumes on success — we shouldn't
			// see "approved" here for long. Loop and try again.
		case "denied":
			return nil, errors.New("activate: denied by operator")
		case "pending", "":
			// keep polling
		default:
			return nil, fmt.Errorf("activate: unexpected status %q", r.Status)
		}
	}
}

func (o *Options) heartbeatLoop(ctx context.Context, clientID, apiKey string) error {
	t := time.NewTicker(o.HeartbeatInterval)
	defer t.Stop()
	// First heartbeat immediately so the operator sees status flip to online.
	if err := o.heartbeat(ctx, clientID, apiKey); err != nil {
		fmt.Fprintf(o.Stderr, "first heartbeat: %v\n", err)
	}
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
			if err := o.heartbeat(ctx, clientID, apiKey); err != nil {
				fmt.Fprintf(o.Stderr, "heartbeat: %v\n", err)
			}
		}
	}
}

// cacheVerifyResult is the tri-state outcome of probing the
// factory with a cached API key. The caller uses each value
// differently:
//
//   - cacheOK:      use the cached key, skip activation.
//   - cacheInvalid: drop the cache, do a fresh activation.
//   - cacheUnknown: keep the cache, do a fresh activation anyway.
//     The new activation will overwrite the cache on success, so
//     this just degrades the transient-outage case to "act like
//     persistence was disabled".
type cacheVerifyResult int

const (
	cacheOK cacheVerifyResult = iota
	cacheInvalid
	cacheUnknown
)

// verifyCachedKey does a single heartbeat to the factory using the
// cached credentials and classifies the result. Distinct from the
// long-running heartbeat() so a one-shot probe doesn't drag in the
// loop's timing semantics.
func (o *Options) verifyCachedKey(ctx context.Context, clientID, apiKey string) cacheVerifyResult {
	body := []byte(`{"status":"online","status_detail":"{}"}`)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		o.FactoryURL+"/api/v1/factory/clients/"+clientID+"/heartbeat",
		bytes.NewReader(body))
	if err != nil {
		return cacheUnknown
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+apiKey)
	resp, err := o.HTTPClient.Do(req)
	if err != nil {
		return cacheUnknown
	}
	defer func() { _ = resp.Body.Close() }()
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode <= 299:
		return cacheOK
	case resp.StatusCode == http.StatusUnauthorized,
		resp.StatusCode == http.StatusForbidden,
		resp.StatusCode == http.StatusNotFound:
		// 404 covers the "factory DB was reset and the client_id
		// no longer exists" case — same remediation as 401/403:
		// purge and re-activate.
		return cacheInvalid
	default:
		// 5xx, 429, etc. — server's having a moment. Don't punish
		// the operator by re-activating; the new activation will
		// likely fail too. Keep the cache.
		return cacheUnknown
	}
}

func (o *Options) heartbeat(ctx context.Context, clientID, apiKey string) error {
	body := []byte(`{"status":"online","status_detail":"{}"}`)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		o.FactoryURL+"/api/v1/factory/clients/"+clientID+"/heartbeat",
		bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+apiKey)
	resp, err := o.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("heartbeat: status %d: %s", resp.StatusCode, string(b))
	}
	return nil
}

// unixHTTPClient returns an http.Client whose Transport dials a Unix
// socket regardless of the request URL's host. Used when the agent
// is launched against an htgoose SSH reverse tunnel.
func unixHTTPClient(socketPath string) *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", socketPath)
			},
		},
	}
}

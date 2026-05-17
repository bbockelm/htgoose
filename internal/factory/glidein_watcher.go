package factory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/bbockelm/cedar/commands"
	htcondor "github.com/bbockelm/golang-htcondor"
	"github.com/rs/zerolog"
)

// GlideinWatcher polls glidein_lifecycles rows in state='running',
// asks the site schedd for current JobStatus, and on terminal
// state enqueues an archive_glidein_logs task against the agent
// that ran the submit. Exits state='archived' (or 'failed') is
// driven by the PostTaskHook reacting to the archive task's
// result.
//
// One watcher per daemon. Cancel the context to stop. Restartable:
// the watcher walks rows on every tick so an outage doesn't lose
// glideins — when the daemon comes back up it picks up exactly where
// it left off, even for glideins whose submit tasks ran days ago.
type GlideinWatcher struct {
	Store       *Store
	Logger      zerolog.Logger
	Interval    time.Duration
	BatchLimit  int           // max rows polled per tick; 0 → 64
	QueryDeadline time.Duration // per-row schedd query deadline; 0 → 15s

	// Now is injectable for tests.
	Now func() time.Time

	// AbandonAfter sets how long a running glidein can go without
	// reaching a terminal state before we give up on it and mark
	// the row state='abandoned'. Default 24h — long enough for any
	// reasonable site job, short enough that a stuck glidein doesn't
	// pin the row forever. <= 0 disables abandonment.
	AbandonAfter time.Duration
}

// Run blocks until ctx is done. Each Interval, Tick() runs once.
// Errors inside Tick log and the loop continues — a flaky schedd
// shouldn't stop the watcher from advancing other glideins.
func (w *GlideinWatcher) Run(ctx context.Context) error {
	if w.Interval <= 0 {
		return errors.New("GlideinWatcher: Interval required")
	}
	t := time.NewTicker(w.Interval)
	defer t.Stop()
	// First pass immediately on Run() — gives the operator quick
	// feedback on a daemon restart with overdue rows.
	if err := w.Tick(ctx); err != nil {
		w.Logger.Warn().Err(err).Msg("watcher first pass failed")
	}
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
			if err := w.Tick(ctx); err != nil {
				w.Logger.Warn().Err(err).Msg("watcher tick failed")
			}
		}
	}
}

// Tick walks one batch of running glideins, polls each, and advances
// the state machine. Public so tests can drive it deterministically.
func (w *GlideinWatcher) Tick(ctx context.Context) error {
	limit := w.BatchLimit
	if limit <= 0 {
		limit = 64
	}
	rows, err := w.Store.ListGlideinLifecyclesByState(ctx,
		GlideinStateRunning, limit)
	if err != nil {
		return fmt.Errorf("list running glideins: %w", err)
	}
	for _, p := range rows {
		if err := w.advance(ctx, p); err != nil {
			w.Logger.Warn().Err(err).
				Str("glidein_id", p.ID).Str("resource", p.ResourceName).
				Msg("watcher: advance failed")
		}
	}
	return nil
}

// advance does the per-row work: query the schedd, decide whether
// the glidein is still running / terminal / lost, and either update
// the row in place or enqueue the archive task.
func (w *GlideinWatcher) advance(ctx context.Context, p *GlideinLifecycle) error {
	now := time.Now().UTC
	if w.Now != nil {
		now = func() time.Time { return w.Now().UTC() }
	}

	// Abandonment guard: very old still-running rows likely point
	// at a schedd that's gone away, or a binding whose token we
	// can no longer use. Mark them abandoned so the table doesn't
	// grow without bound. The agent never gets a logs upload for
	// these — that's the trade-off.
	if w.AbandonAfter > 0 && now().Sub(p.CreatedAt) > w.AbandonAfter {
		p.State = GlideinStateAbandoned
		p.Error = "abandoned: glidein did not reach terminal state within " +
			w.AbandonAfter.String()
		nowT := now()
		p.FinishedAt = &nowT
		return w.Store.UpdateGlideinLifecycle(ctx, p)
	}

	state, err := w.queryScheddState(ctx, p)
	// Always update last_polled_at on success or on a non-fatal
	// failure; that's what the UI watches to detect "watcher is
	// alive but the schedd is unreachable".
	nowT := now()
	p.LastPolledAt = &nowT
	if err != nil {
		// Persist the error string but leave the row in 'running'
		// so we retry next tick. Once the schedd recovers we'll
		// advance normally.
		p.Error = err.Error()
		return w.Store.UpdateGlideinLifecycle(ctx, p)
	}
	p.Error = ""

	switch state {
	case "Idle", "Running":
		// Still going — just save the poll timestamp.
		return w.Store.UpdateGlideinLifecycle(ctx, p)
	case "Completed", "Removed", "Held":
		p.FinalState = state
		p.FinishedAt = &nowT
		switch state {
		case "Completed":
			p.State = GlideinStateCompleted
		case "Removed":
			p.State = GlideinStateRemoved
		case "Held":
			p.State = GlideinStateHeld
		}
		// Persist the terminal transition first, then enqueue
		// archive. If enqueue fails we'll retry — the row's state
		// is no longer 'running' so it won't be selected next
		// tick; the operator UI surfaces it as "completed but not
		// archived" with the Error column populated.
		if err := w.Store.UpdateGlideinLifecycle(ctx, p); err != nil {
			return err
		}
		return w.enqueueArchive(ctx, p)
	default:
		// Unknown / transferring / suspended → treat as still
		// running. The next tick will resolve.
		return w.Store.UpdateGlideinLifecycle(ctx, p)
	}
}

// queryScheddState asks the site schedd for the glidein's JobStatus.
// Returns the human-readable text ("Idle", "Running", "Completed",
// etc.) or an error. When the live queue is empty we fall back to
// QueryHistory — glideins roll off fast when LeaveJobInQueue is unset.
func (w *GlideinWatcher) queryScheddState(ctx context.Context, p *GlideinLifecycle) (string, error) {
	if p.ScheddAddress == "" {
		return "", errors.New("no schedd address on lifecycle row")
	}
	token, err := w.unwrapToken(p)
	if err != nil {
		return "", err
	}
	deadline := w.QueryDeadline
	if deadline <= 0 {
		deadline = 15 * time.Second
	}
	qctx, cancel := context.WithTimeout(ctx, deadline)
	defer cancel()

	peer := p.SiteTrustDomain
	if peer == "" {
		peer = p.ScheddAddress
	}
	secCfg, err := htcondor.NewClientSecurityConfig(qctx,
		token, peer, commands.QUERY_JOB_ADS, "CLIENT", nil)
	if err != nil {
		return "", fmt.Errorf("build security config: %w", err)
	}
	authCtx := htcondor.WithSecurityConfig(qctx, secCfg)
	s := htcondor.NewSchedd("schedd", p.ScheddAddress)
	constraint := fmt.Sprintf("ClusterId == %d && ProcId == %d",
		p.ClusterID, p.ProcID)
	proj := []string{"JobStatus", "ClusterId", "ProcId"}

	ads, err := s.Query(authCtx, constraint, proj)
	if err != nil {
		return "", fmt.Errorf("schedd query: %w", err)
	}
	if len(ads) > 0 {
		if js, ok := ads[0].EvaluateAttrInt("JobStatus"); ok {
			return jobStatusText(int(js)), nil
		}
	}
	// Live queue empty — try history.
	hist, hErr := s.QueryHistory(authCtx, constraint, proj)
	if hErr == nil && len(hist) > 0 {
		if js, ok := hist[0].EvaluateAttrInt("JobStatus"); ok {
			return jobStatusText(int(js)), nil
		}
	}
	// Neither live nor history had the row. The job may have been
	// purged or never landed. Treat as Completed so we still
	// archive whatever logs the agent has.
	return "Completed", nil
}

func jobStatusText(code int) string {
	switch code {
	case 1:
		return "Idle"
	case 2:
		return "Running"
	case 3:
		return "Removed"
	case 4:
		return "Completed"
	case 5:
		return "Held"
	case 6:
		return "Transferring Output"
	case 7:
		return "Suspended"
	default:
		return fmt.Sprintf("Code%d", code)
	}
}

// unwrapToken pulls the site pool token out of its envelope.
// Returns empty + nil if the lifecycle row has no token stored —
// the caller will still attempt the schedd query; cedar may fall
// back to FS auth if both ends share a host, which is the case
// for the local integration test.
func (w *GlideinWatcher) unwrapToken(p *GlideinLifecycle) (string, error) {
	if len(p.SitePoolTokenDEK) == 0 || len(p.SitePoolTokenPayload) == 0 {
		return "", nil
	}
	kek := w.Store.KEK()
	if kek == nil {
		return "", errors.New("KEK unavailable; cannot decrypt site token")
	}
	plain, err := kek.DecryptWrapped(p.SitePoolTokenDEK, p.SitePoolTokenPayload)
	if err != nil {
		return "", fmt.Errorf("decrypt site token: %w", err)
	}
	return string(plain), nil
}

// archiveTaskPayload is the JSON we hand the agent. Mirrors the
// archive_glidein_logs action's accepted shape. GlideinLifecycleID is
// the back-pointer the PostTaskHook needs to mark the row archived
// when the agent's result comes back.
type archiveTaskPayload struct {
	WorkingDir       string `json:"working_dir"`
	GroupID          string `json:"group_id"`
	GroupName        string `json:"group_name"`
	EntryID          string `json:"entry_id"`
	EntryName        string `json:"entry_name"`
	ResourceName     string `json:"resource_name"`
	ClusterID        int    `json:"cluster_id"`
	ProcID           int    `json:"proc_id"`
	FinalState       string `json:"final_state"`
	GlideinLifecycleID string `json:"glidein_lifecycle_id"`
}

// enqueueArchive writes an archive_glidein_logs task targeting the
// same client that submitted the glidein. The agent's main loop
// picks it up and POSTs back; that result triggers the PostTaskHook
// to mark the lifecycle row archived.
func (w *GlideinWatcher) enqueueArchive(ctx context.Context, p *GlideinLifecycle) error {
	body, err := json.Marshal(archiveTaskPayload{
		WorkingDir:       p.WorkingDir,
		GroupID:          p.GroupID,
		GroupName:        p.GroupName,
		EntryID:          p.EntryID,
		EntryName:        p.EntryName,
		ResourceName:     p.ResourceName,
		ClusterID:        p.ClusterID,
		ProcID:           p.ProcID,
		FinalState:       p.FinalState,
		GlideinLifecycleID: p.ID,
	})
	if err != nil {
		return fmt.Errorf("marshal archive payload: %w", err)
	}
	task := &Task{
		ClientID: p.ClientID,
		Kind:     TaskKindArchiveGlideinLogs,
		Payload:  string(body),
	}
	if err := w.Store.CreateTask(ctx, task); err != nil {
		return fmt.Errorf("create archive task: %w", err)
	}
	p.ArchiveTaskID = task.ID
	if err := w.Store.UpdateGlideinLifecycle(ctx, p); err != nil {
		w.Logger.Warn().Err(err).Str("glidein_id", p.ID).
			Msg("watcher: archive task enqueued but lifecycle update failed")
	}
	w.Logger.Info().
		Str("glidein_id", p.ID).
		Str("archive_task_id", task.ID).
		Str("final_state", p.FinalState).
		Msg("watcher: enqueued archive_glidein_logs task")
	return nil
}

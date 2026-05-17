package factory

import (
	"context"
	"encoding/json"
	"time"

	"github.com/rs/zerolog"
)

// GlideinResultHook is wired by main.go as Factory.PostTaskHook. It
// listens for two task kinds:
//
//   - submit_glidein: on OK result, mints a glidein_lifecycle row so
//     the watcher can poll the site schedd and eventually enqueue
//     an archive_glidein_logs task.
//
//   - archive_glidein_logs: on OK result, marks the corresponding
//     lifecycle row archived. On failure, marks it failed with the
//     agent's error string so an operator can see what went wrong
//     without digging through task results.
//
// Other kinds are no-ops. The hook is deliberately small — most of
// the lifecycle machinery lives on the *Store; this is just the
// wiring that turns "agent posted back" into a state transition.
type GlideinResultHook struct {
	Store  *Store
	Logger zerolog.Logger
	// Now is injectable so tests can assert on timestamps without
	// chasing wall-clock drift.
	Now func() time.Time
}

// Handle is the function pointer assigned to Factory.PostTaskHook.
// Errors are logged, never returned: the agent's POST has already
// completed and we don't want hook flakes to surface to the wire.
func (h *GlideinResultHook) Handle(ctx context.Context, t *Task, ok bool, resultJSON []byte) {
	if h == nil || h.Store == nil || t == nil {
		return
	}
	now := time.Now().UTC
	if h.Now != nil {
		now = func() time.Time { return h.Now().UTC() }
	}

	switch t.Kind {
	case TaskKindSubmitGlidein:
		h.handleSubmitGlidein(ctx, t, ok, resultJSON, now)
	case TaskKindArchiveGlideinLogs:
		h.handleArchiveGlideinLogs(ctx, t, ok, resultJSON, now)
	}
}

// submitGlideinResultEnvelope mirrors the {ok,error,data} shape the
// agent posts. We unmarshal Data into submitGlideinResultData below.
type submitGlideinResultEnvelope struct {
	OK    bool                  `json:"ok"`
	Error string                `json:"error,omitempty"`
	Data  submitGlideinResultData `json:"data,omitempty"`
}

type submitGlideinResultData struct {
	Cluster       int    `json:"cluster"`
	Proc          int    `json:"proc"`
	ScheddAddress string `json:"schedd_address"`
	SubmitFile    string `json:"submit_file"`
	FinalState    string `json:"final_state"`
}

// submitGlideinPayloadView extracts the fields the hook needs from
// the original submit_glidein payload (which it joins back via the
// task's payload column). We use a private type so changes to the
// action's wire shape don't ripple into the hook; missing fields
// just become zero values.
type submitGlideinPayloadView struct {
	GroupID             string `json:"group_id"`
	GroupName           string `json:"group_name"`
	EntryID             string `json:"entry_id"`
	EntryName           string `json:"entry_name"`
	GlideinResourceName string `json:"glidein_resource_name"`
	SitePoolToken       string `json:"site_pool_token"`
	SitePoolTrustDomain string `json:"site_pool_trust_domain"`
	WorkingDir          string `json:"working_dir"`
}

func (h *GlideinResultHook) handleSubmitGlidein(ctx context.Context,
	t *Task, ok bool, resultJSON []byte, now func() time.Time,
) {
	if !ok {
		// We do nothing on failure: there is no glidein to track.
		// (An operator-visible record of the *task* failure already
		// exists in factory_tasks.)
		return
	}
	var env submitGlideinResultEnvelope
	if err := json.Unmarshal(resultJSON, &env); err != nil {
		h.Logger.Warn().Err(err).Str("task_id", t.ID).
			Msg("glidein hook: parse submit_glidein result failed")
		return
	}
	if env.Data.Cluster == 0 {
		h.Logger.Debug().Str("task_id", t.ID).
			Msg("glidein hook: submit_glidein OK without cluster id; skipping lifecycle")
		return
	}
	var payload submitGlideinPayloadView
	if err := json.Unmarshal([]byte(t.Payload), &payload); err != nil {
		h.Logger.Warn().Err(err).Str("task_id", t.ID).
			Msg("glidein hook: parse submit_glidein payload failed")
		return
	}
	// WorkingDir from payload is the canonical one when set; otherwise
	// derive from the SubmitFile in the result.
	wd := payload.WorkingDir
	if wd == "" && env.Data.SubmitFile != "" {
		wd = dirname(env.Data.SubmitFile)
	}

	// Envelope-encrypt the site pool token. The watcher needs to
	// decrypt at poll time; the KEK is the factory's master KEK,
	// shared with target credentials.
	var wrappedDEK, payloadCt []byte
	if k := h.Store.KEK(); k != nil && payload.SitePoolToken != "" {
		var err error
		wrappedDEK, payloadCt, err = k.WrapAndEncrypt([]byte(payload.SitePoolToken))
		if err != nil {
			h.Logger.Warn().Err(err).Str("task_id", t.ID).
				Msg("glidein hook: encrypt site pool token failed; lifecycle will need binding lookup to poll")
			wrappedDEK, payloadCt = nil, nil
		}
	}

	row := &GlideinLifecycle{
		SubmitTaskID:         t.ID,
		ClientID:             t.ClientID,
		GroupID:              payload.GroupID,
		GroupName:            payload.GroupName,
		EntryID:              payload.EntryID,
		EntryName:            payload.EntryName,
		ResourceName:         payload.GlideinResourceName,
		ClusterID:            env.Data.Cluster,
		ProcID:               env.Data.Proc,
		ScheddAddress:        env.Data.ScheddAddress,
		SitePoolTokenDEK:     wrappedDEK,
		SitePoolTokenPayload: payloadCt,
		SiteTrustDomain:      payload.SitePoolTrustDomain,
		WorkingDir:           wd,
		State:                GlideinStateRunning,
	}
	if err := h.Store.CreateGlideinLifecycle(ctx, row); err != nil {
		h.Logger.Warn().Err(err).Str("task_id", t.ID).
			Msg("glidein hook: create glidein lifecycle failed")
		return
	}
	h.Logger.Info().
		Str("glidein_id", row.ID).
		Str("resource", row.ResourceName).
		Int("cluster", row.ClusterID).
		Str("schedd", row.ScheddAddress).
		Msg("glidein lifecycle created")
}

// archiveResultEnvelope mirrors the agent's reply shape from
// action_archive_glidein_logs. We only need ArchiveID — the rest is
// for the UI / operator and stays in the task's result column.
type archiveResultEnvelope struct {
	OK    bool                  `json:"ok"`
	Error string                `json:"error,omitempty"`
	Data  archiveResultEnvData  `json:"data,omitempty"`
}
type archiveResultEnvData struct {
	ArchiveID string `json:"archive_id"`
}

func (h *GlideinResultHook) handleArchiveGlideinLogs(ctx context.Context,
	t *Task, ok bool, resultJSON []byte, now func() time.Time,
) {
	// Find the lifecycle row that scheduled this archive task. The
	// archive task carries it via its payload's glidein_lifecycle_id
	// field (set by the watcher when enqueuing).
	var payload struct {
		GlideinLifecycleID string `json:"glidein_lifecycle_id"`
	}
	if err := json.Unmarshal([]byte(t.Payload), &payload); err != nil ||
		payload.GlideinLifecycleID == "" {
		h.Logger.Debug().Str("task_id", t.ID).
			Msg("glidein hook: archive_glidein_logs payload missing glidein_lifecycle_id; not advancing any row")
		return
	}
	row, err := h.Store.GetGlideinLifecycle(ctx, payload.GlideinLifecycleID)
	if err != nil {
		h.Logger.Warn().Err(err).Str("glidein_id", payload.GlideinLifecycleID).
			Msg("glidein hook: lifecycle row gone before archive task finished")
		return
	}
	row.ArchiveTaskID = t.ID
	if ok {
		n := now()
		row.ArchivedAt = &n
		row.State = GlideinStateArchived
		row.Error = ""
	} else {
		var env archiveResultEnvelope
		_ = json.Unmarshal(resultJSON, &env)
		row.State = GlideinStateFailed
		row.Error = env.Error
	}
	if err := h.Store.UpdateGlideinLifecycle(ctx, row); err != nil {
		h.Logger.Warn().Err(err).Str("glidein_id", row.ID).
			Msg("glidein hook: update lifecycle after archive failed")
	}
}

// dirname is filepath.Dir without the import dependency (we only
// use it on agent-supplied strings, which are POSIX paths in
// practice). Keeps the hook leaf-package-friendly.
func dirname(p string) string {
	for i := len(p) - 1; i >= 0; i-- {
		if p[i] == '/' {
			return p[:i]
		}
	}
	return ""
}

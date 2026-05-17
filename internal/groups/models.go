// Package groups implements the GlideinWMS-frontend half of htgoose:
// the "groups" entity bundles a set of schedds (the pressure source)
// with a set of factories (the supply side), and the matcher pairs
// idle jobs against factory entry points to answer "where could this
// job land?".
package groups

import "time"

// Schedd-selection mode constants. The DB stores the literal string;
// validation on the API layer rejects anything else.
const (
	ScheddModeAll        = "all"
	ScheddModeManual     = "manual"
	ScheddModeExpression = "expression"
)

// Group is the top-level entity: a per-group schedd-selection mode
// against the configured target pool, the job-query expression that
// defines what jobs feed pressure, and a set of factories that can
// absorb that pressure.
type Group struct {
	ID            string    `json:"id"`
	Name          string    `json:"name"`
	Description   string    `json:"description"`
	JobConstraint string    `json:"job_constraint"`
	MatchExpr     string    `json:"match_expr"`
	Enabled       bool      `json:"enabled"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`

	// Schedd selection. Driven by the configured target pool's
	// collector at preview/discover time — there's no hand-curated
	// list of schedds anymore.
	ScheddMode       string   `json:"schedd_mode"`        // ScheddMode* const
	ScheddExpression string   `json:"schedd_expression"`  // classad expr for "expression" mode
	ScheddNames      []string `json:"schedd_names"`       // explicit names for "manual" mode

	// Resolved schedds for this discover/preview run. Populated by
	// Matcher; not persisted. Lets the UI show "what would actually
	// get queried" without re-running collector discovery.
	ResolvedSchedds []Schedd `json:"resolved_schedds,omitempty"`

	Factories []Factory `json:"factories,omitempty"`
}

// Schedd is a queryable HTCondor schedd. Either Address is set
// directly or we resolve it via Pool/COLLECTOR_HOST at query time.
type Schedd struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Address string `json:"address,omitempty"`
	Pool    string `json:"pool,omitempty"`
}

// FactoryKind selects which control-loop Dispatcher serves entries
// under this Factory. Mirrors the CHECK constraint on factories.kind
// (migrations/0017_factory_kind.sql) — keep the two in sync.
type FactoryKind string

const (
	// FactoryKindAgent: the control loop writes to factory_tasks and
	// a remote htgoose-agent picks up the task. The legacy default;
	// every pre-migration row resolves to this.
	FactoryKindAgent FactoryKind = "agent"

	// FactoryKindGlideinWMS: htgoose mints a SciToken, builds a
	// glideclient ad, and advertises it to a glideFactory.py daemon
	// at this Factory's Endpoint. The factory does the grid-submit.
	FactoryKindGlideinWMS FactoryKind = "glideinwms"
)

// Factory is a glidein factory we can request glideins from.
type Factory struct {
	ID          string         `json:"id"`
	Name        string         `json:"name"`
	Description string         `json:"description,omitempty"`
	Endpoint    string         `json:"endpoint,omitempty"`
	// Kind drives Dispatcher routing in the control loop. Empty
	// strings get coerced to FactoryKindAgent at persistence time
	// to keep the JSON API backward-compatible for callers that
	// don't know about the field yet.
	Kind    FactoryKind    `json:"kind,omitempty"`
	Entries []FactoryEntry `json:"entries,omitempty"`

	// CredentialCount is the number of glidein_credentials rows
	// attached to this factory. Populated by the list/get queries
	// so the UI can flag "no credentials configured" without an
	// extra round-trip per row. -1 means "not computed".
	CredentialCount int `json:"credential_count"`
}

// FactoryEntry is one resource specification at a factory.
type FactoryEntry struct {
	ID           string `json:"id"`
	FactoryID    string `json:"factory_id"`
	Name         string `json:"name"`
	Site         string `json:"site,omitempty"`
	CPUs         int    `json:"cpus"`
	MemoryMB     int    `json:"memory_mb"`
	DiskMB       int    `json:"disk_mb"`
	Arch         string `json:"arch"`
	OpSys        string `json:"opsys"`
	ExtraClassAd string `json:"extra_classad,omitempty"`
	Enabled      bool   `json:"enabled"`
}

// JobSummary is the per-job projection we expose. Full ad is hidden;
// we keep only what the UI needs to plot.
type JobSummary struct {
	ClusterID    int    `json:"cluster_id"`
	ProcID       int    `json:"proc_id"`
	Schedd       string `json:"schedd"`
	Owner        string `json:"owner,omitempty"`
	RequestCPUs  int    `json:"request_cpus"`
	RequestMem   int    `json:"request_memory"`
	RequestDisk  int    `json:"request_disk"`
	JobStatus    int    `json:"job_status"`
	Requirements string `json:"requirements,omitempty"`
}

// EntryMatch summarises the count of jobs that could land on a single
// factory entry (after Requirements + resource fit).
type EntryMatch struct {
	FactoryID   string `json:"factory_id"`
	FactoryName string `json:"factory_name"`
	EntryID     string `json:"entry_id"`
	EntryName   string `json:"entry_name"`
	Site        string `json:"site,omitempty"`
	CPUs        int    `json:"cpus"`
	MemoryMB    int    `json:"memory_mb"`
	Matches     int    `json:"matches"`
}

// PressureReport is what the frontend MVP returns to the UI: total
// idle pressure per group + per-entry match counts so it can chart
// supply vs demand.
type PressureReport struct {
	GroupID         string       `json:"group_id"`
	GroupName       string       `json:"group_name"`
	GeneratedAt     time.Time    `json:"generated_at"`
	JobsTotal       int          `json:"jobs_total"`
	JobsByCPUs      map[int]int  `json:"jobs_by_cpus"`
	JobsByMemoryGB  map[int]int  `json:"jobs_by_memory_gb"`
	Jobs            []JobSummary `json:"jobs"`
	Entries         []EntryMatch `json:"entries"`
	UnmatchedJobs   int          `json:"unmatched_jobs"`
	ScheddErrors    []string     `json:"schedd_errors,omitempty"`
	// ResolvedSchedds is the list the matcher actually queried this
	// run — handy for the UI to render "which schedds got hit" and
	// for tests asserting collector discovery worked.
	ResolvedSchedds []Schedd `json:"resolved_schedds,omitempty"`
}

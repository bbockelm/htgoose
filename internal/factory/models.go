// Package factory implements htgoose's pyglidein-shaped factory: a
// set of remote-batch-system "targets" each driven by a long-lived
// agent that calls back into the factory. Agents are reached either by
// htgoose dialing the target's login host via SSH (`mode=ssh`) or by
// the operator hand-launching the agent on a login node, which then
// completes a device-code activation against the factory (`mode=manual`).
//
// The factory tracks each running agent in factory_remote_clients,
// holds per-target SSH credentials encrypted at rest in
// factory_target_credentials (KEK in a separate file, per-credential
// DEK persisted alongside the ciphertext), and exposes REST endpoints
// for both operator surfaces (the Next.JS UI) and the agents
// themselves (heartbeat, device-code activation).
package factory

import "time"

// TargetMode discriminates how the factory reaches a target.
const (
	TargetModeSSH    = "ssh"
	TargetModeManual = "manual"
)

// CredentialKind identifies one of the credential payloads we store
// per target. See migration 0002 for the schema.
const (
	CredKindPrivateKey     = "private_key"
	CredKindKeyPassphrase  = "private_key_passphrase"
	CredKindPassword       = "password"
)

// ClientStatus values written into factory_remote_clients.status.
const (
	ClientStatusPending = "pending"
	ClientStatusOnline  = "online"
	ClientStatusOffline = "offline"
	ClientStatusError   = "error"
)

// DeviceCodeStatus values written into factory_device_codes.status.
const (
	DeviceStatusPending  = "pending"
	DeviceStatusApproved = "approved"
	DeviceStatusDenied   = "denied"
	DeviceStatusConsumed = "consumed"
)

// Target is one batch-system endpoint the factory can dispatch glideins to.
type Target struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Mode        string    `json:"mode"`
	Enabled     bool      `json:"enabled"`
	CreatorID   *string   `json:"creator_id,omitempty"`
	// CreatorName is filled in by the API layer (joined from users) for
	// display in the web UI. Not persisted on Target itself.
	CreatorName string    `json:"creator_name,omitempty"`

	SSHHost string `json:"ssh_host,omitempty"`
	SSHPort int    `json:"ssh_port,omitempty"`
	SSHUser string `json:"ssh_user,omitempty"`

	// ProxyJump is an OpenSSH-style ProxyJump spec: comma-separated
	// [user@]host[:port] hops the factory should tunnel through to
	// reach SSHHost. Empty means dial directly. Same auth methods
	// (agent, stored key/password, keyboard-interactive) are offered
	// at every hop.
	ProxyJump string `json:"proxy_jump,omitempty"`

	// BatchConfig is opaque JSON forwarded to the remote agent.
	BatchConfig string `json:"batch_config"`

	// LastProbeReport is the most recent JSON report the remote
	// agent's probe run posted. Empty {} when no agent has connected
	// yet.
	LastProbeReport string     `json:"last_probe_report"`
	LastProbeAt     *time.Time `json:"last_probe_at,omitempty"`

	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// TargetCredential is the encrypted credential stored for a target.
// The plaintext is never persisted; payload+wrappedDEK live in the DB.
type TargetCredential struct {
	ID         string
	TargetID   string
	Kind       string
	WrappedDEK []byte
	Payload    []byte
	CreatedAt  time.Time
}

// RemoteClient is one running instance of the remote agent.
type RemoteClient struct {
	ID            string    `json:"id"`
	TargetID      *string   `json:"target_id,omitempty"`
	TargetName    string    `json:"target_name,omitempty"`
	Name          string    `json:"name"`
	Mode          string    `json:"mode"`
	Status        string    `json:"status"`
	LastSeen      *time.Time `json:"last_seen,omitempty"`
	RemoteUser    string    `json:"remote_user"`
	RemoteHost    string    `json:"remote_host"`
	RemoteOS      string    `json:"remote_os"`
	RemoteArch    string    `json:"remote_arch"`
	AgentVersion  string    `json:"agent_version"`
	AgentChecksum string    `json:"agent_checksum"`
	StatusDetail  string    `json:"status_detail"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// BatchSystem values stored in factory_target_shapes.batch_system.
// An empty value means "not yet chosen" (e.g. the operator hasn't
// reviewed the probe report yet).
const (
	BatchSystemSLURM    = "slurm"
	BatchSystemHTCondor = "htcondor"
	BatchSystemPBS      = "pbs"
	BatchSystemLSF      = "lsf"
	BatchSystemSGE      = "sge"
)

// TargetShape is one set of resource + submit knobs the operator
// configures on a target. A target can have N shapes. The fields are
// the schema the factory hands to the remote agent when it asks it
// to submit a glidein.
type TargetShape struct {
	ID          string `json:"id"`
	TargetID    string `json:"target_id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Enabled     bool   `json:"enabled"`

	BatchSystem     string `json:"batch_system,omitempty"`
	SubmitCommand   string `json:"submit_command,omitempty"`
	Queue           string `json:"queue,omitempty"`
	Account         string `json:"account,omitempty"`
	CPUs            int    `json:"cpus"`
	MemoryMB        int    `json:"memory_mb"`
	DiskMB          int    `json:"disk_mb"`
	GPUs            int    `json:"gpus"`
	WholeNode       bool   `json:"whole_node"`
	WalltimeSeconds int    `json:"walltime_seconds"`
	Executable      string `json:"executable,omitempty"`
	WorkingDir      string `json:"working_dir,omitempty"`

	// Env / SubmitArgs / Extra are opaque JSON the operator edits
	// directly; the factory forwards them to the agent at submit time.
	Env         string `json:"env"`         // JSON object
	SubmitArgs  string `json:"submit_args"` // JSON array
	Extra       string `json:"extra"`       // JSON object

	ConcurrentJobs int `json:"concurrent_jobs"`

	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// TaskKind values for factory_tasks.kind.
const (
	TaskKindSubmitTest        = "submit_test"
	TaskKindSubmitGlidein       = "submit_glidein"
	TaskKindArchiveGlideinLogs  = "archive_glidein_logs"
	TaskKindRunProbe          = "run_probe"
)

// TaskStatus values for factory_tasks.status.
const (
	TaskStatusPending = "pending"
	TaskStatusClaimed = "claimed"
	TaskStatusDone    = "done"
	TaskStatusFailed  = "failed"
)

// Task is one piece of work the factory has queued for an agent. The
// agent pulls — one at a time — and POSTs the result back.
type Task struct {
	ID         string     `json:"id"`
	ClientID   string     `json:"client_id"`
	Kind       string     `json:"kind"`
	Payload    string     `json:"payload"`  // opaque JSON, schema per-kind
	Status     string     `json:"status"`
	Result     string     `json:"result"`   // opaque JSON, schema per-kind
	Error      string     `json:"error,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
	ClaimedAt  *time.Time `json:"claimed_at,omitempty"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`
}

// DeviceCode is a one-shot activation token. The factory hands back
// (device_code, user_code) to the agent; the agent polls /activate
// with the device_code; the operator approves user_code in the UI.
type DeviceCode struct {
	DeviceCode string    `json:"device_code"`
	UserCode   string    `json:"user_code"`
	ClientID   string    `json:"client_id"`
	Status     string    `json:"status"`
	ApprovedBy *string   `json:"approved_by,omitempty"`
	TargetID   *string   `json:"target_id,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
	ExpiresAt  time.Time `json:"expires_at"`
}

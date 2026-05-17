// archive_glidein_logs action.
//
// Once a glidein has finished, the agent gathers its log artifacts
// (output/error/event log from HTCondor, plus any glidein-side
// MasterLog/StarterLog under the working dir), tars + gzips them,
// and POSTs the bundle to the factory's archive endpoint. The
// factory encrypts + stores; the agent never persists the
// plaintext beyond the moment it streamed it across the wire.
//
// Why a separate action from submit_glidein:
//
//   - submit_glidein returns when the job is Running (so the
//     dispatcher unblocks quickly). Waiting for terminal state +
//     uploading logs is a separate, longer-running concern; we
//     don't want one slow upload to keep the dispatcher in
//     "pending" for the whole glidein lifetime.
//
//   - The factory enqueues archive_glidein_logs after it sees the
//     glidein finish (or the agent can self-enqueue once it notices
//     the glidein has terminated — both shapes work).
package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/bbockelm/htgoose/internal/factory/archive"
)

// archiveGlideinLogsPayload is the JSON the factory schedules. The
// fields are intentionally just the attribution and the location
// of the logs on the agent's filesystem — no cryptographic
// material; the factory holds the logs KEK.
type archiveGlideinLogsPayload struct {
	// WorkingDir is the directory the glidein's logs live in. The
	// agent pre-creates this when staging submit_glidein artifacts
	// and condor writes Cluster.Process.{log,out,err} into it.
	WorkingDir string `json:"working_dir"`

	// Attribution. Mirrors archive.Metadata field for field.
	GroupID      string `json:"group_id"`
	GroupName    string `json:"group_name"`
	EntryID      string `json:"entry_id"`
	EntryName    string `json:"entry_name"`
	ResourceName string `json:"resource_name"`
	ClusterID    int    `json:"cluster_id"`
	ProcID       int    `json:"proc_id"`
	FinalState   string `json:"final_state"`

	// Suffixes to include. Empty falls back to
	// archive.DefaultLogSuffixes — the operator can override e.g. to
	// scrape extra log shapes for a special site.
	Suffixes []string `json:"suffixes,omitempty"`

	// FactoryURL + APIKey override the agent's heartbeat-time
	// defaults. Empty means "use the agent's already-configured
	// values" — the typical case; the override exists for tests.
	FactoryURL string `json:"factory_url,omitempty"`
	APIKey     string `json:"api_key,omitempty"`
}

// archiveGlideinLogsResult is what we return in Task.result. Mostly
// for the operator UI: it lets a human see what got bundled and
// how big the upload was, without having to download the blob.
type archiveGlideinLogsResult struct {
	ArchiveID  string   `json:"archive_id"`
	Files      []string `json:"files"`
	TarballBytes int64  `json:"tarball_bytes"`
}

func init() { registerAction("archive_glidein_logs", actionArchiveGlideinLogs) }

// archiveAgentDefaults exposes the factory base URL + bearer key
// the heartbeat loop registered itself with. Filled in by the
// agent at startup so any action can reach back without re-reading
// the activation file.
type archiveAgentDefaults struct {
	FactoryURL string
	APIKey     string
	HTTPClient *http.Client
}

var archiveDefaults archiveAgentDefaults

// SetArchiveDefaults is called by the agent's main loop after
// activation so the archive action knows where to POST. Public so
// the agent package — same package, in fact — can set it, and so
// tests can override.
func SetArchiveDefaults(factoryURL, apiKey string, c *http.Client) {
	archiveDefaults.FactoryURL = factoryURL
	archiveDefaults.APIKey = apiKey
	archiveDefaults.HTTPClient = c
}

func actionArchiveGlideinLogs(ctx context.Context, raw ActionPayload) ActionResult {
	var p archiveGlideinLogsPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return ActionResult{OK: false, Error: "invalid payload: " + err.Error()}
	}
	if p.WorkingDir == "" {
		return ActionResult{OK: false, Error: "working_dir required"}
	}

	factoryURL := p.FactoryURL
	if factoryURL == "" {
		factoryURL = archiveDefaults.FactoryURL
	}
	apiKey := p.APIKey
	if apiKey == "" {
		apiKey = archiveDefaults.APIKey
	}
	if factoryURL == "" || apiKey == "" {
		return ActionResult{OK: false,
			Error: "archive_glidein_logs: factory URL / api key not configured"}
	}
	client := archiveDefaults.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Minute}
	}

	suffixes := p.Suffixes
	if len(suffixes) == 0 {
		suffixes = archive.DefaultLogSuffixes
	}

	// Pack into an in-memory buffer. Glidein logs are MB-scale; doing
	// this on-disk would require yet another scratch path and we'd
	// have to clean it up. A 256 MiB-ish ceiling on the factory side
	// caps abuse.
	var buf bytes.Buffer
	tarBytes, picked, err := archive.PackLogDir(p.WorkingDir, suffixes, &buf)
	if err != nil {
		return ActionResult{OK: false,
			Error: "pack logs: " + err.Error()}
	}

	meta := archive.Metadata{
		GroupID:      p.GroupID,
		GroupName:    p.GroupName,
		EntryID:      p.EntryID,
		EntryName:    p.EntryName,
		ResourceName: p.ResourceName,
		ClusterID:    p.ClusterID,
		ProcID:       p.ProcID,
		FinalState:   p.FinalState,
	}
	metaJSON, err := json.Marshal(meta)
	if err != nil {
		return ActionResult{OK: false,
			Error: "marshal metadata: " + err.Error()}
	}

	url := factoryURL + "/api/v1/factory/archive/glidein-logs"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url,
		bytes.NewReader(buf.Bytes()))
	if err != nil {
		return ActionResult{OK: false, Error: "new request: " + err.Error()}
	}
	req.Header.Set("Authorization", "Bearer "+apiKey)
	req.Header.Set("Content-Type", "application/gzip")
	req.Header.Set("X-Htgoose-Archive-Metadata", string(metaJSON))

	resp, err := client.Do(req)
	if err != nil {
		return ActionResult{OK: false, Error: "POST: " + err.Error()}
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return ActionResult{OK: false,
			Error: fmt.Sprintf("factory returned %d: %s",
				resp.StatusCode, string(body))}
	}
	var got archive.Archive
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		return ActionResult{OK: false,
			Error: "decode response: " + err.Error()}
	}
	return ActionResult{OK: true, Data: archiveGlideinLogsResult{
		ArchiveID:    got.ID,
		Files:        picked,
		TarballBytes: tarBytes,
	}}
}

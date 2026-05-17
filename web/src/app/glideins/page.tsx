"use client";

import useSWR from "swr";
import type React from "react";
import { useEffect, useMemo, useState } from "react";

// fetcher throws on non-2xx so SWR populates its `error` slot
// instead of stuffing the server's `{error: "..."}` body into
// `data` where the table would later try to iterate it.
const fetcher = async (url: string) => {
  const r = await fetch(url);
  if (!r.ok) {
    let detail = "";
    try {
      const body = await r.json();
      detail = body?.error ? `: ${body.error}` : "";
    } catch {
      /* not JSON; ignore */
    }
    throw new Error(`HTTP ${r.status}${detail}`);
  }
  return r.json();
};

type Glidein = {
  id: string;
  submit_task_id: string;
  client_id: string;
  group_id: string;
  group_name: string;
  entry_id: string;
  entry_name: string;
  resource_name: string;
  cluster_id: number;
  proc_id: number;
  schedd_address: string;
  site_trust_domain?: string;
  working_dir: string;
  state: string;
  final_state?: string;
  last_polled_at?: string | null;
  finished_at?: string | null;
  archive_task_id?: string;
  archived_at?: string | null;
  error?: string;
  created_at: string;
  updated_at: string;
};

// Order matches the lifecycle state machine: rows in this order are
// roughly "freshest first" left-to-right in the filter pill row.
const STATES = [
  "running",
  "completed",
  "held",
  "removed",
  "archived",
  "failed",
  "abandoned",
] as const;
type State = (typeof STATES)[number] | "";

const STATE_COLOR: Record<string, { bg: string; fg: string }> = {
  running:   { bg: "rgba(118,214,255,0.18)", fg: "#0a5577" },
  completed: { bg: "rgba(245,196,55,0.18)",  fg: "#856404" },
  held:      { bg: "rgba(245,196,55,0.30)",  fg: "#7a5400" },
  removed:   { bg: "rgba(160,160,160,0.22)", fg: "#555"    },
  archived:  { bg: "rgba(63,178,127,0.22)",  fg: "#1a7549" },
  failed:    { bg: "rgba(220,53,69,0.18)",   fg: "#a00"    },
  abandoned: { bg: "rgba(160,82,160,0.18)",  fg: "#693069" },
};

// FilterMode is which scope the URL uses. We expose state, group,
// and entry; the backend rejects setting two at once.
type FilterMode = "all" | "state" | "group" | "entry";

export default function Glideins() {
  const [mode, setMode] = useState<FilterMode>("all");
  const [stateVal, setStateVal] = useState<State>("running");
  const [filterVal, setFilterVal] = useState("");
  const [selected, setSelected] = useState<Glidein | null>(null);

  const url = useMemo(() => {
    const base = "/api/v1/factory/glideins";
    switch (mode) {
      case "state":
        return stateVal ? `${base}?state=${encodeURIComponent(stateVal)}` : base;
      case "group":
        return filterVal.trim()
          ? `${base}?group_id=${encodeURIComponent(filterVal.trim())}`
          : null;
      case "entry":
        return filterVal.trim()
          ? `${base}?entry_id=${encodeURIComponent(filterVal.trim())}`
          : null;
      default:
        return base;
    }
  }, [mode, stateVal, filterVal]);

  // Live refresh: 5s while any running glideins could change, but back
  // off to 30s when the list is full of terminal rows (cheap; spares
  // the schedds the watcher polls under the hood). We don't have a
  // single signal for "are there active rows" pre-fetch, so just go
  // with 5s when state=running or no state filter, 30s otherwise.
  const refresh = mode === "state" && stateVal && stateVal !== "running" ? 30000 : 5000;
  const { data, isLoading, error } = useSWR<Glidein[]>(url, fetcher, {
    refreshInterval: refresh,
  });
  // Defensive coerce: the server occasionally returns null (no rows)
  // and a future bug elsewhere could hand us a non-array body.
  // Treating glideins as an empty array in those cases keeps the
  // render from blowing up on a non-iterable below.
  const glideins: Glidein[] = Array.isArray(data) ? data : [];

  // Counters by state for the filter pills. Cheap because glideins is
  // already in memory and capped at 100 by the API default.
  const counts: Record<string, number> = useMemo(() => {
    const m: Record<string, number> = {};
    for (const p of glideins) m[p.state] = (m[p.state] || 0) + 1;
    return m;
  }, [glideins]);

  const [submitFormOpen, setSubmitFormOpen] = useState(false);

  return (
    <>
      <section className="card">
        <div style={{ display: "flex", justifyContent: "space-between", gap: "1rem", alignItems: "center" }}>
          <h2 style={{ margin: 0 }}>Glideins</h2>
          <button
            className="primary"
            onClick={() => setSubmitFormOpen((v) => !v)}
            title="Submit a glidein to a target on behalf of a group"
          >
            {submitFormOpen ? "Close form" : "Submit glidein"}
          </button>
        </div>
        <p style={{ opacity: 0.8 }}>
          Glideins submitted through htgoose, with current state. Logs
          land in <a href="/archives/">Archives</a> when they finish.
        </p>

        <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap", alignItems: "center" }}>
          <FilterPill label="all" active={mode === "all"}
            onClick={() => { setMode("all"); setFilterVal(""); }} />
          {STATES.map((s) => (
            <FilterPill
              key={s}
              label={`${s}${counts[s] ? ` (${counts[s]})` : ""}`}
              active={mode === "state" && stateVal === s}
              color={STATE_COLOR[s]}
              onClick={() => { setMode("state"); setStateVal(s); setFilterVal(""); }}
            />
          ))}
          <span style={{ opacity: 0.5 }}>|</span>
          <FilterPill label="by group" active={mode === "group"}
            onClick={() => setMode("group")} />
          <FilterPill label="by entry" active={mode === "entry"}
            onClick={() => setMode("entry")} />
        </div>

        {(mode === "group" || mode === "entry") && (
          <label style={{ display: "block", marginTop: "0.5rem", maxWidth: "30rem" }}>
            {mode === "group" ? "Group ID" : "Entry ID"}
            <input
              type="text"
              value={filterVal}
              onChange={(e) => setFilterVal(e.target.value)}
              placeholder={mode === "group" ? "e.g. uw-cms" : "e.g. CHTC-OSG"}
            />
          </label>
        )}
      </section>

      {submitFormOpen && <SubmitGlideinForm onClose={() => setSubmitFormOpen(false)} />}

      <section className="card">
        <h3 style={{ marginTop: 0 }}>
          {glideins.length} glidein{glideins.length === 1 ? "" : "s"}{" "}
          <span style={{ opacity: 0.55, fontSize: "0.85rem", fontWeight: "normal" }}>
            (auto-refresh every {refresh / 1000}s)
          </span>
        </h3>
        {isLoading && <p>Loading…</p>}
        {error && <p style={{ color: "var(--err, #c00)" }}>{String(error)}</p>}
        {!url && (
          <p style={{ opacity: 0.7 }}>
            Enter a {mode === "group" ? "group" : "entry"} ID above to load glideins.
          </p>
        )}
        {url && !isLoading && glideins.length === 0 && (
          <p style={{ opacity: 0.7 }}>No glideins match the current filter.</p>
        )}
        {glideins.length > 0 && (
          <table>
            <thead>
              <tr>
                <th>state</th>
                <th>resource</th>
                <th>group / entry</th>
                <th>cluster</th>
                <th>created</th>
                <th>last polled</th>
                <th>archive</th>
              </tr>
            </thead>
            <tbody>
              {glideins.map((p) => (
                <tr
                  key={p.id}
                  onClick={() => setSelected(p)}
                  style={{ cursor: "pointer", background: selected?.id === p.id ? "rgba(0,0,0,0.04)" : undefined }}
                >
                  <td><StateBadge state={p.state} /></td>
                  <td style={{ fontFamily: "monospace", fontSize: "0.85rem" }}>
                    {p.resource_name}
                  </td>
                  <td>
                    {p.group_name || <span style={{ opacity: 0.5 }}>—</span>}{" "}
                    <span style={{ opacity: 0.5 }}>/</span>{" "}
                    {p.entry_name || <span style={{ opacity: 0.5 }}>—</span>}
                  </td>
                  <td style={{ fontFamily: "monospace" }}>
                    {p.cluster_id}.{p.proc_id}
                  </td>
                  <td>{formatRel(p.created_at)}</td>
                  <td>{p.last_polled_at ? formatRel(p.last_polled_at) : "—"}</td>
                  <td>
                    {p.archive_task_id ? (
                      <a
                        href={`/archives/?id=${p.archive_task_id}`}
                        onClick={(e) => e.stopPropagation()}
                      >
                        download
                      </a>
                    ) : (
                      <span style={{ opacity: 0.4 }}>—</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>

      {selected && <GlideinDetail glidein={selected} onClose={() => setSelected(null)} />}
    </>
  );
}

function FilterPill({
  label,
  active,
  color,
  onClick,
}: {
  label: string;
  active: boolean;
  color?: { bg: string; fg: string };
  onClick: () => void;
}) {
  const bg = active && color ? color.bg : active ? "rgba(0,0,0,0.06)" : "transparent";
  const fg = active && color ? color.fg : undefined;
  return (
    <button
      onClick={onClick}
      style={{
        padding: "0.2rem 0.6rem",
        borderRadius: 999,
        border: active ? "1px solid currentColor" : "1px solid var(--border, #ccc)",
        background: bg,
        color: fg,
        cursor: "pointer",
        fontSize: "0.85rem",
      }}
    >
      {label}
    </button>
  );
}

function StateBadge({ state }: { state: string }) {
  const c = STATE_COLOR[state] || { bg: "rgba(0,0,0,0.06)", fg: "#444" };
  return (
    <span
      style={{
        display: "inline-block",
        padding: "0.1rem 0.5rem",
        borderRadius: 999,
        fontSize: "0.75rem",
        background: c.bg,
        color: c.fg,
        fontFamily: "monospace",
      }}
    >
      {state}
    </span>
  );
}

function GlideinDetail({ glidein, onClose }: { glidein: Glidein; onClose: () => void }) {
  // Re-fetch the row so the side panel reflects the latest state
  // (in case the watcher just advanced it).
  const { data } = useSWR<Glidein>(
    `/api/v1/factory/glideins/${glidein.id}`,
    fetcher,
    { refreshInterval: 5000, fallbackData: glidein },
  );
  const p = data || glidein;
  return (
    <section className="card">
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
        <h3 style={{ margin: 0 }}>
          Glidein{" "}
          <code style={{ fontSize: "0.9rem", fontFamily: "monospace" }}>
            {p.resource_name}
          </code>{" "}
          <StateBadge state={p.state} />
        </h3>
        <button onClick={onClose} style={{ background: "none", border: "none", cursor: "pointer" }}>
          close
        </button>
      </div>
      <dl style={{ display: "grid", gridTemplateColumns: "max-content 1fr", gap: "0.15rem 0.75rem", fontSize: "0.85rem", marginTop: "0.5rem" }}>
        <dt style={{ opacity: 0.65 }}>group</dt>
        <dd style={{ margin: 0 }}>{p.group_name} <span style={{ opacity: 0.4 }}>({p.group_id})</span></dd>
        <dt style={{ opacity: 0.65 }}>entry</dt>
        <dd style={{ margin: 0 }}>{p.entry_name} <span style={{ opacity: 0.4 }}>({p.entry_id})</span></dd>
        <dt style={{ opacity: 0.65 }}>cluster</dt>
        <dd style={{ margin: 0, fontFamily: "monospace" }}>{p.cluster_id}.{p.proc_id}</dd>
        <dt style={{ opacity: 0.65 }}>schedd</dt>
        <dd style={{ margin: 0, fontFamily: "monospace", wordBreak: "break-all" }}>{p.schedd_address}</dd>
        {p.site_trust_domain && (
          <>
            <dt style={{ opacity: 0.65 }}>trust domain</dt>
            <dd style={{ margin: 0 }}>{p.site_trust_domain}</dd>
          </>
        )}
        <dt style={{ opacity: 0.65 }}>working dir</dt>
        <dd style={{ margin: 0, fontFamily: "monospace", wordBreak: "break-all" }}>{p.working_dir}</dd>
        {p.final_state && (
          <>
            <dt style={{ opacity: 0.65 }}>final state</dt>
            <dd style={{ margin: 0 }}><code>{p.final_state}</code></dd>
          </>
        )}
        <dt style={{ opacity: 0.65 }}>created</dt>
        <dd style={{ margin: 0 }}>{formatDate(p.created_at)} ({formatRel(p.created_at)})</dd>
        {p.last_polled_at && (
          <>
            <dt style={{ opacity: 0.65 }}>last polled</dt>
            <dd style={{ margin: 0 }}>{formatDate(p.last_polled_at)} ({formatRel(p.last_polled_at)})</dd>
          </>
        )}
        {p.finished_at && (
          <>
            <dt style={{ opacity: 0.65 }}>finished</dt>
            <dd style={{ margin: 0 }}>{formatDate(p.finished_at)} ({formatRel(p.finished_at)})</dd>
          </>
        )}
        {p.archived_at && (
          <>
            <dt style={{ opacity: 0.65 }}>archived</dt>
            <dd style={{ margin: 0 }}>{formatDate(p.archived_at)}</dd>
          </>
        )}
        {p.error && (
          <>
            <dt style={{ opacity: 0.65, color: "#a00" }}>error</dt>
            <dd style={{ margin: 0, color: "#a00" }}>{p.error}</dd>
          </>
        )}
        <dt style={{ opacity: 0.65 }}>submit task</dt>
        <dd style={{ margin: 0 }}>
          <a href={`/api/v1/factory/tasks/${p.submit_task_id}`} target="_blank" rel="noreferrer">
            <code>{p.submit_task_id.slice(0, 8)}…</code>
          </a>
        </dd>
        {p.archive_task_id && (
          <>
            <dt style={{ opacity: 0.65 }}>archive task</dt>
            <dd style={{ margin: 0 }}>
              <a href={`/api/v1/factory/tasks/${p.archive_task_id}`} target="_blank" rel="noreferrer">
                <code>{p.archive_task_id.slice(0, 8)}…</code>
              </a>
            </dd>
          </>
        )}
      </dl>
    </section>
  );
}

// formatRel approximates "5m ago" / "2h ago" so the table can show
// elapsed time without forcing the operator to do mental math
// against the wall clock.
// shapeReasons returns the operator-actionable strings describing
// why a given shape can't currently be submitted as a glidein.
// Empty when the shape is fine. Used twice in the form: once to
// decide whether to disable the <option>, once to render a clear
// list under the dropdown. Keeping them in sync via this one
// function means the diagnostic text and the disabling logic
// can't drift.
function shapeReasons(s: {
  enabled: boolean;
  batch_system: string;
}): React.ReactNode[] {
  const out: React.ReactNode[] = [];
  if (!s.enabled) {
    out.push(
      <>
        not enabled — open the Targets page and toggle the shape on
      </>,
    );
  }
  // submit_glidein currently supports htcondor and slurm — the
  // two batch systems with end-to-end glidein actions in the
  // agent. Other values are gated on the server with the same
  // message.
  if (s.batch_system !== "htcondor" && s.batch_system !== "slurm") {
    out.push(
      <>
        batch_system is{" "}
        <code>{s.batch_system || "(unset)"}</code>; glidein submission
        supports only <code>htcondor</code> and <code>slurm</code>
      </>,
    );
  }
  return out;
}

function formatRel(s: string) {
  if (!s) return "";
  const t = new Date(s).getTime();
  if (isNaN(t)) return s;
  const diffMs = Date.now() - t;
  const sec = Math.floor(diffMs / 1000);
  if (sec < 60) return `${sec}s ago`;
  const min = Math.floor(sec / 60);
  if (min < 60) return `${min}m ago`;
  const h = Math.floor(min / 60);
  if (h < 48) return `${h}h ago`;
  const d = Math.floor(h / 24);
  return `${d}d ago`;
}

function formatDate(s: string) {
  if (!s) return "";
  const d = new Date(s);
  if (isNaN(d.getTime())) return s;
  return d.toISOString().replace("T", " ").slice(0, 19) + "Z";
}

// -------------------------------------------------------------------
// SubmitGlideinForm: the ad-hoc "fire one glidein right now" form.
// Picks a (target, shape, group) and collects the credentials the
// backend doesn't persist yet (site-pool token, user-pool collector
// + token + trust domain, tarball + sha). The credential bits and
// the tarball default are saved to localStorage so the operator
// only fills them once per browser; the per-submit selects (target,
// shape, group) start fresh each open since those are the choices
// that vary.
//
// The form is intentionally not modal — it sits inline above the
// glideins table so the operator submits, watches it land in the
// table within ~30s (one auto-refresh + agent claim + run), and
// adjusts the next attempt without losing context.
// -------------------------------------------------------------------

type TargetRow = {
  id: string;
  name: string;
  mode: string;
  enabled: boolean;
};
type ShapeRow = {
  id: string;
  target_id: string;
  name: string;
  batch_system: string;
  enabled: boolean;
  cpus: number;
  memory_mb: number;
};
type GroupRow = { id: string; name: string };

const SUBMIT_LS_KEY = "htgoose:submit-glidein:v1";

type Persisted = {
  site_pool_trust_domain: string;
  site_pool_token: string;
  user_pool_collector: string;
  user_pool_trust_domain: string;
  user_pool_token: string;
  condor_tarball: string;
  condor_tarball_sha256: string;
};

const emptyPersisted: Persisted = {
  site_pool_trust_domain: "",
  site_pool_token: "",
  user_pool_collector: "",
  user_pool_trust_domain: "",
  user_pool_token: "",
  condor_tarball: "",
  condor_tarball_sha256: "",
};

function SubmitGlideinForm({ onClose }: { onClose: () => void }) {
  const { data: targetsResp } = useSWR<{ targets: TargetRow[] } | TargetRow[]>(
    "/api/v1/factory/targets",
    fetcher,
  );
  // The targets endpoint returns {targets: [...]}; defend against a
  // future shape change by accepting either form.
  const targets: TargetRow[] = Array.isArray(targetsResp)
    ? targetsResp
    : Array.isArray((targetsResp as { targets?: TargetRow[] })?.targets)
      ? (targetsResp as { targets: TargetRow[] }).targets
      : [];

  const { data: groupsResp } = useSWR<{ groups: GroupRow[] } | GroupRow[]>(
    "/api/v1/groups",
    fetcher,
  );
  const groups: GroupRow[] = Array.isArray(groupsResp)
    ? groupsResp
    : Array.isArray((groupsResp as { groups?: GroupRow[] })?.groups)
      ? (groupsResp as { groups: GroupRow[] }).groups
      : [];

  const [targetID, setTargetID] = useState<string>("");
  const [shapeID, setShapeID] = useState<string>("");
  const [groupID, setGroupID] = useState<string>("");
  const [resourceName, setResourceName] = useState<string>("");

  // listShapes returns `{shapes: [...]}` — accept either form so
  // a future shape change doesn't crash the page. Then defensive-
  // coerce: a non-array body must not propagate into .filter().
  const { data: shapesResp } = useSWR<
    { shapes: ShapeRow[] } | ShapeRow[]
  >(
    targetID ? `/api/v1/factory/targets/${targetID}/shapes` : null,
    fetcher,
  );
  const shapesArr: ShapeRow[] = Array.isArray(shapesResp)
    ? shapesResp
    : Array.isArray((shapesResp as { shapes?: ShapeRow[] })?.shapes)
      ? (shapesResp as { shapes: ShapeRow[] }).shapes
      : [];
  // Show every shape; the dropdown disables non-htcondor and
  // disabled-by-operator shapes and explains why. The previous
  // filter ("enabled && batch_system==htcondor") silently hid
  // freshly-created shapes — TargetShape.Enabled defaults to
  // false, so the operator could create a shape, see it on the
  // target page, then have it vanish here without explanation.
  // The server still validates batch_system at submit time.
  const shapesSorted = shapesArr.slice().sort((a, b) => {
    const aOK = a.enabled && a.batch_system === "htcondor";
    const bOK = b.enabled && b.batch_system === "htcondor";
    if (aOK !== bOK) return aOK ? -1 : 1;
    return a.name.localeCompare(b.name);
  });

  // Auto-fill the tarball + sha from the daemon's configured
  // HTGOOSE_FACTORY_CONDOR_TARBALL so the operator doesn't have to
  // paste a URL on every submit. The endpoint returns
  // `{configured: false}` when the operator hasn't set it up; in
  // that case the inputs revert to manual entry.
  type TarballInfo = {
    configured: boolean;
    url?: string;
    sha256?: string;
    filename?: string;
  };
  const { data: tarballInfo } = useSWR<TarballInfo>(
    "/api/v1/factory/condor-tarball",
    fetcher,
  );

  // Pre-flight check the user-pool config so the form can warn
  // the operator before they click Submit if the daemon won't
  // be able to mint an IDTOKEN. The endpoint returns 404 when
  // nothing's configured; SWR's fetcher throws on that and we
  // treat the result as "not configured" without crashing.
  type UPStatus = {
    collector: string;
    trust_domain: string;
    has_signing_key: boolean;
    has_static_token: boolean;
    active_strategy: "" | "signing_key" | "static_token";
  };
  const { data: upStatus } = useSWR<UPStatus>(
    "/api/v1/user-pool",
    async (url: string) => {
      const r = await fetch(url);
      if (r.status === 404) {
        return {
          collector: "",
          trust_domain: "",
          has_signing_key: false,
          has_static_token: false,
          active_strategy: "" as const,
        };
      }
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      return r.json();
    },
  );
  const userPoolReady =
    !!upStatus?.collector && upStatus.active_strategy !== "";

  // Hydrate sticky fields from localStorage on first mount.
  const [persisted, setPersisted] = useState<Persisted>(emptyPersisted);
  useEffect(() => {
    try {
      const raw = window.localStorage.getItem(SUBMIT_LS_KEY);
      if (raw) {
        const parsed = JSON.parse(raw);
        setPersisted({ ...emptyPersisted, ...parsed });
      }
    } catch {
      /* localStorage disabled or JSON corrupted; ignore */
    }
  }, []);
  // Persist on every change so a reload-during-form keeps state.
  useEffect(() => {
    try {
      window.localStorage.setItem(SUBMIT_LS_KEY, JSON.stringify(persisted));
    } catch {
      /* ignore */
    }
  }, [persisted]);
  const setP = <K extends keyof Persisted>(k: K, v: Persisted[K]) =>
    setPersisted((prev) => ({ ...prev, [k]: v }));

  const [advancedOpen, setAdvancedOpen] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [submitErr, setSubmitErr] = useState<string | null>(null);
  const [lastTask, setLastTask] = useState<{ id: string } | null>(null);

  // Effective tarball values: prefer the operator's override (kept
  // in localStorage so a non-default URL stays sticky), fall back
  // to whatever the daemon reports it's serving.
  const effectiveTarballURL =
    persisted.condor_tarball || tarballInfo?.url || "";
  const effectiveTarballSHA =
    persisted.condor_tarball_sha256 || tarballInfo?.sha256 || "";

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setSubmitting(true);
    setSubmitErr(null);
    setLastTask(null);
    try {
      const groupName = groups.find((g) => g.id === groupID)?.name || "";
      const resp = await fetch("/api/v1/factory/glideins/submit", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          target_id: targetID,
          shape_id: shapeID,
          group_id: groupID,
          group_name: groupName,
          resource_name: resourceName,
          // Use the effective values (operator override or
          // daemon default). The server still validates that
          // condor_tarball is non-empty.
          condor_tarball: effectiveTarballURL,
          condor_tarball_sha256: effectiveTarballSHA,
          // User-pool credentials are minted server-side from
          // the frontend-wide signing key (see /settings →
          // "User-pool signing key"); leave the request fields
          // blank so the daemon mints a fresh per-glidein IDTOKEN
          // with a unique JTI and subject "<entry>@<trust_domain>".
          // Site-pool block is optional — empty means the agent
          // auto-discovers the local schedd + uses FS auth.
          site_pool_token: persisted.site_pool_token,
          site_pool_trust_domain: persisted.site_pool_trust_domain,
        }),
      });
      if (!resp.ok) {
        const body = await resp.json().catch(() => ({}));
        throw new Error(body.error || `HTTP ${resp.status}`);
      }
      const t = await resp.json();
      setLastTask({ id: t.id });
    } catch (err) {
      setSubmitErr(String(err));
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <section className="card">
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
        <h3 style={{ margin: 0 }}>Submit a glidein</h3>
        <button onClick={onClose} title="Close form">
          dismiss
        </button>
      </div>
      <p style={{ opacity: 0.8, fontSize: "0.9rem", marginTop: "0.4rem" }}>
        Builds a <code>submit_glidein</code> task against the target's
        agent. The glidein appears in the table below once the agent
        runs the submit (≤30s).
        <br />
        <em style={{ opacity: 0.7 }}>
          User-pool credentials are saved to this browser's localStorage so
          you only paste them once. (When user-pool config moves onto
          groups, the form collapses to the three dropdowns.)
        </em>
      </p>
      <form
        onSubmit={submit}
        style={{
          display: "grid",
          gap: "0.75rem 1rem",
          gridTemplateColumns: "1fr 1fr",
          marginTop: "0.5rem",
        }}
      >
        <Row label="Target">
          <select
            value={targetID}
            onChange={(e) => {
              setTargetID(e.target.value);
              setShapeID("");
            }}
            required
          >
            <option value="">— pick —</option>
            {targets
              .filter((t) => t.mode === "ssh" && t.enabled)
              .map((t) => (
                <option key={t.id} value={t.id}>
                  {t.name}
                </option>
              ))}
          </select>
        </Row>
        <Row label="Shape">
          <select
            value={shapeID}
            onChange={(e) => setShapeID(e.target.value)}
            disabled={!targetID}
            required
          >
            <option value="">— pick —</option>
            {shapesSorted.map((s) => {
              const disabled = shapeReasons(s).length > 0;
              return (
                <option key={s.id} value={s.id} disabled={disabled}>
                  {s.name} ({s.cpus} cpu / {(s.memory_mb / 1024).toFixed(1)} GB)
                  {disabled ? " (unavailable)" : ""}
                </option>
              );
            })}
          </select>
          {shapesArr.length === 0 && targetID && (
            <div className="field-hint" style={{ color: "var(--err, #c00)" }}>
              No shapes on this target. Add one on the Targets page.
            </div>
          )}
          {/* Per-shape diagnostic. `<option disabled>` text rendering
              is browser-dependent — some browsers drop the suffix,
              some truncate it. The explicit list below the dropdown
              guarantees the operator sees *why* a shape is greyed
              out + how to fix it. */}
          {shapesSorted.some((s) => shapeReasons(s).length > 0) && (
            <div className="field-hint" style={{ marginTop: "0.4rem" }}>
              <div style={{ opacity: 0.75, marginBottom: "0.2rem" }}>
                Greyed-out shapes:
              </div>
              <ul style={{ margin: 0, paddingLeft: "1.2rem" }}>
                {shapesSorted
                  .filter((s) => shapeReasons(s).length > 0)
                  .map((s) => (
                    <li key={s.id}>
                      <strong>{s.name}</strong>{" "}
                      <span style={{ opacity: 0.7 }}>—</span>{" "}
                      {shapeReasons(s).map((r, i) => (
                        <span key={i}>
                          {i > 0 && "; "}
                          {r}
                        </span>
                      ))}
                    </li>
                  ))}
              </ul>
            </div>
          )}
        </Row>
        <Row label="Group">
          <select
            value={groupID}
            onChange={(e) => setGroupID(e.target.value)}
            required
          >
            <option value="">— pick —</option>
            {groups.map((g) => (
              <option key={g.id} value={g.id}>
                {g.name}
              </option>
            ))}
          </select>
        </Row>
        <Row label="Resource name (optional)" span={2}>
          <input
            value={resourceName}
            onChange={(e) => setResourceName(e.target.value)}
            placeholder="auto-generated when blank"
          />
        </Row>

        {/* User-pool credentials block was removed. The daemon
            mints a per-glidein IDTOKEN server-side from the
            frontend-wide signing key configured at /settings.
            Configure the key there if "User pool" status below
            shows "not set". */}

        <div style={{ gridColumn: "span 2", marginTop: "0.25rem" }}>
          <div
            style={{
              padding: "0.5rem 0.7rem",
              background: "rgba(0,0,0,0.04)",
              borderRadius: 6,
              fontSize: "0.85rem",
            }}
          >
            <strong>HTCondor tarball:</strong>{" "}
            {tarballInfo?.configured ? (
              <span style={{ fontFamily: "monospace" }}>
                {tarballInfo.url}
                {tarballInfo.sha256 && (
                  <span style={{ opacity: 0.6 }}>
                    {" "}
                    (sha256 {tarballInfo.sha256.slice(0, 12)}…)
                  </span>
                )}
              </span>
            ) : (
              <span>
                <span style={{ color: "var(--err, #c00)" }}>
                  not configured.
                </span>{" "}
                Three ways to get a tarball, easiest first:
                <ul style={{ margin: "0.25rem 0 0", paddingLeft: "1.2rem" }}>
                  <li>
                    Pack the daemon's local condor install (no
                    download needed — runs in seconds):
                    <pre
                      style={{
                        margin: "0.2rem 0 0",
                        padding: "0.3rem 0.5rem",
                        background: "rgba(0,0,0,0.06)",
                        borderRadius: 4,
                        fontSize: "0.78rem",
                      }}
                    >
                      htgoose condor-tarball -o ~/htgoose-condor.tar.gz
                    </pre>
                    then set{" "}
                    <code>HTGOOSE_FACTORY_CONDOR_TARBALL</code> to
                    the printed path and restart htgoose.
                  </li>
                  <li>
                    Point at any condor release tarball you already
                    have on disk (e.g. from a coworker, mirror, or
                    older htgoose deploy). Same{" "}
                    <code>HTGOOSE_FACTORY_CONDOR_TARBALL</code>{" "}
                    knob.
                  </li>
                  <li>
                    Download a fresh release from{" "}
                    <code>research.cs.wisc.edu/htcondor</code> when
                    it's back up. The factory's
                    cache invalidates on file mtime, so swapping the
                    file is enough.
                  </li>
                </ul>
              </span>
            )}
            <br />
            <strong>Site:</strong>{" "}
            <span style={{ opacity: 0.75 }}>
              {(() => {
                const picked = shapesArr.find((s) => s.id === shapeID);
                if (!picked) {
                  return "pick a shape to see the site dispatch method";
                }
                if (picked.batch_system === "slurm") {
                  return "sbatch on the target host (FS auth); squeue / sacct for status";
                }
                return "schedd auto-discovered by the agent on the target host (FS auth)";
              })()}
            </span>
            <br />
            <strong>User pool:</strong>{" "}
            {userPoolReady ? (
              <span style={{ fontFamily: "monospace" }}>
                {upStatus?.collector}
                {upStatus?.trust_domain && (
                  <span style={{ opacity: 0.6 }}>
                    {" "}
                    (trust {upStatus.trust_domain})
                  </span>
                )}
                <span style={{ opacity: 0.75 }}>
                  {" "}
                  —{" "}
                  {upStatus?.active_strategy === "signing_key"
                    ? "daemon mints a fresh IDTOKEN per glidein"
                    : "daemon reuses the stored static IDTOKEN"}
                  .
                </span>
              </span>
            ) : (
              <span style={{ color: "var(--err, #c00)" }}>
                not configured — set <code>target_pool</code> /{" "}
                <code>trust_domain</code> + upload either a signing
                key or a static IDTOKEN on the{" "}
                <a href="/settings/">Settings page</a>.
              </span>
            )}
          </div>
        </div>

        <div style={{ gridColumn: "span 2" }}>
          <button
            type="button"
            onClick={() => setAdvancedOpen((v) => !v)}
            style={{
              background: "none",
              border: "none",
              padding: 0,
              cursor: "pointer",
              fontSize: "0.85rem",
              color: "var(--accent, #06f)",
            }}
          >
            {advancedOpen ? "▾ Advanced overrides" : "▸ Advanced overrides"}
          </button>
        </div>
        {advancedOpen && (
          <>
            <Row label="Tarball URL override (optional)" span={2}>
              <input
                value={persisted.condor_tarball}
                onChange={(e) => setP("condor_tarball", e.target.value)}
                placeholder={tarballInfo?.url || "https://… or /path/to/condor-25.x.tar.gz"}
              />
            </Row>
            <Row label="Tarball SHA-256 override (optional)" span={2}>
              <input
                value={persisted.condor_tarball_sha256}
                onChange={(e) => setP("condor_tarball_sha256", e.target.value)}
                placeholder={tarballInfo?.sha256 || "64 hex chars"}
              />
            </Row>
            <Row label="Site-pool trust domain (optional)">
              <input
                value={persisted.site_pool_trust_domain}
                onChange={(e) => setP("site_pool_trust_domain", e.target.value)}
                placeholder="schedd.example.org"
              />
            </Row>
            <Row label="">
              <span style={{ opacity: 0.65, fontSize: "0.8rem" }}>
                (blank → cedar picks; FS auth on local schedd)
              </span>
            </Row>
            <Row label="Site-pool IDTOKEN (optional)" span={2}>
              <textarea
                value={persisted.site_pool_token}
                onChange={(e) => setP("site_pool_token", e.target.value)}
                rows={2}
                style={{ fontFamily: "monospace", fontSize: "0.78rem" }}
                placeholder="blank → FS auth on the local schedd"
              />
            </Row>
          </>
        )}

        <div style={{ gridColumn: "span 2", display: "flex", gap: "0.5rem", alignItems: "center" }}>
          <button type="submit" className="primary" disabled={submitting}>
            {submitting ? "Submitting…" : "Submit glidein"}
          </button>
          {lastTask && (
            <span style={{ fontSize: "0.85rem", opacity: 0.75 }}>
              Task <code>{lastTask.id.slice(0, 8)}…</code> queued. The
              glidein row appears below once the agent runs it.
            </span>
          )}
          {submitErr && (
            <span style={{ fontSize: "0.85rem", color: "var(--err, #c00)" }}>
              {submitErr}
            </span>
          )}
        </div>
      </form>
    </section>
  );
}

// Row is a tiny label/control grid cell; span=2 lets long fields
// fill the whole row.
function Row({
  label,
  span,
  children,
}: {
  label: string;
  span?: number;
  children: React.ReactNode;
}) {
  return (
    <label
      style={{
        display: "block",
        gridColumn: span === 2 ? "span 2" : undefined,
      }}
    >
      {label && (
        <div style={{ fontSize: "0.8rem", opacity: 0.75, marginBottom: "0.15rem" }}>
          {label}
        </div>
      )}
      {children}
    </label>
  );
}

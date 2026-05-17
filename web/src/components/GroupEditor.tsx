"use client";

// GroupEditor is the shared form for creating + editing htgoose
// groups. The right column shows a live preview (pressure report)
// recomputed via POST /api/v1/groups/preview on every change — that's
// the "every input is testable" behaviour.
//
// Schedds are NOT hand-curated. They're discovered by querying the
// configured target_pool's collector for Schedd ads; the group's
// `schedd_mode` decides how that list is filtered (all / manual /
// expression). Factories remain explicit objects managed on their
// own page.

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import useSWR from "swr";

const fetcher = (url: string) => fetch(url).then((r) => r.json());

type PoolSchedd = { name: string; address?: string };
type Factory   = { id: string; name: string; endpoint?: string; entries?: Entry[] };
type Entry     = { id: string; factory_id: string; name: string; cpus: number; memory_mb: number; site?: string; enabled: boolean };

type ScheddMode = "all" | "manual" | "expression";

type Group = {
  id?: string;
  name: string;
  description: string;
  job_constraint: string;
  match_expr?: string;
  enabled: boolean;
  schedd_mode: ScheddMode;
  schedd_expression: string;
  schedd_names: string[];
  factories?: Factory[];
};

type EntryMatch = {
  factory_id: string; factory_name: string;
  entry_id: string;   entry_name: string;
  site?: string; cpus: number; memory_mb: number;
  matches: number;
};
type Preview = {
  jobs_total: number;
  unmatched_jobs: number;
  schedd_errors?: string[];
  resolved_schedds?: PoolSchedd[];
  entries?: EntryMatch[];
  jobs_by_cpus?: Record<string, number>;
};

const SCHEDD_MODE_LABELS: Record<ScheddMode, string> = {
  all:        "All schedds in pool",
  manual:     "Manually selected",
  expression: "Classad filter",
};

export default function GroupEditor({
  initial,
  onSaved,
}: {
  initial?: Group;
  onSaved?: (g: Group) => void;
}) {
  const isEdit = Boolean(initial?.id);

  const [draft, setDraft] = useState<Group>(() => ({
    name: initial?.name ?? "",
    description: initial?.description ?? "",
    job_constraint: initial?.job_constraint ?? "JobStatus == 1",
    enabled: initial?.enabled ?? true,
    schedd_mode: (initial?.schedd_mode as ScheddMode) ?? "all",
    schedd_expression: initial?.schedd_expression ?? "",
    schedd_names: initial?.schedd_names ?? [],
    factories: initial?.factories ?? [],
  }));

  // ---- Settings (target_pool / trust_domain context) -----------------
  const { data: settingsResp } = useSWR("/api/v1/settings", fetcher);
  const targetPool: string  = settingsResp?.target_pool  || "";
  const trustDomain: string = settingsResp?.trust_domain || "";

  // ---- Live collector query for pool schedd ads ----------------------
  // Returns: { target_pool, schedds:[…] } on 200, or { error, target_pool }
  // on 412 (not configured) / 502 (collector unreachable). We use the
  // raw fetch instead of throw-on-non-ok so we can render the failure
  // mode cleanly.
  const poolFetcher = useCallback(async (url: string) => {
    const r = await fetch(url);
    const body = await r.json();
    return { status: r.status, ...body } as {
      status: number;
      error?: string;
      target_pool?: string;
      schedds?: PoolSchedd[];
    };
  }, []);
  const { data: poolResp, mutate: refreshPool, isValidating: poolValidating } =
    useSWR("/api/v1/pool/schedds", poolFetcher, { revalidateOnFocus: false });

  const poolSchedds: PoolSchedd[] = poolResp?.schedds || [];
  const poolError = poolResp && poolResp.status !== 200 ? poolResp.error || "collector error" : null;
  const poolMissing = poolResp?.status === 412;

  // ---- Factories selector --------------------------------------------
  const { data: factoriesResp } = useSWR("/api/v1/factories", fetcher);
  const allFactories: Factory[] = factoriesResp?.factories || [];
  const selectedFactoryIDs = useMemo(
    () => new Set((draft.factories || []).map((f) => f.id)),
    [draft.factories]
  );
  const toggleFactory = (f: Factory) => {
    setDraft((d) => {
      const has = selectedFactoryIDs.has(f.id);
      return {
        ...d,
        factories: has
          ? (d.factories || []).filter((x) => x.id !== f.id)
          : [...(d.factories || []), f],
      };
    });
  };

  // ---- Schedds (manual mode helpers) ---------------------------------
  const manualNames = useMemo(() => new Set(draft.schedd_names), [draft.schedd_names]);
  // Union of names: those currently in the pool + those the operator
  // typed manually that aren't in the pool. Pool entries first, then
  // out-of-pool entries marked separately so the operator can see
  // they're not currently advertising.
  const manualRows = useMemo(() => {
    const inPool = new Map(poolSchedds.map((s) => [s.name, s]));
    const rows: Array<{ name: string; address?: string; inPool: boolean }> = [];
    for (const s of poolSchedds) {
      rows.push({ name: s.name, address: s.address, inPool: true });
    }
    for (const n of draft.schedd_names) {
      if (!inPool.has(n)) {
        rows.push({ name: n, inPool: false });
      }
    }
    return rows;
  }, [poolSchedds, draft.schedd_names]);

  const toggleManualName = (name: string) => {
    setDraft((d) => {
      const have = d.schedd_names.includes(name);
      return {
        ...d,
        schedd_names: have ? d.schedd_names.filter((n) => n !== name) : [...d.schedd_names, name],
      };
    });
  };
  const [newScheddName, setNewScheddName] = useState("");
  const addManualName = () => {
    const n = newScheddName.trim();
    if (!n) return;
    if (!draft.schedd_names.includes(n)) {
      setDraft({ ...draft, schedd_names: [...draft.schedd_names, n] });
    }
    setNewScheddName("");
  };

  // ---- Live preview (debounced) --------------------------------------
  const [preview, setPreview] = useState<Preview | null>(null);
  const [previewing, setPreviewing] = useState(false);
  const debounceRef = useRef<number | null>(null);

  const runPreview = useCallback(async () => {
    setPreviewing(true);
    try {
      const r = await fetch("/api/v1/groups/preview", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(draft),
      });
      if (r.ok) setPreview(await r.json());
      else setPreview(null);
    } catch {
      setPreview(null);
    } finally {
      setPreviewing(false);
    }
  }, [draft]);

  useEffect(() => {
    if (debounceRef.current) window.clearTimeout(debounceRef.current);
    debounceRef.current = window.setTimeout(() => { runPreview(); }, 500);
    return () => { if (debounceRef.current) window.clearTimeout(debounceRef.current); };
  }, [runPreview]);

  // ---- Save / delete -------------------------------------------------
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function save() {
    setSaving(true); setError(null);
    try {
      const body = {
        name: draft.name,
        description: draft.description,
        job_constraint: draft.job_constraint,
        enabled: draft.enabled,
        schedd_mode: draft.schedd_mode,
        schedd_expression: draft.schedd_expression,
        schedd_names: draft.schedd_names,
      };
      const url = isEdit ? `/api/v1/groups/${initial!.id}` : "/api/v1/groups";
      const method = isEdit ? "PUT" : "POST";
      const r = await fetch(url, {
        method,
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      if (!r.ok) throw new Error(await r.text());
      const saved: Group = await r.json();

      // Reconcile factory links. Schedd links no longer exist —
      // schedd selection is stored on the group row itself.
      if (isEdit && initial) {
        const prevFact = new Set((initial.factories || []).map((f) => f.id));
        for (const id of prevFact) if (!selectedFactoryIDs.has(id))
          await fetch(`/api/v1/groups/${saved.id}/factories/${id}`, { method: "DELETE" });
      }
      for (const id of selectedFactoryIDs)
        await fetch(`/api/v1/groups/${saved.id}/factories`, {
          method: "POST", headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ id }),
        });

      if (onSaved) onSaved(saved);
      else window.location.href = `/groups/${saved.id}/`;
    } catch (e: any) {
      setError(e?.message || String(e));
    } finally {
      setSaving(false);
    }
  }

  async function remove() {
    if (!isEdit || !initial?.id) return;
    if (!confirm(`Delete group "${draft.name}"? This can't be undone.`)) return;
    await fetch(`/api/v1/groups/${initial.id}`, { method: "DELETE" });
    window.location.href = "/groups/";
  }

  // ---- Render --------------------------------------------------------
  const setScheddMode = (mode: ScheddMode) => setDraft({ ...draft, schedd_mode: mode });

  return (
    <div className="editor-grid">
      {/* LEFT — form */}
      <section className="card">
        <h2 style={{ marginTop: 0 }}>{isEdit ? `Edit ${initial?.name}` : "Create group"}</h2>

        <div className="field">
          <label>Name</label>
          <input type="text" value={draft.name} onChange={(e) => setDraft({ ...draft, name: e.target.value })} />
          <div className="field-hint">Lowercase, no spaces. Used as a stable identifier in the UI.</div>
        </div>

        <div className="field">
          <label>Description</label>
          <input type="text" value={draft.description} onChange={(e) => setDraft({ ...draft, description: e.target.value })} />
        </div>

        <div className="field">
          <label>Job constraint (HTCondor classad)</label>
          <textarea
            rows={3}
            value={draft.job_constraint}
            onChange={(e) => setDraft({ ...draft, job_constraint: e.target.value })}
          />
          <div className="field-hint">
            Evaluated against each linked schedd. Live count to the right.{" "}
            Common: <code>JobStatus == 1</code>, <code>JobUniverse == 5</code>, <code>RequestCpus &gt;= 4</code>.
          </div>
        </div>

        <div className="field">
          <label className="checkbox-row">
            <input type="checkbox" checked={draft.enabled} onChange={(e) => setDraft({ ...draft, enabled: e.target.checked })} />
            <span style={{ color: "var(--fg)" }}>Enabled</span>
          </label>
        </div>

        {/* ============ SCHEDDS — collector-driven selection ============ */}
        <div className="section-title" style={{ display: "flex", justifyContent: "space-between", alignItems: "baseline" }}>
          <span>Schedds</span>
          <button
            onClick={() => refreshPool()}
            disabled={poolValidating}
            style={{ fontSize: "0.78rem", padding: "0.2rem 0.6rem" }}
          >
            {poolValidating ? "Refreshing…" : "Refresh from pool"}
          </button>
        </div>

        {poolMissing ? (
          <div className="warning-banner">
            <strong>No target pool configured.</strong> Set{" "}
            <a href="/settings/">Settings → target_pool</a> first; htgoose
            can't discover schedds without a collector address.
          </div>
        ) : poolError ? (
          <div className="warning-banner">
            <strong>Couldn't reach the collector</strong>{" "}
            {poolResp?.target_pool ? <>at <code>{poolResp.target_pool}</code></> : null}: <code>{poolError}</code>.
            Verify the collector address and authentication.
          </div>
        ) : (
          <p className="field-hint" style={{ margin: "0 0 0.75rem" }}>
            <strong>{poolSchedds.length}</strong> schedd{poolSchedds.length === 1 ? "" : "s"}{" "}
            advertised by <code>{poolResp?.target_pool || targetPool}</code>.
          </p>
        )}

        <div role="radiogroup" aria-label="Schedd selection mode" style={{ display: "flex", flexDirection: "column", gap: "0.4rem", marginBottom: "0.75rem" }}>
          {(Object.keys(SCHEDD_MODE_LABELS) as ScheddMode[]).map((m) => (
            <label key={m} className="checkbox-row">
              <input
                type="radio"
                name="schedd_mode"
                checked={draft.schedd_mode === m}
                onChange={() => setScheddMode(m)}
                style={{ width: "auto" }}
              />
              <span style={{ color: "var(--fg)" }}>{SCHEDD_MODE_LABELS[m]}</span>
            </label>
          ))}
        </div>

        {draft.schedd_mode === "manual" ? (
          <>
            {manualRows.length === 0 ? (
              <p className="field-hint">No schedds to select yet.</p>
            ) : (
              <div style={{ maxHeight: 220, overflowY: "auto", border: "1px solid var(--border)", borderRadius: 6, padding: "0.35rem 0.55rem" }}>
                {manualRows.map((row) => (
                  <label key={row.name} className="checkbox-row">
                    <input
                      type="checkbox"
                      checked={manualNames.has(row.name)}
                      onChange={() => toggleManualName(row.name)}
                    />
                    <span style={{ color: "var(--fg)" }}>{row.name}</span>
                    {row.address ? (
                      <code style={{ fontSize: "0.78rem", color: "var(--fg-muted)" }}>{row.address}</code>
                    ) : null}
                    {!row.inPool ? (
                      <span style={{ fontSize: "0.72rem", color: "var(--fg-muted)", fontStyle: "italic" }}>
                        (not in pool)
                      </span>
                    ) : null}
                  </label>
                ))}
              </div>
            )}
            <div style={{ display: "flex", gap: "0.4rem", marginTop: "0.5rem" }}>
              <input
                type="text"
                placeholder="add schedd name (e.g. submit-2.example.org)"
                value={newScheddName}
                onChange={(e) => setNewScheddName(e.target.value)}
                onKeyDown={(e) => { if (e.key === "Enter") { e.preventDefault(); addManualName(); } }}
              />
              <button type="button" onClick={addManualName} disabled={!newScheddName.trim()}>
                Add
              </button>
            </div>
            <div className="field-hint" style={{ marginTop: "0.4rem" }}>
              {manualNames.size} selected · names not currently advertised by the collector are still attempted.
            </div>
          </>
        ) : draft.schedd_mode === "expression" ? (
          <>
            <textarea
              rows={3}
              value={draft.schedd_expression}
              onChange={(e) => setDraft({ ...draft, schedd_expression: e.target.value })}
              placeholder={`e.g. regexp("submit-.*", Name) || Owner == "physics"`}
            />
            <div className="field-hint" style={{ marginTop: "0.35rem" }}>
              Evaluated by the collector against each Schedd ad. Common attributes:{" "}
              <code>Name</code>, <code>Machine</code>, <code>RecentDaemonCoreDutyCycle</code>,{" "}
              <code>TotalRunningJobs</code>.
            </div>
          </>
        ) : (
          <p className="field-hint">
            Every Schedd ad in the pool is queried for pressure. Switch to{" "}
            <em>Manually selected</em> or <em>Classad filter</em> to narrow.
          </p>
        )}

        {/* ============ FACTORIES (unchanged selector model) ============ */}
        <div className="section-title" style={{ display: "flex", justifyContent: "space-between", alignItems: "baseline" }}>
          <span>Factories ({selectedFactoryIDs.size} selected)</span>
          <a href="/factories/" className="btn" style={{ fontSize: "0.78rem", padding: "0.2rem 0.6rem", textDecoration: "none" }}>
            Manage →
          </a>
        </div>
        {allFactories.length === 0 ? (
          <p className="field-hint">
            No factories registered yet. Add one on the{" "}
            <a href="/factories/">Factories page</a> and it'll appear here.
          </p>
        ) : (
          <div style={{ maxHeight: 180, overflowY: "auto", border: "1px solid var(--border)", borderRadius: 6, padding: "0.35rem 0.55rem" }}>
            {allFactories.map((f) => (
              <label key={f.id} className="checkbox-row">
                <input type="checkbox" checked={selectedFactoryIDs.has(f.id)} onChange={() => toggleFactory(f)} />
                <span style={{ color: "var(--fg)" }}>{f.name}</span>
                <code style={{ fontSize: "0.78rem", color: "var(--fg-muted)" }}>
                  {(f.entries || []).length} {(f.entries || []).length === 1 ? "entry" : "entries"}
                </code>
              </label>
            ))}
          </div>
        )}

        {error ? <p style={{ color: "crimson", marginTop: "1rem" }}>Error: {error}</p> : null}

        <div style={{ display: "flex", gap: "0.5rem", marginTop: "1.25rem", flexWrap: "wrap" }}>
          <button className="primary" onClick={save} disabled={saving || !draft.name.trim()}>
            {saving ? "Saving…" : isEdit ? "Save changes" : "Create group"}
          </button>
          <a href={isEdit ? `/groups/${initial!.id}/` : "/groups/"} className="btn">Cancel</a>
          {isEdit ? <button onClick={remove} style={{ marginLeft: "auto", color: "crimson" }}>Delete</button> : null}
        </div>
      </section>

      {/* RIGHT — defaults + live preview */}
      <div style={{ display: "flex", flexDirection: "column", gap: "1.25rem", position: "sticky", top: "1rem", alignSelf: "start" }}>
        <section className="card" style={{ margin: 0 }}>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "baseline" }}>
            <h3 style={{ margin: 0 }}>Inherited from settings</h3>
            <a href="/settings/" style={{ fontSize: "0.78rem" }}>Edit →</a>
          </div>
          <dl style={{ margin: "0.5rem 0 0", display: "grid", gridTemplateColumns: "auto 1fr", gap: "0.35rem 0.75rem", fontSize: "0.88rem" }}>
            <dt style={{ color: "var(--fg-muted)" }}>Target pool</dt>
            <dd style={{ margin: 0 }}>
              {targetPool
                ? <code>{targetPool}</code>
                : <span style={{ color: "crimson" }}>not set — set this on the Settings page so glideins know where to join</span>}
            </dd>
            <dt style={{ color: "var(--fg-muted)" }}>Trust domain</dt>
            <dd style={{ margin: 0 }}>
              {trustDomain
                ? <code>{trustDomain}</code>
                : <span style={{ color: "var(--fg-muted)" }}>not set</span>}
            </dd>
          </dl>
        </section>

        <section className="card" style={{ margin: 0 }}>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "baseline" }}>
            <h3 style={{ margin: 0 }}>Live preview</h3>
            {previewing ? (
              <span style={{ fontSize: "0.78rem", color: "var(--fg-muted)" }}>updating…</span>
            ) : null}
          </div>
          <p style={{ fontSize: "0.85rem", color: "var(--fg-muted)", marginTop: "0.35rem" }}>
            Resolves schedds against the live pool and counts jobs that would match — nothing is saved yet.
          </p>

          <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap", margin: "0.5rem 0 1rem" }}>
            <span className="metric">
              <span className="num">{preview?.jobs_total ?? 0}</span> matching job(s)
            </span>
            <span className="metric muted">
              across <span className="num">{(preview?.resolved_schedds || []).length}</span> schedd(s)
            </span>
            <span className="metric muted">
              against <span className="num">{selectedFactoryIDs.size}</span> factor{selectedFactoryIDs.size === 1 ? "y" : "ies"}
            </span>
          </div>

          {preview?.resolved_schedds && preview.resolved_schedds.length > 0 ? (
            <details style={{ marginBottom: "0.75rem" }}>
              <summary style={{ cursor: "pointer", fontSize: "0.85rem", color: "var(--fg-muted)" }}>
                Schedds resolved this run
              </summary>
              <ul className="preview-list" style={{ marginTop: "0.4rem" }}>
                {preview.resolved_schedds.map((s) => (
                  <li key={s.name}>
                    <span><strong>{s.name}</strong></span>
                    {s.address ? <code style={{ fontSize: "0.78rem", color: "var(--fg-muted)" }}>{s.address}</code> : null}
                  </li>
                ))}
              </ul>
            </details>
          ) : null}

          {preview?.schedd_errors?.length ? (
            <div className="field-hint" style={{ color: "crimson", marginBottom: "0.75rem" }}>
              <strong>Schedd errors:</strong>
              <ul style={{ margin: "0.25rem 0 0 1.25rem", padding: 0 }}>
                {preview.schedd_errors.map((e, i) => <li key={i}>{e}</li>)}
              </ul>
            </div>
          ) : null}

          <div className="section-title">Entry coverage</div>
          {!preview || !preview.entries || preview.entries.length === 0 ? (
            <p className="field-hint">
              Select at least one factory to see how many jobs each entry could absorb.
            </p>
          ) : (
            <ul className="preview-list">
              {preview.entries.map((e) => (
                <li key={e.entry_id}>
                  <span>
                    <strong>{e.entry_name}</strong>
                    <span style={{ color: "var(--fg-muted)" }}> · {e.factory_name}</span>
                    {e.site ? <span style={{ color: "var(--fg-muted)" }}> · {e.site}</span> : null}
                  </span>
                  <span className="metric">
                    <span className="num">{e.matches}</span> match
                  </span>
                </li>
              ))}
            </ul>
          )}

          {preview && (preview.unmatched_jobs ?? 0) > 0 ? (
            <p className="field-hint" style={{ marginTop: "0.75rem" }}>
              <strong>{preview.unmatched_jobs}</strong> job(s) match the constraint but have no matching factory entry.
            </p>
          ) : null}
        </section>
      </div>
    </div>
  );
}

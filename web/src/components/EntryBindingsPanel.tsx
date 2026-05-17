"use client";

// EntryBindingsPanel: per-factory view of the entry_bindings rows
// plus per-entry health-check status. The control loop's agent
// path needs a complete binding (target/client/site-pool config/
// IDTOKEN/condor_tarball) for each entry it dispatches; this
// panel surfaces incomplete rows so operators can configure them
// before turning HTGOOSE_CONTROL_LOOP_ENABLED on.
//
// The IDTOKEN bytes are write-only — the API returns has_token
// only. PUT preserves the previously-stored token when the
// site_pool_token field is omitted (unless clear_token is set).

import useSWR from "swr";
import { useState } from "react";

const fetcher = (url: string) => fetch(url).then((r) => r.json());

type FactoryEntry = {
  id: string;
  factory_id: string;
  name: string;
  site?: string;
  cpus?: number;
  memory_mb?: number;
};

type FactoryDetail = {
  id: string;
  name: string;
  kind?: string;
  entries?: FactoryEntry[];
};

type BindingRecord = {
  entry_id: string;
  target_id?: string;
  client_id?: string;
  site_pool_collector?: string;
  site_pool_trust_domain?: string;
  has_token: boolean;
  condor_tarball?: string;
  condor_tarball_sha256?: string;
};

type HealthEntry = {
  entry_id: string;
  entry_name: string;
  factory_id: string;
  factory_kind: string;
  has_binding: boolean;
  issues?: string[];
};

type HealthResp = {
  entries: HealthEntry[];
  ok_count: number;
  issues_count: number;
};

export default function EntryBindingsPanel({
  factoryID,
  factoryKind,
}: {
  factoryID: string;
  factoryKind?: string;
}) {
  // Pull entries from the factory detail endpoint (already used
  // elsewhere; SWR de-dupes the request). The health endpoint
  // walks every factory; we filter to this one client-side.
  const { data: facData } = useSWR<{ id: string; entries?: FactoryEntry[] }>(
    `/api/v1/factories/${factoryID}`,
    fetcher,
  );
  const { data: health, mutate: refetchHealth } = useSWR<HealthResp>(
    "/api/v1/entry-bindings/health",
    fetcher,
  );

  const entries: FactoryEntry[] = facData?.entries || [];
  const healthByEntry = new Map<string, HealthEntry>();
  for (const h of health?.entries || []) {
    if (h.factory_id === factoryID) {
      healthByEntry.set(h.entry_id, h);
    }
  }

  const kindIsAgent = (factoryKind || "agent") === "agent";

  if (entries.length === 0) {
    return (
      <section className="card">
        <h3 style={{ marginTop: 0 }}>Entry bindings</h3>
        <p style={{ color: "var(--fg-muted)", margin: 0 }}>
          No entries configured on this factory yet. Once entries exist they'll
          appear here with their per-entry binding status.
        </p>
      </section>
    );
  }

  return (
    <section className="card">
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "baseline" }}>
        <h3 style={{ margin: 0 }}>Entry bindings</h3>
        <button onClick={() => refetchHealth()} className="btn">
          Refresh
        </button>
      </div>
      <p style={{ color: "var(--fg-muted)", marginTop: "0.5rem" }}>
        {kindIsAgent ? (
          <>
            Each entry needs a binding row that tells htgoose's control loop
            which remote agent picks up the task and how to talk to the
            site pool. Missing fields are flagged below; the control loop
            skips entries with incomplete bindings.
          </>
        ) : (
          <>
            This is a <code>glideinwms</code>-kind factory. Bindings are
            optional — the factory daemon handles its own site-side
            credentials. Configure a binding only if you want to override
            something the factory daemon would otherwise provide.
          </>
        )}
      </p>

      <table>
        <thead>
          <tr>
            <th>Entry</th>
            <th>Site / resource</th>
            <th>Status</th>
            <th></th>
          </tr>
        </thead>
        <tbody>
          {entries.map((e) => {
            const h = healthByEntry.get(e.id);
            return (
              <EntryRow
                key={e.id}
                entry={e}
                health={h}
                kindIsAgent={kindIsAgent}
                onSaved={() => refetchHealth()}
              />
            );
          })}
        </tbody>
      </table>
    </section>
  );
}

function HealthBadge({ health, kindIsAgent }: { health?: HealthEntry; kindIsAgent: boolean }) {
  if (!kindIsAgent) {
    return (
      <span style={badgeStyle("rgba(102,126,234,0.18)", "#3a4ba0")}>
        not required
      </span>
    );
  }
  if (!health) {
    return (
      <span style={badgeStyle("rgba(255,180,90,0.25)", "#7a5500")}>
        no health data
      </span>
    );
  }
  if (!health.issues || health.issues.length === 0) {
    return (
      <span style={badgeStyle("rgba(63,178,127,0.18)", "#1a7549")}>
        ✓ ready
      </span>
    );
  }
  return (
    <span
      title={health.issues.join("; ")}
      style={badgeStyle("var(--brand-50)", "var(--brand-700)", true)}
    >
      ⚠ {health.issues.length} issue{health.issues.length === 1 ? "" : "s"}
    </span>
  );
}

function badgeStyle(bg: string, fg: string, bordered = false): React.CSSProperties {
  return {
    display: "inline-block", padding: "0.1rem 0.55rem",
    borderRadius: 999, fontSize: "0.78rem", fontWeight: 600,
    background: bg, color: fg,
    border: bordered ? "1px solid var(--brand-600)" : undefined,
  };
}

function EntryRow({
  entry,
  health,
  kindIsAgent,
  onSaved,
}: {
  entry: FactoryEntry;
  health?: HealthEntry;
  kindIsAgent: boolean;
  onSaved: () => void;
}) {
  const [editing, setEditing] = useState(false);

  return (
    <>
      <tr>
        <td>
          <strong>{entry.name}</strong>
        </td>
        <td style={{ color: "var(--fg-muted)" }}>
          {entry.site || "—"}
          {entry.cpus ? ` · ${entry.cpus}cpu` : ""}
          {entry.memory_mb ? ` · ${entry.memory_mb}MB` : ""}
        </td>
        <td>
          <HealthBadge health={health} kindIsAgent={kindIsAgent} />
        </td>
        <td>
          <button onClick={() => setEditing((v) => !v)} className="btn">
            {editing ? "Cancel" : (health?.has_binding ? "Edit" : "Configure")}
          </button>
        </td>
      </tr>
      {editing ? (
        <tr>
          <td colSpan={4} style={{ background: "var(--brand-50)", padding: 0 }}>
            <BindingForm
              entryID={entry.id}
              onSaved={() => {
                setEditing(false);
                onSaved();
              }}
              onCancel={() => setEditing(false)}
            />
          </td>
        </tr>
      ) : null}
      {editing ? null : health?.issues && health.issues.length > 0 ? (
        <tr>
          <td colSpan={4} style={{ color: "var(--brand-700)", fontSize: "0.85em", paddingTop: 0 }}>
            {health.issues.map((s, i) => (
              <span key={i} style={{ marginRight: "1em" }}>• {s}</span>
            ))}
          </td>
        </tr>
      ) : null}
    </>
  );
}

// Per-row inline form. We GET the existing row so the operator
// sees what's already set; PUT-with-omitted-token preserves the
// sealed value (so editing collector/tarball doesn't blow away
// the IDTOKEN).
function BindingForm({
  entryID,
  onSaved,
  onCancel,
}: {
  entryID: string;
  onSaved: () => void;
  onCancel: () => void;
}) {
  const { data: existing } = useSWR<BindingRecord>(
    `/api/v1/entries/${entryID}/binding`,
    (url: string) =>
      fetch(url).then((r) => {
        if (r.status === 404) return null;
        return r.json();
      }),
  );

  const [targetID, setTargetID] = useState(existing?.target_id || "");
  const [clientID, setClientID] = useState(existing?.client_id || "");
  const [collector, setCollector] = useState(existing?.site_pool_collector || "");
  const [trustDomain, setTrustDomain] = useState(existing?.site_pool_trust_domain || "");
  const [token, setToken] = useState("");
  const [clearToken, setClearToken] = useState(false);
  const [tarball, setTarball] = useState(existing?.condor_tarball || "");
  const [tarballSha, setTarballSha] = useState(existing?.condor_tarball_sha256 || "");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  // SWR feeds existing async; sync the form state once it lands.
  // Use a small effect-free pattern: render the controlled inputs
  // from the SWR data when our local state is still empty AND
  // the existing row has values. We rely on React's standard
  // identity to avoid a useEffect.
  if (existing && targetID === "" && existing.target_id) setTargetID(existing.target_id);
  if (existing && clientID === "" && existing.client_id) setClientID(existing.client_id);
  if (existing && collector === "" && existing.site_pool_collector) setCollector(existing.site_pool_collector);
  if (existing && trustDomain === "" && existing.site_pool_trust_domain) setTrustDomain(existing.site_pool_trust_domain);
  if (existing && tarball === "" && existing.condor_tarball) setTarball(existing.condor_tarball);
  if (existing && tarballSha === "" && existing.condor_tarball_sha256) setTarballSha(existing.condor_tarball_sha256);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const r = await fetch(`/api/v1/entries/${entryID}/binding`, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          target_id: targetID.trim(),
          client_id: clientID.trim(),
          site_pool_collector: collector.trim(),
          site_pool_trust_domain: trustDomain.trim(),
          site_pool_token: token,
          clear_token: clearToken,
          condor_tarball: tarball.trim(),
          condor_tarball_sha256: tarballSha.trim(),
        }),
      });
      if (!r.ok) throw new Error(await r.text());
      onSaved();
    } catch (e: any) {
      setError(e?.message || String(e));
    } finally {
      setBusy(false);
    }
  }

  async function deleteBinding() {
    if (!confirm("Delete this entry's binding row?")) return;
    setBusy(true);
    try {
      const r = await fetch(`/api/v1/entries/${entryID}/binding`, { method: "DELETE" });
      if (!r.ok && r.status !== 204) throw new Error(await r.text());
      onSaved();
    } catch (e: any) {
      setError(e?.message || String(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <form onSubmit={submit} style={{ padding: "1rem" }}>
      <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "0.75rem" }}>
        <div className="field">
          <label>Target ID</label>
          <input type="text" value={targetID} onChange={(e) => setTargetID(e.target.value)} placeholder="UUID of factory_target row" />
        </div>
        <div className="field">
          <label>Client ID</label>
          <input type="text" value={clientID} onChange={(e) => setClientID(e.target.value)} placeholder="UUID of remote_client row" />
        </div>
        <div className="field">
          <label>Site pool collector</label>
          <input type="text" value={collector} onChange={(e) => setCollector(e.target.value)} placeholder="site-cm.example.org:9618" />
        </div>
        <div className="field">
          <label>Site pool trust domain</label>
          <input type="text" value={trustDomain} onChange={(e) => setTrustDomain(e.target.value)} placeholder="site.example.org" />
        </div>
        <div className="field" style={{ gridColumn: "1 / -1" }}>
          <label>Site pool IDTOKEN (paste; leave blank to keep existing)</label>
          <textarea
            rows={3}
            value={token}
            onChange={(e) => setToken(e.target.value)}
            placeholder={existing?.has_token ? "(token already stored; paste to replace)" : "eyJhbGc…"}
          />
          <div className="field-hint">
            Stored sealed. The dispatcher unseals once per glidein, mints fresh JTI,
            never returns the bytes via the API.
            {existing?.has_token ? (
              <>
                {" "}
                <label className="checkbox-row" style={{ display: "inline-flex", marginLeft: "0.5em" }}>
                  <input type="checkbox" checked={clearToken} onChange={(e) => setClearToken(e.target.checked)} style={{ width: "auto" }} />
                  <span>Clear the stored token (leave blank)</span>
                </label>
              </>
            ) : null}
          </div>
        </div>
        <div className="field">
          <label>Condor tarball URL</label>
          <input type="text" value={tarball} onChange={(e) => setTarball(e.target.value)} placeholder="https://example/condor.tar.gz" />
        </div>
        <div className="field">
          <label>Condor tarball sha256</label>
          <input type="text" value={tarballSha} onChange={(e) => setTarballSha(e.target.value)} placeholder="abc123…" />
        </div>
      </div>

      {error ? <p style={{ color: "crimson" }}>{error}</p> : null}

      <div style={{ display: "flex", gap: "0.5rem", marginTop: "0.5rem" }}>
        <button type="submit" className="primary" disabled={busy}>
          {busy ? "Saving…" : "Save binding"}
        </button>
        <button type="button" onClick={onCancel} className="btn" disabled={busy}>
          Cancel
        </button>
        {existing?.has_token || existing ? (
          <button type="button" onClick={deleteBinding} className="btn" disabled={busy} style={{ marginLeft: "auto", color: "crimson" }}>
            Delete binding
          </button>
        ) : null}
      </div>
    </form>
  );
}

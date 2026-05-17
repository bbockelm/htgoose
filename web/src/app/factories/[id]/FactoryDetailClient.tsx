"use client";

// Factory detail: identity + connection probe + live entry browser +
// auth setup panel. The entry list is large (gfactory-1.osg-htc.org
// advertises ~500 entries) so the browser supports text search +
// auth-method + downtime filters with virtualised-by-CSS scroll.

import { useEffect, useMemo, useState } from "react";
import useSWR from "swr";
import FactoryCredentials from "../../../components/FactoryCredentials";
import EntryBindingsPanel from "../../../components/EntryBindingsPanel";

const fetcher = (url: string) => fetch(url).then((r) => r.json());

// KindBadge: small inline pill that flags the factory's routing
// mode in the header. "agent" gets a neutral chip; "glideinwms"
// gets a distinguishing color so operators can spot mode-mixed
// fleets at a glance. Same styling as the badge on /factories/.
function KindBadge({ kind }: { kind?: string }) {
  const k = kind || "agent";
  const isGWMS = k === "glideinwms";
  return (
    <span style={{
      display: "inline-block", padding: "0.1rem 0.55rem",
      borderRadius: 999, fontSize: "0.78rem", fontWeight: 600,
      background: isGWMS ? "rgba(102,126,234,0.18)" : "rgba(120,120,120,0.18)",
      color: isGWMS ? "#3a4ba0" : "#444",
    }}>
      {isGWMS ? "glideinwms" : "agent"}
    </span>
  );
}

type Factory = {
  id: string;
  name: string;
  kind?: "agent" | "glideinwms" | string; // server omits empty; schema default = "agent"
  endpoint?: string;
  description?: string;
};

type LiveEntry = {
  name: string;
  entry_name: string;
  factory_name: string;
  glidein_name: string;
  site?: string;
  resource_name?: string;
  country?: string;
  cpus?: number;
  max_memory_mb?: number;
  max_walltime_seconds?: number;
  grid_type?: string;
  gatekeeper?: string;
  supported_vos?: string;
  auth_method?: string;
  trust_domain?: string;
  in_downtime: boolean;
  raw_attrs?: Record<string, string>;
};

type ProbeResult = {
  ok: boolean;
  reason?: string;
  collector_host: string;
  latency?: string;
  entry_count?: number;
  downtime_count?: number;
  auth_methods?: string[];
  auth_distribution?: Record<string, number>;
};

type EntriesResp = {
  collector_host?: string;
  queried_at?: string;
  latency?: string;
  entries: LiveEntry[];
  auth_methods?: string[];
  error?: string;
};

function useFactoryIdFromPath(): string {
  const [id, setId] = useState("");
  useEffect(() => {
    const segs = window.location.pathname.replace(/\/+$/, "").split("/");
    setId(segs[segs.length - 1] || "");
  }, []);
  return id;
}

function fmtWalltime(seconds: number | undefined): string {
  if (!seconds) return "—";
  const h = Math.floor(seconds / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  if (h === 0) return `${m}m`;
  return m === 0 ? `${h}h` : `${h}h${m}m`;
}

function fmtMem(mb: number | undefined): string {
  if (!mb) return "—";
  return mb >= 1024 ? `${(mb / 1024).toFixed(1)} GB` : `${mb} MB`;
}

export default function FactoryDetailClient() {
  const id = useFactoryIdFromPath();

  const { data: factory } = useSWR<Factory>(id ? `/api/v1/factories/${id}` : null, fetcher);
  const { data: entries, mutate: refreshEntries, isValidating: entriesLoading } =
    useSWR<EntriesResp>(id ? `/api/v1/factories/${id}/entries/live` : null, fetcher,
      { revalidateOnFocus: false });

  // Probe is on-demand only — clicking the button posts and stores
  // the response in local state so the operator can see the result.
  const [probe, setProbe] = useState<ProbeResult | null>(null);
  const [probing, setProbing] = useState(false);
  async function runProbe() {
    if (!id) return;
    setProbing(true);
    try {
      const r = await fetch(`/api/v1/factories/${id}/probe`, { method: "POST" });
      setProbe(await r.json());
    } finally {
      setProbing(false);
    }
  }

  // Filtering — name/site search + auth method + downtime.
  const [search, setSearch] = useState("");
  const [authFilter, setAuthFilter] = useState<string>("");
  const [hideDowntime, setHideDowntime] = useState(true);
  const [selectedEntry, setSelectedEntry] = useState<LiveEntry | null>(null);

  const filtered: LiveEntry[] = useMemo(() => {
    if (!entries?.entries) return [];
    const q = search.trim().toLowerCase();
    return entries.entries.filter((e) => {
      if (hideDowntime && e.in_downtime) return false;
      if (authFilter && e.auth_method !== authFilter) return false;
      if (q) {
        const hay = `${e.entry_name} ${e.site || ""} ${e.resource_name || ""} ${e.country || ""} ${e.gatekeeper || ""} ${e.supported_vos || ""}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [entries, search, authFilter, hideDowntime]);

  if (!id || !factory) return <p>Loading…</p>;

  const fetchError = entries?.error;

  return (
    <>
      {/* Header */}
      <section className="card">
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "baseline", gap: "1rem" }}>
          <div>
            <h2 style={{ marginTop: 0, display: "flex", alignItems: "baseline", gap: "0.6rem" }}>
              {factory.name}
              <KindBadge kind={factory.kind} />
            </h2>
            {factory.description ? (
              <p style={{ color: "var(--fg-muted)", margin: 0 }}>{factory.description}</p>
            ) : null}
          </div>
          <a href="/factories/" className="btn">← All factories</a>
        </div>
        <p style={{ marginTop: "0.75rem", marginBottom: 0 }}>
          <strong>Collector host:</strong>{" "}
          {factory.endpoint
            ? <code>{factory.endpoint}</code>
            : <span style={{ color: "crimson" }}>not set</span>}
        </p>
      </section>

      {/* Connection probe / auth section */}
      <section className="card">
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "baseline" }}>
          <h3 style={{ margin: 0 }}>Connection &amp; auth</h3>
          <button onClick={runProbe} disabled={probing || !factory.endpoint} className="primary">
            {probing ? "Probing…" : "Test connection"}
          </button>
        </div>
        <p style={{ color: "var(--fg-muted)", marginTop: "0.4rem", marginBottom: "0.75rem" }}>
          Probes the factory's collector and summarises what's there.
          Read access doesn't require credentials; requesting glideins does.
        </p>

        {probe ? (
          probe.ok ? (
            <div>
              <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap" }}>
                <span className="metric"><span className="num">{probe.entry_count}</span> entries</span>
                <span className="metric muted"><span className="num">{probe.downtime_count}</span> in downtime</span>
                <span className="metric muted">latency {probe.latency}</span>
              </div>
              {probe.auth_distribution && Object.keys(probe.auth_distribution).length > 0 ? (
                <table style={{ marginTop: "1rem" }}>
                  <thead>
                    <tr>
                      <th>Authentication method</th>
                      <th style={{ textAlign: "right" }}>Entries</th>
                      <th>Credential status</th>
                    </tr>
                  </thead>
                  <tbody>
                    {Object.entries(probe.auth_distribution).map(([m, n]) => (
                      <tr key={m}>
                        <td><code>{m}</code></td>
                        <td style={{ textAlign: "right" }}>{n}</td>
                        <td><span style={{ color: "var(--fg-muted)" }}>not configured</span></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              ) : null}
              <p style={{ color: "var(--fg-muted)", fontSize: "0.85rem", marginTop: "0.75rem", marginBottom: 0 }}>
                Manage SciToken credentials in the next section. X.509 proxies
                are out of scope.
              </p>
            </div>
          ) : (
            <div className="warning-banner">
              <strong>Probe failed:</strong>{" "}
              {probe.collector_host ? <>collector <code>{probe.collector_host}</code> — </> : null}
              <code>{probe.reason}</code>
            </div>
          )
        ) : (
          <p style={{ color: "var(--fg-muted)", fontSize: "0.85rem", margin: 0 }}>
            Click <em>Test connection</em> to run a one-shot probe.
          </p>
        )}
      </section>

      {/* SciToken credentials */}
      <FactoryCredentials
        factoryID={id}
        authMethods={probe?.auth_methods || entries?.auth_methods}
      />

      {/* Entry bindings (agent path) — only meaningful when the
          factory routes through the htgoose-agent path. For
          glideinwms factories the binding rows are optional;
          we still render the panel so operators can see "you
          don't need to configure anything here" instead of
          wondering why the panel is missing. */}
      <EntryBindingsPanel factoryID={id} factoryKind={factory.kind} />

      {/* Live entries */}
      <section className="card">
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "baseline" }}>
          <h3 style={{ margin: 0 }}>Entry points</h3>
          <button onClick={() => refreshEntries()} disabled={entriesLoading}>
            {entriesLoading ? "Querying…" : "Refresh"}
          </button>
        </div>

        {fetchError ? (
          <div className="warning-banner">
            <strong>Entry query failed:</strong>{" "}
            <code>{fetchError}</code>
          </div>
        ) : null}

        {entries?.queried_at ? (
          <p style={{ fontSize: "0.78rem", color: "var(--fg-muted)", margin: "0.25rem 0 0.85rem" }}>
            Queried <code>{entries.collector_host}</code> at{" "}
            {new Date(entries.queried_at).toLocaleTimeString()} · {entries.latency}.
          </p>
        ) : null}

        {/* Filter bar */}
        <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap", margin: "0.75rem 0" }}>
          <input
            type="text"
            placeholder="search by name, site, country, gatekeeper, VO…"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            style={{ flex: "1 1 280px" }}
          />
          <select value={authFilter} onChange={(e) => setAuthFilter(e.target.value)} style={{ width: "auto" }}>
            <option value="">all auth methods</option>
            {(entries?.auth_methods || []).map((m) => (
              <option key={m} value={m}>{m}</option>
            ))}
          </select>
          <label className="checkbox-row" style={{ whiteSpace: "nowrap" }}>
            <input
              type="checkbox"
              checked={hideDowntime}
              onChange={(e) => setHideDowntime(e.target.checked)}
              style={{ width: "auto" }}
            />
            <span>hide in-downtime</span>
          </label>
        </div>

        <p style={{ fontSize: "0.85rem", color: "var(--fg-muted)", margin: "0 0 0.5rem" }}>
          Showing <strong>{filtered.length}</strong> of {entries?.entries?.length ?? 0} entries.
        </p>

        <div style={{ maxHeight: 480, overflowY: "auto", border: "1px solid var(--border)", borderRadius: 6 }}>
          <table>
            <thead style={{ position: "sticky", top: 0, background: "var(--bg-card)", zIndex: 1 }}>
              <tr>
                <th>Entry</th>
                <th>Site</th>
                <th style={{ textAlign: "right" }}>CPUs</th>
                <th style={{ textAlign: "right" }}>Memory</th>
                <th style={{ textAlign: "right" }}>Walltime</th>
                <th>Auth</th>
                <th>VOs</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((e) => (
                <tr
                  key={e.name}
                  onClick={() => setSelectedEntry(e)}
                  style={{ cursor: "pointer", opacity: e.in_downtime ? 0.55 : 1 }}
                >
                  <td>
                    <strong>{e.entry_name}</strong>
                    {e.in_downtime ? (
                      <span style={{ marginLeft: "0.5rem", fontSize: "0.72rem", color: "crimson" }}>
                        downtime
                      </span>
                    ) : null}
                    <div style={{ fontSize: "0.78rem", color: "var(--fg-muted)" }}>
                      {e.factory_name} · {e.grid_type || "?"}
                    </div>
                  </td>
                  <td>
                    {e.site || <span style={{ opacity: 0.5 }}>—</span>}
                    {e.country ? <span style={{ color: "var(--fg-muted)", marginLeft: "0.3rem" }}>({e.country})</span> : null}
                  </td>
                  <td style={{ textAlign: "right" }}>{e.cpus || "—"}</td>
                  <td style={{ textAlign: "right" }}>{fmtMem(e.max_memory_mb)}</td>
                  <td style={{ textAlign: "right" }}>{fmtWalltime(e.max_walltime_seconds)}</td>
                  <td><code style={{ fontSize: "0.78rem" }}>{e.auth_method || "—"}</code></td>
                  <td style={{ fontSize: "0.78rem", color: "var(--fg-muted)" }}>{e.supported_vos || "—"}</td>
                </tr>
              ))}
              {filtered.length === 0 && !entriesLoading ? (
                <tr>
                  <td colSpan={7} style={{ textAlign: "center", color: "var(--fg-muted)", padding: "1.25rem" }}>
                    {entriesLoading ? "Loading…" : "No entries match the current filters."}
                  </td>
                </tr>
              ) : null}
            </tbody>
          </table>
        </div>
      </section>

      {/* Entry detail modal */}
      {selectedEntry ? (
        <div
          onClick={() => setSelectedEntry(null)}
          style={{
            position: "fixed", inset: 0, background: "rgba(0,0,0,0.45)",
            display: "flex", alignItems: "center", justifyContent: "center",
            padding: "1rem", zIndex: 1000,
          }}
        >
          <div
            onClick={(e) => e.stopPropagation()}
            style={{
              background: "var(--bg-card)", border: "1px solid var(--border)",
              borderRadius: 8, padding: "1.25rem", maxWidth: 720, width: "100%",
              maxHeight: "85vh", overflowY: "auto",
            }}
          >
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "baseline" }}>
              <h3 style={{ marginTop: 0 }}>{selectedEntry.entry_name}</h3>
              <button onClick={() => setSelectedEntry(null)}>Close</button>
            </div>
            <p style={{ color: "var(--fg-muted)", margin: "0 0 0.5rem" }}>{selectedEntry.factory_name}</p>
            <dl style={{ display: "grid", gridTemplateColumns: "auto 1fr", gap: "0.2rem 1rem", fontSize: "0.88rem" }}>
              <dt style={{ color: "var(--fg-muted)" }}>Site</dt>
              <dd style={{ margin: 0 }}>{selectedEntry.site || "—"}{selectedEntry.country ? ` (${selectedEntry.country})` : ""}</dd>
              <dt style={{ color: "var(--fg-muted)" }}>Resource</dt>
              <dd style={{ margin: 0 }}>{selectedEntry.resource_name || "—"}</dd>
              <dt style={{ color: "var(--fg-muted)" }}>Gatekeeper</dt>
              <dd style={{ margin: 0 }}><code>{selectedEntry.gatekeeper || "—"}</code></dd>
              <dt style={{ color: "var(--fg-muted)" }}>Auth method</dt>
              <dd style={{ margin: 0 }}><code>{selectedEntry.auth_method || "—"}</code></dd>
              <dt style={{ color: "var(--fg-muted)" }}>Trust domain</dt>
              <dd style={{ margin: 0 }}><code>{selectedEntry.trust_domain || "—"}</code></dd>
              <dt style={{ color: "var(--fg-muted)" }}>Supported VOs</dt>
              <dd style={{ margin: 0 }}>{selectedEntry.supported_vos || "—"}</dd>
            </dl>
            <details style={{ marginTop: "1rem" }}>
              <summary style={{ cursor: "pointer", color: "var(--fg-muted)" }}>
                Raw classad ({Object.keys(selectedEntry.raw_attrs || {}).length} extra attrs)
              </summary>
              <table style={{ marginTop: "0.5rem", fontSize: "0.82rem" }}>
                <tbody>
                  {Object.entries(selectedEntry.raw_attrs || {})
                    .sort(([a], [b]) => a.localeCompare(b))
                    .map(([k, v]) => (
                      <tr key={k}>
                        <td style={{ color: "var(--fg-muted)", whiteSpace: "nowrap", verticalAlign: "top" }}>{k}</td>
                        <td><code style={{ wordBreak: "break-all" }}>{v}</code></td>
                      </tr>
                    ))}
                </tbody>
              </table>
            </details>
          </div>
        </div>
      ) : null}
    </>
  );
}

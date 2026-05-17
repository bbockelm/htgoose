"use client";

// Inline form for registering a factory. Two kinds:
//
//   - "glideinwms": legacy GlideinWMS factory daemon. htgoose acts
//     as its frontend — discovers entries via glidefactory ads at
//     the collector, advertises glideclient ads back.
//   - "agent": htgoose's own factory subsystem. An SSH-tunneled
//     remote agent runs the submissions; the endpoint here is the
//     site-pool collector address (informational for now; the agent
//     gets its config from EntryBinding rows).
//
// After creating the row, the detail page probes the collector
// itself so a slow factory doesn't block the form save.

import { useState } from "react";

type FactoryKind = "agent" | "glideinwms";

const KIND_LABELS: Record<FactoryKind, string> = {
  agent:      "Built-in (htgoose-agent remote submitter)",
  glideinwms: "Legacy GlideinWMS factory daemon",
};

const KIND_HINTS: Record<FactoryKind, string> = {
  agent:      "htgoose dispatches submit_glidein tasks to a remote agent that runs condor_submit against the site batch system. Requires per-entry EntryBinding rows.",
  glideinwms: "htgoose discovers entries via glidefactory ads at the collector and advertises glideclient ads back. The factory daemon handles all site-side credentials and submission.",
};

export default function NewFactoryPage() {
  const [name, setName] = useState("");
  const [kind, setKind] = useState<FactoryKind>("glideinwms");
  const [endpoint, setEndpoint] = useState("");
  const [description, setDescription] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    if (!name.trim()) { setError("Name is required."); return; }
    if (!endpoint.trim()) { setError("Collector host is required."); return; }
    setBusy(true);
    try {
      const r = await fetch("/api/v1/factories", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: name.trim(),
          kind,
          endpoint: endpoint.trim(),
          description: description.trim(),
        }),
      });
      if (!r.ok) throw new Error(await r.text());
      const created = await r.json();
      // Detail page runs its own probe; this redirect is the only
      // action — we don't pre-probe here so a slow collector
      // doesn't block the form save.
      window.location.href = `/factories/${created.id}/`;
    } catch (e: any) {
      setError(e?.message || String(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <section className="card">
        <h2 style={{ marginTop: 0 }}>Register factory</h2>
        <p style={{ color: "var(--fg-muted)", margin: 0 }}>
          A factory is the destination htgoose's control loop dispatches
          glidein requests to. Two routing modes are supported; pick the
          one that matches your deployment.
        </p>
      </section>

      <section className="card">
        <form onSubmit={submit}>
          <div className="field">
            <label>Routing mode</label>
            <div role="radiogroup" style={{ display: "flex", flexDirection: "column", gap: "0.4rem" }}>
              {(["glideinwms", "agent"] as const).map((k) => (
                <label key={k} className="checkbox-row" style={{ alignItems: "flex-start" }}>
                  <input
                    type="radio"
                    name="kind"
                    checked={kind === k}
                    onChange={() => setKind(k)}
                    style={{ width: "auto", marginTop: "0.25rem" }}
                  />
                  <span>
                    <div style={{ color: "var(--fg)", fontWeight: 500 }}>{KIND_LABELS[k]}</div>
                    <div style={{ color: "var(--fg-muted)", fontSize: "0.85em" }}>{KIND_HINTS[k]}</div>
                  </span>
                </label>
              ))}
            </div>
          </div>

          <div className="field">
            <label>Display name</label>
            <input
              type="text"
              value={name}
              placeholder={kind === "glideinwms" ? "osg-prod" : "site-fermilab"}
              onChange={(e) => setName(e.target.value)}
            />
            <div className="field-hint">
              Short label used in dropdowns. Lowercase, no spaces is conventional.
            </div>
          </div>

          <div className="field">
            <label>Collector host</label>
            <input
              type="text"
              value={endpoint}
              placeholder={kind === "glideinwms" ? "gfactory-1.osg-htc.org" : "site-cm.example.org"}
              onChange={(e) => setEndpoint(e.target.value)}
            />
            <div className="field-hint">
              {kind === "glideinwms" ? (
                <>
                  Hostname (or <code>host:port</code>) of the factory's collector.
                  Port defaults to <code>9618</code>. Examples:
                  {" "}<code>gfactory-1.osg-htc.org</code>,{" "}
                  <code>cmssrv532.fnal.gov</code>.
                </>
              ) : (
                <>
                  Informational hostname for this site's collector — used by the
                  UI to label the row. The remote agent gets its real connection
                  details from each entry's binding (Site Pool Collector + Token).
                </>
              )}
            </div>
          </div>

          <div className="field">
            <label>Description (optional)</label>
            <input
              type="text"
              value={description}
              placeholder={kind === "glideinwms" ? "OSG production factory" : "Fermilab site agent"}
              onChange={(e) => setDescription(e.target.value)}
            />
          </div>

          {error ? <p style={{ color: "crimson" }}>{error}</p> : null}

          <div style={{ display: "flex", gap: "0.5rem", marginTop: "1rem" }}>
            <button type="submit" className="primary" disabled={busy}>
              {busy ? "Registering…" : "Register factory"}
            </button>
            <a href="/factories/" className="btn">Cancel</a>
          </div>
        </form>
      </section>

      <section className="card">
        <h3 style={{ marginTop: 0 }}>What happens next?</h3>
        <ol style={{ color: "var(--fg-muted)", paddingLeft: "1.25rem" }}>
          <li>The factory row is saved with the collector address and routing mode you picked.</li>
          {kind === "glideinwms" ? (
            <>
              <li>The detail page probes the collector and lists every entry point that's currently advertised.</li>
              <li>You configure auth credentials (per entry's <code>GLIDEIN_SupportedAuthenticationMethod</code>) and an <code>idtoken</code> credential for the frontend→factory cedar handshake.</li>
            </>
          ) : (
            <>
              <li>You declare entry rows for each site resource shape (CPU/memory).</li>
              <li>For each entry, you configure an EntryBinding: which remote-agent client picks up the task + the site-pool collector address + a per-glidein-minted IDTOKEN.</li>
            </>
          )}
        </ol>
      </section>
    </>
  );
}

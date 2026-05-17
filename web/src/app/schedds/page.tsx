"use client";

// Schedds management. A schedd here is a HTCondor schedd htgoose
// queries for idle-job pressure; distinct from /targets/ (factory
// submission endpoints) and /clients/ (remote factory agents). The
// list is the source for the multi-select on the group editor.

import useSWR from "swr";
import { useState } from "react";

const fetcher = (url: string) => fetch(url).then((r) => r.json());

type Schedd = {
  id: string;
  name: string;
  address?: string;
  pool?: string;
};

export default function ScheddsPage() {
  const { data, mutate } = useSWR("/api/v1/schedds", fetcher);
  const schedds: Schedd[] = data?.schedds || [];

  const [adding, setAdding] = useState(false);
  const [draft, setDraft] = useState({ name: "", address: "", pool: "" });
  const [error, setError] = useState<string | null>(null);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    if (!draft.name.trim()) {
      setError("Name is required.");
      return;
    }
    const r = await fetch("/api/v1/schedds", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(draft),
    });
    if (!r.ok) {
      setError((await r.text()) || "Add failed");
      return;
    }
    setDraft({ name: "", address: "", pool: "" });
    setAdding(false);
    mutate();
  }

  return (
    <>
      <section className="card">
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "baseline", gap: "1rem" }}>
          <div>
            <h2 style={{ marginTop: 0 }}>Schedds</h2>
            <p style={{ marginBottom: 0, color: "var(--fg-muted)" }}>
              HTCondor schedds htgoose queries for idle-job pressure.
            </p>
          </div>
          <button className="primary" onClick={() => setAdding(true)} style={{ whiteSpace: "nowrap" }}>
            + Add schedd
          </button>
        </div>
      </section>

      {adding ? (
        <section className="card">
          <h3 style={{ marginTop: 0 }}>Register schedd</h3>
          <form onSubmit={submit}>
            <div className="field">
              <label>Schedd name</label>
              <input
                type="text"
                value={draft.name}
                placeholder="submit-1.cs.wisc.edu"
                onChange={(e) => setDraft({ ...draft, name: e.target.value })}
              />
              <div className="field-hint">
                Use the <code>Name</code> attribute the schedd advertises
                (typically its FQDN). Used as the human label and as the
                lookup key in the collector.
              </div>
            </div>
            <div className="field">
              <label>Sinful address (optional)</label>
              <input
                type="text"
                value={draft.address}
                placeholder="<128.105.244.51:9618?addrs=...>"
                onChange={(e) => setDraft({ ...draft, address: e.target.value })}
              />
              <div className="field-hint">
                Leave blank to look the schedd up via the pool's collector.
                Pin a sinful string here if you've got direct routing /
                want to skip the collector hop.
              </div>
            </div>
            <div className="field">
              <label>Pool (optional)</label>
              <input
                type="text"
                value={draft.pool}
                placeholder="collector.cs.wisc.edu:9618"
                onChange={(e) => setDraft({ ...draft, pool: e.target.value })}
              />
              <div className="field-hint">
                COLLECTOR_HOST to query when looking up the schedd by name.
                Blank uses htgoose's default. Distinguishes two schedds with
                the same name in different pools.
              </div>
            </div>

            {error ? <p style={{ color: "crimson" }}>{error}</p> : null}

            <div style={{ display: "flex", gap: "0.5rem" }}>
              <button type="submit" className="primary">Register</button>
              <button type="button" onClick={() => { setAdding(false); setError(null); }}>
                Cancel
              </button>
            </div>
          </form>
        </section>
      ) : null}

      {!data ? (
        <p>Loading…</p>
      ) : schedds.length === 0 && !adding ? (
        <section className="card" style={{ textAlign: "center", padding: "2.5rem 1rem" }}>
          <h3 style={{ marginTop: 0 }}>No schedds registered</h3>
          <p style={{ color: "var(--fg-muted)", maxWidth: 480, margin: "0 auto" }}>
            Register a schedd to give htgoose somewhere to look for idle
            jobs. Each group selects from the registered schedds.
          </p>
          <p style={{ marginTop: "1.25rem" }}>
            <button className="primary" onClick={() => setAdding(true)}>Add schedd</button>
          </p>
        </section>
      ) : schedds.length > 0 ? (
        <section className="card">
          <table>
            <thead>
              <tr>
                <th>Name</th>
                <th>Address</th>
                <th>Pool</th>
              </tr>
            </thead>
            <tbody>
              {schedds.map((s) => (
                <tr key={s.id}>
                  <td><strong>{s.name}</strong></td>
                  <td><code style={{ fontSize: "0.85rem" }}>{s.address || <span style={{ color: "var(--fg-muted)" }}>via collector</span>}</code></td>
                  <td><code style={{ fontSize: "0.85rem" }}>{s.pool || <span style={{ color: "var(--fg-muted)" }}>default</span>}</code></td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      ) : null}
    </>
  );
}

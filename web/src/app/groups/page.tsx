"use client";

import useSWR from "swr";

const fetcher = (url: string) => fetch(url).then((r) => r.json());

export default function GroupsList() {
  const { data, mutate } = useSWR("/api/v1/groups", fetcher);
  const groups = data?.groups || [];

  // Creation flow lives on its own page (rich editor + live preview);
  // keep this surface a navigation only.
  function gotoCreate() {
    window.location.href = "/groups/new/";
  }

  return (
    <>
      <section className="card">
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: "1rem" }}>
          <div>
            <h2 style={{ marginTop: 0 }}>Groups</h2>
            <p style={{ marginBottom: 0, opacity: 0.8 }}>
              A group pairs <strong>schedds</strong> (jobs) with{" "}
              <strong>factories</strong> (glidein supply).
            </p>
          </div>
          <button onClick={gotoCreate} className="primary" style={{ whiteSpace: "nowrap" }}>+ New group</button>
        </div>
      </section>

      {!data ? (
        <p>Loading…</p>
      ) : groups.length === 0 ? (
        <section className="card" style={{ textAlign: "center", padding: "2.5rem 1rem" }}>
          <h3 style={{ marginTop: 0 }}>No groups yet</h3>
          <p style={{ opacity: 0.75, maxWidth: 480, margin: "0 auto" }}>
            Create your first group to start mapping idle pressure onto factory
            entries. After creating it, link one or more schedds and factories
            from the group's detail page.
          </p>
          <p style={{ marginTop: "1.25rem" }}>
            <button onClick={gotoCreate} className="primary">Create group</button>
          </p>
        </section>
      ) : (
        <section className="card">
          <table>
            <thead>
              <tr>
                <th>Name</th>
                <th>Schedd mode</th>
                <th>Job constraint</th>
                <th style={{ textAlign: "right" }}>Factories</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {groups.map((g: any) => {
                const mode = g.schedd_mode || "all";
                const modeLabel = mode === "all"
                  ? "All in pool"
                  : mode === "manual"
                  ? `Manual (${(g.schedd_names || []).length})`
                  : "Classad filter";
                return (
                  <tr key={g.id}>
                    <td>
                      <a href={`/groups/${g.id}/`}><strong>{g.name}</strong></a>
                      {g.description ? (
                        <div style={{ fontSize: "0.85rem", opacity: 0.7 }}>{g.description}</div>
                      ) : null}
                    </td>
                    <td><span style={{ fontSize: "0.85rem" }}>{modeLabel}</span></td>
                    <td><code style={{ fontSize: "0.8rem" }}>{g.job_constraint}</code></td>
                    <td style={{ textAlign: "right" }}>{(g.factories || []).length}</td>
                    <td>
                      <span style={{
                        display: "inline-block",
                        padding: "0.1rem 0.5rem",
                        borderRadius: "999px",
                        fontSize: "0.75rem",
                        background: g.enabled ? "rgba(63,178,127,0.18)" : "rgba(127,127,127,0.18)",
                        color: g.enabled ? "#1a7549" : "inherit",
                      }}>
                        {g.enabled ? "enabled" : "disabled"}
                      </span>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </section>
      )}
    </>
  );
}

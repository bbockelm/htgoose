"use client";

// Factory list — index of registered GlideinWMS factories. Each row
// is a card linking to /factories/{id}/ which renders the live entry
// browser. Creation moved to /factories/new/ — no more prompt()s.

import useSWR from "swr";

const fetcher = (url: string) => fetch(url).then((r) => r.json());

type FactoryKind = "agent" | "glideinwms";

type Factory = {
  id: string;
  name: string;
  kind?: FactoryKind | string; // server omits when empty (schema default = "agent")
  endpoint?: string;
  description?: string;
  credential_count?: number;
};

function KindBadge({ kind }: { kind?: string }) {
  // Default empty/missing kind to "agent" to match the schema default.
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

export default function Factories() {
  const { data } = useSWR("/api/v1/factories", fetcher);
  const factories: Factory[] = data?.factories || [];

  return (
    <>
      <section className="card">
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: "1rem" }}>
          <div>
            <h2 style={{ marginTop: 0 }}>Factories</h2>
            <p style={{ marginBottom: 0, color: "var(--fg-muted)" }}>
              External GlideinWMS factories htgoose can request glideins from.
            </p>
          </div>
          <a className="btn primary" href="/factories/new/" style={{ whiteSpace: "nowrap", textDecoration: "none" }}>
            + Register factory
          </a>
        </div>
      </section>

      {!data ? (
        <p>Loading…</p>
      ) : factories.length === 0 ? (
        <section className="card" style={{ textAlign: "center", padding: "2.5rem 1rem" }}>
          <h3 style={{ marginTop: 0 }}>No factories registered</h3>
          <p style={{ color: "var(--fg-muted)", maxWidth: 520, margin: "0 auto" }}>
            Register a GlideinWMS factory by hostname — for example{" "}
            <code>gfactory-1.osg-htc.org</code> — and htgoose will populate
            its entry points by querying the factory's collector.
          </p>
          <p style={{ marginTop: "1.25rem" }}>
            <a className="btn primary" href="/factories/new/" style={{ textDecoration: "none" }}>
              Register factory
            </a>
          </p>
        </section>
      ) : (
        <section className="card">
          <table>
            <thead>
              <tr>
                <th>Name</th>
                <th>Kind</th>
                <th>Collector host</th>
                <th>Credentials</th>
                <th>Description</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {factories.map((f) => {
                const credCount = f.credential_count ?? 0;
                return (
                  <tr key={f.id}>
                    <td>
                      <a href={`/factories/${f.id}/`}><strong>{f.name}</strong></a>
                    </td>
                    <td>
                      <KindBadge kind={f.kind} />
                    </td>
                    <td>
                      {f.endpoint
                        ? <code style={{ fontSize: "0.85rem" }}>{f.endpoint}</code>
                        : <span style={{ color: "crimson", fontSize: "0.85rem" }}>not set</span>}
                    </td>
                    <td>
                      {credCount > 0 ? (
                        <span style={{
                          display: "inline-block", padding: "0.1rem 0.55rem",
                          borderRadius: 999, fontSize: "0.78rem", fontWeight: 600,
                          background: "rgba(63,178,127,0.18)", color: "#1a7549",
                        }}>
                          {credCount} configured
                        </span>
                      ) : (
                        <span style={{
                          display: "inline-block", padding: "0.1rem 0.55rem",
                          borderRadius: 999, fontSize: "0.78rem", fontWeight: 600,
                          background: "var(--brand-50)", color: "var(--brand-700)",
                          border: "1px solid var(--brand-600)",
                        }}>
                          ⚠ none configured
                        </span>
                      )}
                    </td>
                    <td style={{ color: "var(--fg-muted)" }}>{f.description || ""}</td>
                    <td>
                      <a href={`/factories/${f.id}/`}>View entries →</a>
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

"use client";

import useSWR from "swr";

const fetcher = (url: string) => fetch(url).then((r) => r.json());

export default function Home() {
  const { data: whoami } = useSWR("/api/v1/whoami", fetcher);
  const { data: groups } = useSWR("/api/v1/groups", fetcher);

  return (
    <>
      <section className="card">
        <h2>Welcome</h2>
        <p>
          htgoose provisions glideins into a target HTCondor pool, either via
          a GlideinWMS factory or by launching them directly.
        </p>
        {whoami?.authenticated ? (
          <p>
            Signed in as <strong>{whoami.display_name || whoami.email}</strong>
            {whoami.roles?.length ? <> (roles: {whoami.roles.join(", ")})</> : null}
          </p>
        ) : (
          <p>
            <a href="/api/v1/auth/login">Sign in with SSO</a>
          </p>
        )}
      </section>

      <section className="card">
        <h2>Groups</h2>
        {!groups ? (
          <p>Loading…</p>
        ) : (groups.groups || []).length === 0 ? (
          <p>No groups defined yet. Create one to begin matching jobs to factories.</p>
        ) : (
          <table>
            <thead>
              <tr><th>Name</th><th>Description</th><th>Schedd mode</th><th>Factories</th></tr>
            </thead>
            <tbody>
              {groups.groups.map((g: any) => {
                const m = g.schedd_mode || "all";
                const label = m === "all" ? "all in pool"
                  : m === "manual" ? `manual (${(g.schedd_names || []).length})`
                  : "filter";
                return (
                  <tr key={g.id}>
                    <td><a href={`/groups/${g.id}/`}>{g.name}</a></td>
                    <td>{g.description}</td>
                    <td>{label}</td>
                    <td>{(g.factories || []).length}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </section>
    </>
  );
}

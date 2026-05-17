"use client";

import { useEffect, useState } from "react";
import useSWR from "swr";
import {
  BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer, CartesianGrid,
} from "recharts";
import GroupEditor from "../../../components/GroupEditor";
import ChatPanel from "../../../components/ChatPanel";

const fetcher = (url: string) => fetch(url).then((r) => r.json());

// Pulls the real group ID out of the URL pathname. The static export
// uses the SPA placeholder "_" for the dynamic segment, so we can't
// rely on Next's useParams() to give us the actual id — that always
// returns "_". Falls back to "" before the browser has hydrated.
function useGroupIdFromPath(): string {
  const [id, setId] = useState("");
  useEffect(() => {
    const segs = window.location.pathname.replace(/\/+$/, "").split("/");
    setId(segs[segs.length - 1] || "");
  }, []);
  return id;
}

export default function GroupDetailClient() {
  const id = useGroupIdFromPath();
  const [editing, setEditing] = useState(false);
  const { data: group, mutate: refreshGroup } = useSWR(id ? `/api/v1/groups/${id}` : null, fetcher);
  const { data: pressure } = useSWR(id && !editing ? `/api/v1/groups/${id}/pressure` : null, fetcher, {
    refreshInterval: 30_000,
  });

  if (!id || !group) return <p>Loading…</p>;

  if (editing) {
    return (
      <>
        <GroupEditor
          initial={group}
          onSaved={() => { setEditing(false); refreshGroup(); }}
        />
        <div style={{ marginTop: "1.25rem" }}>
          <ChatPanel contextHint="Need help refining this group?" />
        </div>
      </>
    );
  }

  const cpuHistogram = Object.entries(pressure?.jobs_by_cpus || {})
    .map(([cpus, n]) => ({ cpus: `${cpus} CPU`, jobs: Number(n) }))
    .sort((a, b) => parseInt(a.cpus) - parseInt(b.cpus));

  const entryBars = (pressure?.entries || []).map((e: any) => ({
    name: `${e.factory_name}/${e.entry_name}`,
    matches: e.matches,
  }));

  return (
    <>
      <section className="card">
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "baseline", gap: "1rem" }}>
          <h2 style={{ marginTop: 0 }}>{group.name}</h2>
          <button onClick={() => setEditing(true)}>Edit</button>
        </div>
        <p>{group.description || <em>(no description)</em>}</p>
        <p>
          <strong>Job constraint:</strong> <code>{group.job_constraint}</code>
          <br />
          <strong>Schedd selection:</strong>{" "}
          {group.schedd_mode === "manual"
            ? <>manual — <code>{(group.schedd_names || []).join(", ") || "(none)"}</code></>
            : group.schedd_mode === "expression"
            ? <>filter — <code>{group.schedd_expression || "(empty)"}</code></>
            : <>all schedds in pool</>}
          <br />
          <strong>Factories:</strong> {(group.factories || []).map((f: any) => f.name).join(", ") || "(none)"}
        </p>
      </section>

      <section className="card">
        <h2>Pressure</h2>
        {!pressure ? (
          <p>Loading…</p>
        ) : (
          <>
            <p>
              <strong>{pressure.jobs_total}</strong> idle job(s) across {(group.schedds || []).length} schedd(s).{" "}
              <strong>{pressure.unmatched_jobs}</strong> match no factory entry.
            </p>
            {pressure.schedd_errors?.length ? (
              <ul>
                {pressure.schedd_errors.map((e: string, i: number) => (
                  <li key={i} style={{ color: "crimson" }}>{e}</li>
                ))}
              </ul>
            ) : null}
            <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "1rem" }}>
              <div>
                <h3>Jobs by requested CPUs</h3>
                <ResponsiveContainer width="100%" height={220}>
                  <BarChart data={cpuHistogram}>
                    <CartesianGrid strokeDasharray="3 3" />
                    <XAxis dataKey="cpus" />
                    <YAxis allowDecimals={false} />
                    <Tooltip />
                    <Bar dataKey="jobs" fill="#6691f7" />
                  </BarChart>
                </ResponsiveContainer>
              </div>
              <div>
                <h3>Matches per factory entry</h3>
                <ResponsiveContainer width="100%" height={220}>
                  <BarChart data={entryBars}>
                    <CartesianGrid strokeDasharray="3 3" />
                    <XAxis dataKey="name" interval={0} angle={-25} height={70} textAnchor="end" />
                    <YAxis allowDecimals={false} />
                    <Tooltip />
                    <Bar dataKey="matches" fill="#3fb27f" />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          </>
        )}
      </section>
      <ChatPanel contextHint={`Ask about pressure on “${group.name}”…`} />
    </>
  );
}

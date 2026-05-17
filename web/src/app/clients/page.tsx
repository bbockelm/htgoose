"use client";

import useSWR from "swr";
import { useState } from "react";

const fetcher = (url: string) => fetch(url).then((r) => r.json());

type Client = {
  id: string;
  target_id?: string;
  target_name?: string;
  name: string;
  mode: string;
  status: "pending" | "online" | "offline" | "error";
  last_seen?: string;
  remote_user: string;
  remote_host: string;
  remote_os: string;
  remote_arch: string;
  agent_version: string;
  agent_checksum: string;
  status_detail: string;
  created_at: string;
  updated_at: string;
};

const STATUS_COLOR: Record<Client["status"], string> = {
  online: "rgba(63,178,127,0.18)",
  pending: "rgba(245,196,55,0.18)",
  offline: "rgba(127,127,127,0.18)",
  error: "rgba(220,53,69,0.18)",
};
// offlineReason pulls a human-readable reason from status_detail. The
// sweepers write {"offline_reason":"..."}; dial failures write
// {"last_error":"..."}. Returns "" when neither is present.
function offlineReason(statusDetail?: string): string {
  if (!statusDetail) return "";
  try {
    const obj = JSON.parse(statusDetail);
    if (typeof obj.offline_reason === "string") return obj.offline_reason;
    if (typeof obj.last_error === "string") return obj.last_error;
  } catch {
    // fall through
  }
  return "";
}

const STATUS_FG: Record<Client["status"], string> = {
  online: "#1a7549",
  pending: "#856404",
  offline: "#5c5c5c",
  error: "#a00",
};

export default function Clients() {
  const { data, mutate } = useSWR<{ clients: Client[] }>(
    "/api/v1/factory/clients",
    fetcher,
    { refreshInterval: 5000 },
  );
  const clients = data?.clients || [];

  return (
    <>
      <section className="card">
        <h2 style={{ marginTop: 0 }}>Remote clients</h2>
        <p style={{ marginBottom: 0, opacity: 0.8 }}>
          Remote-agent processes htgoose has reached. Click a row for
          live details.
        </p>
      </section>

      {!data ? (
        <p>Loading…</p>
      ) : clients.length === 0 ? (
        <section
          className="card"
          style={{ textAlign: "center", padding: "2.5rem 1rem" }}
        >
          <h3 style={{ marginTop: 0 }}>No clients yet</h3>
          <p style={{ opacity: 0.75, maxWidth: 540, margin: "0 auto" }}>
            Create a <a href="/targets/">target</a> and dial it (ssh-mode) or
            paste the bootstrap snippet (manual-mode) to bring up an agent.
            The agent will appear here as soon as it calls back.
          </p>
        </section>
      ) : (
        <div style={{ display: "grid", gap: "0.5rem" }}>
          {clients.map((c) => (
            <ClientRow key={c.id} client={c} onChange={mutate} />
          ))}
        </div>
      )}
    </>
  );
}

function ClientRow({
  client,
  onChange,
}: {
  client: Client;
  onChange: () => void;
}) {
  const [expanded, setExpanded] = useState(false);
  // Dial state stays in the row so multiple clients can dial in
  // parallel without stepping on one shared spinner. Only the
  // most recent attempt's outcome is kept; clicking Dial again
  // overwrites it.
  const [dialing, setDialing] = useState(false);
  const [dialErr, setDialErr] = useState<string | null>(null);
  const [dialedAt, setDialedAt] = useState<number | null>(null);

  // Dialable means: ssh-mode (manual-mode clients are hand-
  // launched, there's no factory→host SSH) AND we know which
  // target to dial (offline clients can be parented to a target
  // that's since been deleted; this is the rare bad case).
  const canDial = client.mode === "ssh" && !!client.target_id;

  async function deleteClient() {
    if (!confirm(`Remove client ${client.name || client.id}?`)) return;
    await fetch(`/api/v1/factory/clients/${client.id}`, { method: "DELETE" });
    onChange();
  }

  // dial fires the same POST the targets page does. The actual
  // event stream + keyboard-interactive prompts (the xterm-style
  // pane) live on /targets/; we surface a "View live events"
  // link instead of duplicating the whole DialTerminal component
  // here. After kicking off we refresh the clients list so the
  // status pill flips from offline→pending→online without the
  // operator having to wait for the next 5s SWR refresh.
  async function dial() {
    if (!client.target_id) return;
    setDialing(true);
    setDialErr(null);
    setDialedAt(null);
    try {
      const r = await fetch(
        `/api/v1/factory/targets/${client.target_id}/dial`,
        { method: "POST" },
      );
      if (!r.ok) {
        const body = await r.json().catch(() => ({}));
        throw new Error(body.error || `HTTP ${r.status}`);
      }
      setDialedAt(Date.now());
      onChange();
    } catch (e: any) {
      setDialErr(e?.message || String(e));
    } finally {
      setDialing(false);
    }
  }

  return (
    <section className="card" style={{ padding: "0.75rem 1rem" }}>
      <header
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          gap: "1rem",
          cursor: "pointer",
        }}
        onClick={() => setExpanded((e) => !e)}
      >
        <div style={{ display: "flex", alignItems: "center", gap: "0.75rem" }}>
          <span style={{ width: "1rem", textAlign: "center" }}>
            {expanded ? "▼" : "▶"}
          </span>
          <span
            style={{
              display: "inline-block",
              padding: "0.1rem 0.5rem",
              borderRadius: "999px",
              fontSize: "0.75rem",
              background: STATUS_COLOR[client.status],
              color: STATUS_FG[client.status],
              whiteSpace: "nowrap",
            }}
          >
            {client.status}
          </span>
          <div>
            <div style={{ fontWeight: 600 }}>
              {client.name || <em>(no hostname)</em>}{" "}
              <span style={{ fontSize: "0.8rem", opacity: 0.6 }}>
                [{client.mode}]
              </span>
            </div>
            <div style={{ fontSize: "0.8rem", opacity: 0.7 }}>
              {client.remote_user}@{client.remote_host} ·{" "}
              {client.remote_os}/{client.remote_arch}
              {client.target_name && (
                <>
                  {" · target "}
                  <strong>{client.target_name}</strong>
                </>
              )}
            </div>
            {(client.status === "offline" || client.status === "error") &&
              offlineReason(client.status_detail) && (
                <div
                  style={{
                    fontSize: "0.75rem",
                    color: client.status === "error" ? "#a00" : "#666",
                    fontStyle: "italic",
                  }}
                >
                  {offlineReason(client.status_detail)}
                </div>
              )}
          </div>
        </div>
        <div style={{ display: "flex", alignItems: "center", gap: "0.6rem", fontSize: "0.8rem", opacity: 0.9 }}>
          <span style={{ opacity: 0.7 }}>
            last seen{" "}
            {client.last_seen
              ? new Date(client.last_seen).toLocaleString()
              : "never"}
          </span>
          {canDial && (
            <span
              onClick={(e) => e.stopPropagation()}
              style={{ display: "flex", alignItems: "center", gap: "0.4rem" }}
            >
              <button
                onClick={dial}
                disabled={dialing}
                title="Re-dial the SSH-mode target this client lives on. Live events appear on the Targets page."
              >
                {dialing ? "Dialing…" : "Dial now"}
              </button>
              {dialErr && (
                <span style={{ color: "var(--err, #c00)" }}>{dialErr}</span>
              )}
              {dialedAt && !dialErr && (
                <span style={{ color: "var(--ok, #198754)" }}>
                  dial sent ·{" "}
                  <a href={`/targets/`} style={{ textDecoration: "underline" }}>
                    view live events
                  </a>
                </span>
              )}
            </span>
          )}
        </div>
      </header>

      {expanded && (
        <div style={{ marginTop: "1rem", display: "grid", gap: "0.75rem" }}>
          <dl
            style={{
              display: "grid",
              gridTemplateColumns: "max-content 1fr",
              columnGap: "1rem",
              rowGap: "0.25rem",
              margin: 0,
              fontSize: "0.85rem",
            }}
          >
            <dt style={{ opacity: 0.7 }}>Agent ID</dt>
            <dd style={{ margin: 0, fontFamily: "monospace" }}>{client.id}</dd>
            <dt style={{ opacity: 0.7 }}>Agent version</dt>
            <dd style={{ margin: 0 }}>{client.agent_version || "?"}</dd>
            <dt style={{ opacity: 0.7 }}>Agent checksum</dt>
            <dd style={{ margin: 0, fontFamily: "monospace" }}>
              {client.agent_checksum
                ? client.agent_checksum.slice(0, 16) + "…"
                : "?"}
            </dd>
            <dt style={{ opacity: 0.7 }}>Created</dt>
            <dd style={{ margin: 0 }}>
              {new Date(client.created_at).toLocaleString()}
            </dd>
            <dt style={{ opacity: 0.7 }}>Updated</dt>
            <dd style={{ margin: 0 }}>
              {new Date(client.updated_at).toLocaleString()}
            </dd>
          </dl>
          <details>
            <summary style={{ cursor: "pointer", opacity: 0.8 }}>
              status_detail (raw JSON)
            </summary>
            <pre
              style={{
                background: "#f4f4f4",
                padding: "0.5rem",
                fontSize: "0.8rem",
                overflow: "auto",
                margin: "0.5rem 0 0 0",
              }}
            >
              {(() => {
                try {
                  return JSON.stringify(
                    JSON.parse(client.status_detail || "{}"),
                    null,
                    2,
                  );
                } catch {
                  return client.status_detail;
                }
              })()}
            </pre>
          </details>
          <div>
            <button onClick={deleteClient} style={{ color: "#a00" }}>
              Remove client
            </button>
          </div>
        </div>
      )}
    </section>
  );
}

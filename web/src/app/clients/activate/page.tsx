"use client";

// Operator-facing activation page. The agent prints a URL of the form
//
//   http://<htgoose>/clients/activate?user_code=XXXX-YYYY
//
// at startup. The operator opens it, sees who's asking and from
// where, optionally overrides the target binding, and clicks
// Approve. The page's underlying POST hits
// /api/v1/factory/device-codes/{user_code}/approve, which flips the
// pending row to `approved`. The agent's own /clients/activate
// poll picks up the API key from there.
//
// Security model recap: the device_code (long random) is what
// actually grants the API key, and is held only by the agent. The
// user_code in this URL just lets the operator FIND the pending
// request in the UI. So even if this URL leaks, an attacker who
// follows it still needs an admin session AND can never harvest
// the API key — only the agent can consume the approval.

import useSWR, { mutate } from "swr";
import { useEffect, useState, Suspense } from "react";
import { useSearchParams } from "next/navigation";

const fetcher = async (url: string) => {
  const r = await fetch(url);
  if (!r.ok) {
    const body = await r.json().catch(() => ({}));
    throw new Error(body.error || `HTTP ${r.status}`);
  }
  return r.json();
};

type DeviceCode = {
  device_code: string; // NOTE: not returned to the operator UI for the unapproved row in practice — see security note
  user_code: string;
  client_id: string;
  status: "pending" | "approved" | "consumed" | "denied";
  approved_by?: string;
  target_id?: string;
  created_at: string;
  expires_at: string;
};

type Client = {
  id: string;
  target_id?: string;
  target_name?: string;
  name: string;
  mode: string;
  status: string;
  remote_user: string;
  remote_host: string;
  remote_os: string;
  remote_arch: string;
  agent_version: string;
};

type Target = {
  id: string;
  name: string;
  mode: string;
};

// normaliseUserCode mirrors the server's tolerant input handling:
// strip spaces, uppercase, optionally re-insert the hyphen so a
// pasted "cxwh fxjd" still finds the row.
function normaliseUserCode(s: string): string {
  const compact = s.replace(/[\s-]/g, "").toUpperCase();
  if (compact.length === 8) return `${compact.slice(0, 4)}-${compact.slice(4)}`;
  return compact;
}

export default function ActivatePage() {
  return (
    <Suspense fallback={<section className="card">Loading…</section>}>
      <ActivateInner />
    </Suspense>
  );
}

function ActivateInner() {
  const params = useSearchParams();
  const urlCode = params.get("user_code") || "";
  const [input, setInput] = useState(urlCode);
  const [code, setCode] = useState(normaliseUserCode(urlCode));
  // Keep the URL code as the active lookup whenever it changes
  // (operator might paste a different URL into the same tab).
  useEffect(() => {
    if (urlCode) {
      setInput(urlCode);
      setCode(normaliseUserCode(urlCode));
    }
  }, [urlCode]);

  function lookup(e: React.FormEvent) {
    e.preventDefault();
    setCode(normaliseUserCode(input));
  }

  return (
    <>
      <section className="card">
        <h2 style={{ marginTop: 0 }}>Approve remote-agent activation</h2>
        <p style={{ opacity: 0.8, marginBottom: 0 }}>
          A remote agent has asked to join your factory. Enter the user
          code it printed (or follow the link it gave you) to see who's
          calling, then approve or deny. The agent will hold a long
          random <code>device_code</code> separately — you never see or
          handle that secret, and only the agent itself can consume the
          approval.
        </p>
      </section>

      <section className="card">
        <form
          onSubmit={lookup}
          style={{ display: "flex", gap: "0.5rem", alignItems: "center", flexWrap: "wrap" }}
        >
          <label
            style={{
              display: "grid",
              gap: "0.25rem",
              flex: "1 1 18rem",
              minWidth: "12rem",
            }}
          >
            <span>User code</span>
            <input
              value={input}
              onChange={(e) => setInput(e.target.value)}
              placeholder="XXXX-YYYY"
              autoFocus
              style={{
                fontFamily: "monospace",
                fontSize: "1.1rem",
                padding: "0.4rem 0.6rem",
                letterSpacing: "0.1em",
              }}
            />
          </label>
          <button type="submit" style={{ marginTop: "1.25rem" }}>
            Look up
          </button>
        </form>
      </section>

      {code && <ApprovalPanel code={code} />}
    </>
  );
}

function ApprovalPanel({ code }: { code: string }) {
  const { data: dc, error } = useSWR<DeviceCode>(
    `/api/v1/factory/device-codes/${encodeURIComponent(code)}`,
    fetcher,
    { refreshInterval: 3000 },
  );

  if (error) {
    // The likely auth-failure case: the operator opened the URL
    // without being signed in. The factory's RequireAdmin
    // middleware returns 401/403 — we surface that with a path
    // back to login.
    const msg = String(error.message || error);
    const isAuth =
      msg.toLowerCase().includes("auth") ||
      msg.toLowerCase().includes("admin");
    return (
      <section className="card">
        <h3 style={{ marginTop: 0 }}>Cannot look up code</h3>
        <p style={{ color: "#a00", margin: 0 }}>{msg}</p>
        {isAuth && (
          <p style={{ marginTop: "0.5rem" }}>
            <a href="/api/v1/auth/login">Sign in</a> to approve activation
            requests.
          </p>
        )}
      </section>
    );
  }
  if (!dc) {
    return <section className="card">Loading…</section>;
  }
  return <ApprovalView dc={dc} />;
}

function ApprovalView({ dc }: { dc: DeviceCode }) {
  const { data: client } = useSWR<Client>(
    `/api/v1/factory/clients/${dc.client_id}`,
    fetcher,
  );
  const { data: targetData } = useSWR<{ targets: Target[] }>(
    "/api/v1/factory/targets",
    fetcher,
  );
  const targets = targetData?.targets || [];
  const [targetOverride, setTargetOverride] = useState<string>("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");

  const expires = new Date(dc.expires_at);
  const expired = !Number.isNaN(expires.getTime()) && expires.getTime() < Date.now();

  async function approve() {
    setBusy(true);
    setErr("");
    try {
      const resp = await fetch(
        `/api/v1/factory/device-codes/${encodeURIComponent(dc.user_code)}/approve`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(targetOverride ? { target_id: targetOverride } : {}),
        },
      );
      if (!resp.ok) {
        const j = await resp.json().catch(() => ({}));
        throw new Error(j.error || `HTTP ${resp.status}`);
      }
      // Force a refresh of the device-code row so the panel switches
      // to the "approved" state without waiting for the next poll.
      await mutate(
        `/api/v1/factory/device-codes/${encodeURIComponent(dc.user_code)}`,
      );
    } catch (e: any) {
      setErr(String(e?.message || e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="card">
      <h3 style={{ marginTop: 0 }}>
        <code>{dc.user_code}</code>{" "}
        <StatusPill status={dc.status} expired={expired} />
      </h3>

      {client ? (
        <dl style={{ display: "grid", gridTemplateColumns: "max-content 1fr", gap: "0.2rem 0.75rem", fontSize: "0.9rem" }}>
          <dt style={{ opacity: 0.65 }}>From host</dt>
          <dd style={{ margin: 0 }}>
            <code>
              {client.remote_user}@{client.remote_host}
            </code>
          </dd>
          <dt style={{ opacity: 0.65 }}>OS / Arch</dt>
          <dd style={{ margin: 0 }}>
            <code>
              {client.remote_os}/{client.remote_arch}
            </code>
          </dd>
          <dt style={{ opacity: 0.65 }}>Agent version</dt>
          <dd style={{ margin: 0 }}>
            <code>{client.agent_version || "(unknown)"}</code>
          </dd>
          {client.target_name && (
            <>
              <dt style={{ opacity: 0.65 }}>Pre-bound target</dt>
              <dd style={{ margin: 0 }}>
                <code>{client.target_name}</code>
              </dd>
            </>
          )}
        </dl>
      ) : (
        <p style={{ opacity: 0.6 }}>Looking up agent details…</p>
      )}

      <p style={{ fontSize: "0.8rem", opacity: 0.65, marginTop: "0.5rem" }}>
        Expires {expires.toLocaleString()}.
      </p>

      {dc.status === "pending" && !expired && (
        <div style={{ marginTop: "0.75rem" }}>
          {targets.length > 0 && (
            <label
              style={{ display: "grid", gap: "0.25rem", marginBottom: "0.75rem", maxWidth: "30rem" }}
            >
              <span>
                Override target binding (optional)
                <span style={{ opacity: 0.65 }}>
                  {client?.target_name
                    ? ` — agent registered with "${client.target_name}"`
                    : " — agent didn't pre-select one"}
                </span>
              </span>
              <select
                value={targetOverride}
                onChange={(e) => setTargetOverride(e.target.value)}
                style={{ padding: "0.35rem 0.5rem" }}
              >
                <option value="">
                  {client?.target_name
                    ? `(keep "${client.target_name}")`
                    : "(don't bind to a target)"}
                </option>
                {targets.map((t) => (
                  <option key={t.id} value={t.id}>
                    {t.name} ({t.mode})
                  </option>
                ))}
              </select>
            </label>
          )}
          <div style={{ display: "flex", gap: "0.5rem", alignItems: "center" }}>
            <button onClick={approve} disabled={busy}>
              {busy ? "Approving…" : "Approve activation"}
            </button>
            <a href="/clients/" style={{ fontSize: "0.85rem" }}>
              View all clients
            </a>
          </div>
          {err && (
            <p style={{ color: "#a00", marginTop: "0.5rem" }}>{err}</p>
          )}
        </div>
      )}

      {dc.status === "approved" && (
        <div
          style={{
            marginTop: "0.75rem",
            padding: "0.5rem 0.75rem",
            background: "#e6f4ea",
            border: "1px solid #34a853",
            borderRadius: 6,
            fontSize: "0.9rem",
          }}
        >
          <strong>Approved.</strong> The agent will pick up the API key
          on its next poll (within a few seconds). You can leave this
          page — the agent's stdout will show the activation completing.
        </div>
      )}

      {dc.status === "consumed" && (
        <div
          style={{
            marginTop: "0.75rem",
            padding: "0.5rem 0.75rem",
            background: "#e8f0fe",
            border: "1px solid #4285f4",
            borderRadius: 6,
            fontSize: "0.9rem",
          }}
        >
          <strong>Already activated.</strong> The agent has consumed
          this code; nothing more to do.{" "}
          <a href="/clients/">Go to clients</a> to see it heartbeat.
        </div>
      )}

      {(dc.status === "denied" || expired) && (
        <div
          style={{
            marginTop: "0.75rem",
            padding: "0.5rem 0.75rem",
            background: "#fce8e6",
            border: "1px solid #d93025",
            borderRadius: 6,
            fontSize: "0.9rem",
          }}
        >
          <strong>{expired ? "Expired." : "Denied."}</strong>{" "}
          Ask the agent operator to re-run the bootstrap snippet to
          mint a fresh code.
        </div>
      )}
    </section>
  );
}

function StatusPill({
  status,
  expired,
}: {
  status: DeviceCode["status"];
  expired: boolean;
}) {
  const label = expired && status === "pending" ? "expired" : status;
  const colour: Record<string, [string, string]> = {
    pending: ["#fff3cd", "#856404"],
    approved: ["#d4edda", "#155724"],
    consumed: ["#cce5ff", "#004085"],
    denied: ["#f8d7da", "#721c24"],
    expired: ["#e2e3e5", "#383d41"],
  };
  const [bg, fg] = colour[label] || colour.expired;
  return (
    <span
      style={{
        background: bg,
        color: fg,
        padding: "0.1rem 0.45rem",
        borderRadius: 4,
        fontSize: "0.75rem",
        fontWeight: 500,
        verticalAlign: "middle",
      }}
    >
      {label}
    </span>
  );
}

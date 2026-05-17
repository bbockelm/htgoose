"use client";

import useSWR from "swr";
import * as React from "react";
import { useEffect, useMemo, useState } from "react";

const fetcher = (url: string) => fetch(url).then((r) => r.json());

type Target = {
  id: string;
  name: string;
  description: string;
  mode: "ssh" | "manual";
  enabled: boolean;
  creator_id?: string;
  creator_name?: string;
  ssh_host?: string;
  ssh_port?: number;
  ssh_user?: string;
  proxy_jump?: string;
  // batch_config is preserved on the DB row for compatibility but
  // no longer surfaced anywhere: per-shape config lives on
  // factory_target_shapes. Marked optional so future API responses
  // can drop the field without breaking the type.
  batch_config?: string;
  created_at: string;
};

export default function Targets() {
  const { data, mutate } = useSWR<{ targets: Target[] }>(
    "/api/v1/factory/targets",
    fetcher,
  );
  const targets = data?.targets || [];
  const [creating, setCreating] = useState(false);

  return (
    <>
      <section className="card">
        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: "1rem",
          }}
        >
          <div>
            <h2 style={{ marginTop: 0 }}>Targets</h2>
            <p style={{ marginBottom: 0, opacity: 0.8 }}>
              Batch-system endpoints htgoose can submit glideins to.
              <strong> ssh-mode</strong> targets are dialed from here;{" "}
              <strong>manual-mode</strong> targets are launched by an
              operator with a one-time bootstrap snippet.
            </p>
          </div>
          <button
            onClick={() => setCreating(true)}
            style={{ whiteSpace: "nowrap" }}
          >
            + New target
          </button>
        </div>
      </section>

      {creating && (
        <CreateTargetForm
          onCancel={() => setCreating(false)}
          onCreated={() => {
            setCreating(false);
            mutate();
          }}
        />
      )}

      {!data ? (
        <p>Loading…</p>
      ) : targets.length === 0 && !creating ? (
        <section
          className="card"
          style={{ textAlign: "center", padding: "2.5rem 1rem" }}
        >
          <h3 style={{ marginTop: 0 }}>No targets registered</h3>
          <p style={{ opacity: 0.75, maxWidth: 540, margin: "0 auto" }}>
            Register a target to point htgoose at a batch-system endpoint. For
            SSH-mode targets, upload a private key or password so htgoose can
            dial the login host. For manual-mode targets, paste the bootstrap
            snippet on the login node to launch the agent.
          </p>
        </section>
      ) : (
        <div style={{ display: "grid", gap: "1rem" }}>
          {targets.map((t) => (
            <TargetCard key={t.id} target={t} onChange={mutate} />
          ))}
        </div>
      )}
    </>
  );
}

function CreateTargetForm(props: {
  onCancel: () => void;
  onCreated: () => void;
}) {
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [mode, setMode] = useState<"ssh" | "manual">("ssh");
  const [sshHost, setSshHost] = useState("");
  const [sshPort, setSshPort] = useState(22);
  const [sshUser, setSshUser] = useState("");
  const [proxyJump, setProxyJump] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setSubmitting(true);
    setError(null);
    // batch_config is intentionally omitted: the field is still on
    // the Target row in the DB (CreateTarget defaults it to "{}"),
    // but nothing actually reads it — per-shape config lives on
    // factory_target_shapes. The UI used to expose it as a
    // textarea; that was confusing operators who thought it
    // configured the batch system.
    const resp = await fetch("/api/v1/factory/targets", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name,
        description,
        mode,
        enabled: true,
        ssh_host: mode === "ssh" ? sshHost : "",
        ssh_port: mode === "ssh" ? sshPort : 0,
        ssh_user: mode === "ssh" ? sshUser : "",
        proxy_jump: mode === "ssh" ? proxyJump : "",
      }),
    });
    setSubmitting(false);
    if (!resp.ok) {
      const body = await resp.json().catch(() => ({}));
      setError(body.error || `HTTP ${resp.status}`);
      return;
    }
    props.onCreated();
  }

  // labelStyle puts the label-text on its own line above the input.
  // inputStyle makes every input fill the form's column so the
  // visual edges of every field line up regardless of label width
  // or input type.
  const labelStyle: React.CSSProperties = {
    display: "grid",
    gap: "0.25rem",
  };
  const inputStyle: React.CSSProperties = {
    width: "100%",
    boxSizing: "border-box",
    padding: "0.35rem 0.5rem",
  };
  const helpStyle: React.CSSProperties = {
    fontSize: "0.75rem",
    opacity: 0.65,
    display: "block",
    marginTop: "0.25rem",
  };

  return (
    <section className="card">
      <h3 style={{ marginTop: 0 }}>New target</h3>
      <form
        onSubmit={submit}
        style={{ display: "grid", gap: "0.75rem", maxWidth: 600 }}
      >
        <label style={labelStyle}>
          <span>Name</span>
          <input
            style={inputStyle}
            value={name}
            onChange={(e) => setName(e.target.value)}
            required
          />
        </label>
        <label style={labelStyle}>
          <span>Description</span>
          <input
            style={inputStyle}
            value={description}
            onChange={(e) => setDescription(e.target.value)}
          />
        </label>
        <label style={labelStyle}>
          <span>Mode</span>
          <select
            style={inputStyle}
            value={mode}
            onChange={(e) => setMode(e.target.value as any)}
          >
            <option value="ssh">ssh — htgoose dials the login host</option>
            <option value="manual">manual — agent hand-launched on host</option>
          </select>
        </label>
        {mode === "ssh" && (
          <>
            <label style={labelStyle}>
              <span>SSH host</span>
              <input
                style={inputStyle}
                value={sshHost}
                onChange={(e) => setSshHost(e.target.value)}
                placeholder="login.example.org"
                required
              />
            </label>
            <label style={labelStyle}>
              <span>SSH port</span>
              <input
                style={inputStyle}
                type="number"
                value={sshPort}
                onChange={(e) =>
                  setSshPort(parseInt(e.target.value, 10) || 22)
                }
              />
            </label>
            <label style={labelStyle}>
              <span>SSH user</span>
              <input
                style={inputStyle}
                value={sshUser}
                onChange={(e) => setSshUser(e.target.value)}
                required
              />
            </label>
            <label style={labelStyle}>
              <span>Proxy jump (optional)</span>
              <input
                style={inputStyle}
                value={proxyJump}
                onChange={(e) => setProxyJump(e.target.value)}
                placeholder="bastion.example.org  (or user@h1,user@h2)"
              />
              <span style={helpStyle}>
                OpenSSH ProxyJump spec: comma-separated{" "}
                <code>[user@]host[:port]</code> hops the factory tunnels
                through to reach the target. Same auth methods (agent, stored
                creds) are offered at every hop.
              </span>
            </label>
            <p style={{ opacity: 0.75, fontSize: "0.85rem", margin: 0 }}>
              No credential is required to create the target. After creating,
              expand it to upload a key/password, or rely on the daemon's SSH
              agent / live keyboard-interactive prompts.
            </p>
          </>
        )}
        {mode === "manual" && (
          <p style={{ opacity: 0.75, fontSize: "0.85rem", margin: 0 }}>
            After creating, expand the target to copy a one-time bootstrap
            snippet. Run it on the remote host — the agent will connect back
            via device-code activation.
          </p>
        )}
        {error && <p style={{ color: "#a00" }}>{error}</p>}
        <div style={{ display: "flex", gap: "0.5rem" }}>
          <button type="submit" disabled={submitting}>
            {submitting ? "Creating…" : "Create target"}
          </button>
          <button type="button" onClick={props.onCancel}>
            Cancel
          </button>
        </div>
      </form>
    </section>
  );
}

type AgentKey = {
  type: string;
  comment: string;
  fingerprint: string;
};
type AgentInfo = {
  configured: boolean;
  socket?: string;
  keys: AgentKey[];
  error?: string;
};

function TargetCard({
  target,
  onChange,
}: {
  target: Target;
  onChange: () => void;
}) {
  const [expanded, setExpanded] = useState(false);
  const [credKind, setCredKind] = useState<
    "private_key" | "private_key_passphrase" | "password"
  >("private_key");
  const [credValue, setCredValue] = useState("");
  const [busy, setBusy] = useState(false);
  const [snippet, setSnippet] = useState<string | null>(null);
  const [snippetCopied, setSnippetCopied] = useState(false);

  async function copySnippet() {
    if (!snippet) return;
    try {
      await navigator.clipboard.writeText(snippet);
      setSnippetCopied(true);
      setTimeout(() => setSnippetCopied(false), 1500);
    } catch {
      // navigator.clipboard requires a secure context (https or
      // localhost). When it fails we leave the user to triple-click
      // and copy by hand — same fallback the ProbeReportPanel's
      // copyJSON uses.
    }
  }

  const { data: credData, mutate: mutateCreds } = useSWR<{ kinds: string[] }>(
    expanded ? `/api/v1/factory/targets/${target.id}/credentials` : null,
    fetcher,
  );
  const { data: agentInfo } = useSWR<AgentInfo>(
    expanded && target.mode === "ssh"
      ? "/api/v1/factory/ssh-agent/keys"
      : null,
    fetcher,
  );

  // Surface live status of the placeholder client for ssh-mode targets.
  const { data: clientsData, mutate: mutateClients } = useSWR<{
    clients: Array<{
      id: string;
      target_id?: string;
      status: string;
      last_seen?: string;
      status_detail?: string;
    }>;
  }>(target.mode === "ssh" ? "/api/v1/factory/clients" : null, fetcher, {
    refreshInterval: 3000,
  });
  const sshClient = (clientsData?.clients || []).find(
    (c) => c.target_id === target.id,
  );

  const [dialing, setDialing] = useState(false);
  const [dialError, setDialError] = useState<string | null>(null);

  type DialPrompt = {
    session_id: string;
    host: string;
    user: string;
    instruction: string;
    questions: string[];
    echos: boolean[];
  };
  type DialEvent = {
    kind: string;
    time: string;
    host?: string;
    message?: string;
    method?: string;
    prompt?: DialPrompt;
  };
  const [dialEvents, setDialEvents] = useState<DialEvent[]>([]);
  const [pendingPrompt, setPendingPrompt] = useState<DialPrompt | null>(null);
  const [promptAnswers, setPromptAnswers] = useState<string[]>([]);
  // activeQ tracks which question of a multi-question keyboard-
  // interactive prompt the user is currently typing into. Reset
  // to 0 whenever a new prompt arrives. Enter on the active row
  // either advances the cursor to the next question or POSTs all
  // answers if we just finished the last one.
  const [activeQ, setActiveQ] = useState(0);
  // committedPromptLines holds the rolled-up scrollback text for
  // *previously* submitted prompts so the terminal pane keeps the
  // history visible (just like an xterm would) even after the
  // interactive form is gone. Each entry is one rendered line.
  const [committedPromptLines, setCommittedPromptLines] =
    useState<string[]>([]);
  // promptSubmitting flips true on Enter and back to false when
  // the POST to /dial/answer resolves. Used to render a one-line
  // "submitting answer…" placeholder where the live prompt used
  // to be — without it, the operator sees the prompt freeze for
  // up to a few seconds while the agent forwards the answer
  // upstream and SSH responds.
  const [promptSubmitting, setPromptSubmitting] = useState(false);

  function subscribeDialStream() {
    const es = new EventSource(
      `/api/v1/factory/targets/${target.id}/dial/events`,
    );
    es.onmessage = (ev) => {
      try {
        const parsed: DialEvent = JSON.parse(ev.data);
        setDialEvents((prev) => [...prev, parsed]);
        if (parsed.kind === "auth.prompt" && parsed.prompt) {
          setPendingPrompt(parsed.prompt);
          setPromptAnswers(parsed.prompt.questions.map(() => ""));
          setActiveQ(0);
        }
        if (parsed.kind === "auth.prompt.resolved") {
          // Either the operator just answered (mostly redundant
          // with the synchronous clear in submitPromptAnswers) or
          // we just reconnected mid-dial and the history replay
          // delivered an answered auth.prompt followed by this
          // sentinel. Either way the live prompt should go away.
          setPendingPrompt(null);
          setPromptAnswers([]);
          setActiveQ(0);
          setPromptSubmitting(false);
        }
        if (
          parsed.kind === "dial.success" ||
          parsed.kind === "dial.error" ||
          parsed.kind === "agent.exited"
        ) {
          mutateClients();
        }
      } catch {
        // ignore non-JSON heartbeats
      }
    };
    es.addEventListener("end", () => es.close());
    es.onerror = () => {
      // Surface the disconnect inline so a silent SSE failure can't
      // leave the user staring at a blank "pending" pill.
      if (es.readyState === EventSource.CLOSED) {
        setDialEvents((prev) => [
          ...prev,
          {
            kind: "info",
            time: new Date().toISOString(),
            message: "dial-events stream disconnected",
          },
        ]);
      }
      es.close();
    };
    return () => es.close();
  }

  async function dialNow() {
    setDialing(true);
    setDialError(null);
    setDialEvents([]);
    setPendingPrompt(null);
    // POST first so the server-side DialSession is registered before
    // we subscribe — avoids the SSE 404-before-session race.
    try {
      const resp = await fetch(`/api/v1/factory/targets/${target.id}/dial`, {
        method: "POST",
      });
      if (!resp.ok) {
        const body = await resp.json().catch(() => ({}));
        setDialError(body.error || `HTTP ${resp.status}`);
        setDialing(false);
        return;
      }
    } catch (e: any) {
      setDialError(e?.message || String(e));
      setDialing(false);
      return;
    }
    subscribeDialStream();
    setDialing(false);
    mutateClients();
  }

  // submitPromptAnswers POSTs the (possibly multi-question) answer
  // set back to the dial session. Takes the answer array as a
  // parameter so a per-question Enter handler can pass its
  // freshly-mutated copy without waiting for setState to flush.
  //
  // Visual contract: the live prompt UI disappears the instant
  // Enter is pressed, replaced by a single "submitting…" line
  // until the POST resolves. The committed scrollback shows the
  // operator what they typed (or just the prompt text for non-
  // echoing rows) so a real-terminal "I see what I just did"
  // feel survives the network round-trip.
  async function submitPromptAnswers(answers: string[]) {
    if (!pendingPrompt) return;
    const session = pendingPrompt;

    // Roll the just-answered prompt into the terminal's scrollback
    // so the operator still sees "Password: " etc. after the
    // active form disappears. Non-echoing answers are intentionally
    // not committed to the scrollback in any form — a real xterm
    // shows the password line as just "Password:" after Enter, no
    // characters and no asterisks.
    const promptHist: string[] = [];
    if (session.instruction.trim()) {
      for (const line of session.instruction.split("\n")) {
        promptHist.push(line);
      }
    }
    session.questions.forEach((q, i) => {
      const echo = !!session.echos[i];
      promptHist.push(echo ? `${q}${answers[i] ?? ""}` : q);
    });
    setCommittedPromptLines((prev) => [...prev, ...promptHist]);

    // Clear the live prompt *before* the network call. The
    // scrollback already captured what the operator typed; the
    // "submitting…" indicator below lets them see that the keypress
    // landed even though the POST hasn't finished yet.
    setPendingPrompt(null);
    setPromptAnswers([]);
    setActiveQ(0);
    setPromptSubmitting(true);

    try {
      const resp = await fetch(
        `/api/v1/factory/targets/${target.id}/dial/answer`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            session_id: session.session_id,
            answers,
          }),
        },
      );
      if (!resp.ok) {
        const body = await resp.json().catch(() => ({}));
        setDialError(body.error || `HTTP ${resp.status}`);
      }
    } finally {
      setPromptSubmitting(false);
    }
  }

  async function uploadCred(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    await fetch(`/api/v1/factory/targets/${target.id}/credentials`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ kind: credKind, value: credValue }),
    });
    setBusy(false);
    setCredValue("");
    mutateCreds();
  }

  async function deleteCred(kind: string) {
    if (!confirm(`Remove ${kind} for ${target.name}?`)) return;
    await fetch(`/api/v1/factory/targets/${target.id}/credentials/${kind}`, {
      method: "DELETE",
    });
    mutateCreds();
  }

  async function getSnippet() {
    const resp = await fetch(
      `/api/v1/factory/targets/${target.id}/bootstrap-snippet`,
      { method: "POST" },
    );
    const body = await resp.json();
    setSnippet(body.snippet);
  }

  async function deleteTarget() {
    if (!confirm(`Delete target ${target.name}?`)) return;
    await fetch(`/api/v1/factory/targets/${target.id}`, { method: "DELETE" });
    onChange();
  }

  return (
    <section className="card">
      <header
        style={{
          display: "flex",
          justifyContent: "space-between",
          gap: "1rem",
          alignItems: "center",
        }}
      >
        <div
          style={{ cursor: "pointer", flex: 1 }}
          onClick={() => setExpanded((e) => !e)}
        >
          <h3 style={{ margin: 0 }}>
            {target.name}{" "}
            <span style={{ fontSize: "0.8rem", opacity: 0.6 }}>
              [{target.mode}]
            </span>
            {target.mode === "ssh" && sshClient && (
              <span
                style={{
                  marginLeft: "0.5rem",
                  fontSize: "0.75rem",
                  padding: "0.1rem 0.5rem",
                  borderRadius: "999px",
                  background:
                    sshClient.status === "online"
                      ? "rgba(63,178,127,0.18)"
                      : sshClient.status === "error"
                        ? "rgba(220,53,69,0.18)"
                        : "rgba(127,127,127,0.18)",
                  color:
                    sshClient.status === "online"
                      ? "#1a7549"
                      : sshClient.status === "error"
                        ? "#a00"
                        : "#5c5c5c",
                }}
              >
                {sshClient.status}
              </span>
            )}
          </h3>
          <div style={{ fontSize: "0.85rem", opacity: 0.7 }}>
            {target.description}{" "}
            {target.mode === "ssh" && (
              <span>
                — {target.ssh_user}@{target.ssh_host}:{target.ssh_port}
                {target.proxy_jump && (
                  <span style={{ opacity: 0.85 }}>
                    {" "}
                    · via <code>{target.proxy_jump}</code>
                  </span>
                )}
              </span>
            )}
          </div>
          <div style={{ fontSize: "0.75rem", opacity: 0.6 }}>
            created by{" "}
            {target.creator_name ? (
              <strong>{target.creator_name}</strong>
            ) : (
              <em>(unknown)</em>
            )}
          </div>
        </div>
        {target.mode === "ssh" && (
          <button
            onClick={dialNow}
            disabled={dialing}
            style={{ whiteSpace: "nowrap" }}
            title="Open the SSH session, stage the remote agent, and start the heartbeat."
          >
            {dialing
              ? "Dialing…"
              : sshClient?.status === "online"
                ? "Re-dial"
                : "Dial now"}
          </button>
        )}
        <div
          style={{ cursor: "pointer" }}
          onClick={() => setExpanded((e) => !e)}
        >
          {expanded ? "▼" : "▶"}
        </div>
      </header>
      {dialError && (
        <p style={{ color: "#a00", marginTop: "0.5rem", marginBottom: 0 }}>
          dial failed: {dialError}
        </p>
      )}
      {sshClient &&
        (sshClient.status === "error" || sshClient.status === "offline") &&
        sshClient.status_detail &&
        (() => {
          let reason = "";
          try {
            const obj = JSON.parse(sshClient.status_detail);
            reason = obj.last_error || obj.offline_reason || "";
          } catch {
            reason = sshClient.status_detail;
          }
          if (!reason) return null;
          const isError = sshClient.status === "error";
          return (
            <p
              style={{
                color: isError ? "#a00" : "#666",
                marginTop: "0.5rem",
                marginBottom: 0,
                fontSize: "0.85rem",
                fontStyle: isError ? "normal" : "italic",
              }}
            >
              {isError ? "last error: " : "offline: "}
              {reason}
            </p>
          );
        })()}

      {(dialing || dialEvents.length > 0 || pendingPrompt || promptSubmitting) && (
        <div style={{ marginTop: "1rem" }}>
          <h4 style={{ margin: "0 0 0.5rem 0" }}>Dial activity</h4>
          <DialTerminal
            dialing={dialing}
            dialEvents={dialEvents}
            committedPromptLines={committedPromptLines}
            pendingPrompt={pendingPrompt}
            promptSubmitting={promptSubmitting}
            activeQ={activeQ}
            answers={promptAnswers}
            onAnswerChange={(i, v) => {
              setPromptAnswers((prev) => {
                const copy = [...prev];
                copy[i] = v;
                return copy;
              });
            }}
            onAdvance={() => {
              if (!pendingPrompt) return;
              const last = pendingPrompt.questions.length - 1;
              if (activeQ < last) {
                setActiveQ(activeQ + 1);
              } else {
                void submitPromptAnswers(promptAnswers);
              }
            }}
          />
        </div>
      )}

      {expanded && (
        <div style={{ marginTop: "1rem", display: "grid", gap: "1rem" }}>
          {target.mode === "ssh" && (
            <details
              // Default the section open until a successful connection
              // exists; once the client is online there's rarely a
              // reason to look at credentials again.
              open={sshClient?.status !== "online"}
            >
              <summary
                style={{
                  cursor: "pointer",
                  fontSize: "1rem",
                  fontWeight: 600,
                  margin: "0 0 0.5rem 0",
                }}
              >
                Authentication
                {sshClient?.status === "online" && (
                  <span
                    style={{
                      marginLeft: "0.5rem",
                      fontSize: "0.75rem",
                      fontWeight: 400,
                      opacity: 0.65,
                    }}
                  >
                    (collapsed — connection is online)
                  </span>
                )}
              </summary>
              <p style={{ marginTop: 0, opacity: 0.75, fontSize: "0.85rem" }}>
                Credentials are optional. The factory tries methods in this
                order: SSH agent → stored key → stored password →
                keyboard-interactive prompts. Leave everything blank if
                you intend to log in by hand each time (the dial UI will
                ask you for any prompts the server raises).
              </p>

              <h5 style={{ margin: "0.75rem 0 0.25rem 0" }}>SSH agent</h5>
              {!agentInfo ? (
                <p style={{ opacity: 0.6, fontSize: "0.85rem" }}>checking…</p>
              ) : !agentInfo.configured ? (
                <p style={{ opacity: 0.7, fontSize: "0.85rem" }}>
                  No SSH agent reachable to the daemon. Set
                  <code> HTGOOSE_FACTORY_SSH_AGENT_SOCK </code> in the
                  HTCondor config, or ensure <code>SSH_AUTH_SOCK</code> is
                  inherited by the htgoose process.
                </p>
              ) : agentInfo.error ? (
                <p style={{ color: "#a00", fontSize: "0.85rem" }}>
                  Agent at <code>{agentInfo.socket}</code> unreachable:{" "}
                  {agentInfo.error}
                </p>
              ) : agentInfo.keys.length === 0 ? (
                <p style={{ opacity: 0.7, fontSize: "0.85rem" }}>
                  Agent at <code>{agentInfo.socket}</code> reachable but
                  holds no keys.
                </p>
              ) : (
                <div style={{ fontSize: "0.85rem" }}>
                  <p style={{ margin: "0 0 0.25rem 0", opacity: 0.7 }}>
                    Agent at <code>{agentInfo.socket}</code> ·{" "}
                    {agentInfo.keys.length} key
                    {agentInfo.keys.length === 1 ? "" : "s"} (will be offered
                    automatically on dial)
                  </p>
                  <ul style={{ margin: 0, paddingLeft: "1.25rem" }}>
                    {agentInfo.keys.map((k) => (
                      <li key={k.fingerprint}>
                        <code>{k.type}</code>{" "}
                        <span style={{ fontFamily: "monospace", fontSize: "0.8rem" }}>
                          {k.fingerprint}
                        </span>{" "}
                        {k.comment && (
                          <span style={{ opacity: 0.7 }}>· {k.comment}</span>
                        )}
                      </li>
                    ))}
                  </ul>
                </div>
              )}

              <h5 style={{ margin: "1rem 0 0.25rem 0" }}>
                Stored credentials
              </h5>
              <ul style={{ margin: 0 }}>
                {(credData?.kinds || []).length === 0 && (
                  <li style={{ opacity: 0.6 }}>
                    <em>none uploaded</em>
                  </li>
                )}
                {(credData?.kinds || []).map((k) => (
                  <li key={k}>
                    <code>{credKindLabel(k)}</code>{" "}
                    <button onClick={() => deleteCred(k)}>delete</button>
                  </li>
                ))}
              </ul>
              <CredentialUploadForm
                credKind={credKind}
                credValue={credValue}
                setCredKind={setCredKind}
                setCredValue={setCredValue}
                busy={busy}
                onSubmit={uploadCred}
              />
            </details>
          )}
          {target.mode === "manual" && (
            <div>
              <h4 style={{ margin: "0 0 0.5rem 0" }}>Bootstrap snippet</h4>
              <p style={{ marginTop: 0, opacity: 0.75 }}>
                Paste this single line on the target's login node. It downloads
                htgoose and launches the agent in device-code activation mode.
              </p>
              {!snippet ? (
                <button onClick={getSnippet}>Generate snippet</button>
              ) : (
                <div>
                  <div
                    style={{
                      display: "flex",
                      gap: "0.5rem",
                      marginBottom: "0.4rem",
                      alignItems: "center",
                    }}
                  >
                    <button
                      type="button"
                      onClick={copySnippet}
                      style={{ fontSize: "0.8rem" }}
                    >
                      {snippetCopied ? "Copied" : "Copy"}
                    </button>
                    <button
                      type="button"
                      onClick={() => setSnippet(null)}
                      style={{ fontSize: "0.8rem" }}
                      title="Discard and regenerate (e.g. after the target ID has changed)"
                    >
                      Regenerate
                    </button>
                  </div>
                  <pre
                    style={{
                      background: "#f4f4f4",
                      padding: "0.75rem",
                      // Wrap long bash one-liners inside the box
                      // instead of horizontally overflowing the
                      // card. pre-wrap preserves the script's own
                      // line breaks; overflowWrap: anywhere lets
                      // the long URL token break mid-string. The
                      // copy button below copies the *original*
                      // unbroken text, so the wrap is purely
                      // visual.
                      whiteSpace: "pre-wrap",
                      overflowWrap: "anywhere",
                      fontSize: "0.85rem",
                      margin: 0,
                    }}
                  >
                    {snippet}
                  </pre>
                </div>
              )}
            </div>
          )}
          {target.mode === "ssh" && (
            <ProbeReportPanel targetID={target.id} />
          )}
          {target.mode === "ssh" && (
            <ShapesPanel targetID={target.id} />
          )}
          <div>
            <button onClick={deleteTarget} style={{ color: "#a00" }}>
              Delete target
            </button>
          </div>
        </div>
      )}
    </section>
  );
}

// ---- probe report -----------------------------------------------------

type ProbeSummary = {
  batchSystem: string;
  batchBinaries: string[];
  osLabel: string;
  arch: string;
  cpuModel: string;
  memoryGB: number;
  home: string;
  scratch: string;
  sharedFS: string;
  partitions: PartitionRow[];
  accounts: string[];
  defaultAccount: string;
  // accountsByPartition[partition] = list of accounts valid on that
  // partition (only populated when associations carry a partition).
  accountsByPartition: Record<string, string[]>;
  // sacctmgr was reachable and explicitly returned no accounts —
  // this is a "your user has no SLURM associations" situation, not
  // "we couldn't ask". The form surfaces a warning so the operator
  // knows to chase site admin before futzing with the shape.
  accountsProbed: boolean;
  noAccountsForUser: boolean;
  accountsProbedUser: string;
  gpus: string;
  hasReport: boolean;
};

type PartitionRow = {
  name: string;
  nodes: string;
  cpus: string;
  memory: string;
  gres: string;
  timelimit: string;
  isDefault: boolean;
};

function summarizeProbe(report: any): ProbeSummary {
  const p = (report?.probes || {}) as Record<string, any>;
  const detect = p["batch.detect"]?.data || {};
  let bs = "";
  let bins: string[] = [];
  for (const sys of ["slurm", "htcondor", "pbs", "lsf", "sge"]) {
    if (detect[sys]?.present) {
      bs = sys;
      bins = Object.keys(detect[sys]?.binaries || {});
      break;
    }
  }
  const host = p.host?.data || {};
  const osLabel =
    host.os_release?.PRETTY_NAME ||
    host.os_release?.NAME ||
    host.uname ||
    report?.agent?.os ||
    "";
  const arch = report?.agent?.arch || host.goarch || "";
  const cpu = p.cpu?.data || {};
  const memKB = p.memory?.data?.total_kb || 0;
  const fs = p.filesystem?.data || {};
  const gpu = p["gpu.nvidia"]?.data;
  let gpus = "";
  if (gpu?.available && Array.isArray(gpu.devices) && gpu.devices.length > 0) {
    gpus = `${gpu.devices.length} × ${gpu.devices[0].name}`;
  }
  let partitions: PartitionRow[] = [];
  const slurm = p["batch.slurm"]?.data;
  if (slurm?.partitions) {
    partitions = slurm.partitions.map((pp: any) => ({
      name: pp.partition,
      nodes: pp.nodes,
      cpus: pp.cpus,
      memory: pp.memory,
      gres: pp.gres,
      timelimit: pp.timelimit,
      isDefault: pp.default === "true",
    }));
  }
  const acctProbe = p["batch.slurm.accounts"];
  const acctData = acctProbe?.data || {};
  const accounts: string[] = Array.isArray(acctData.accounts) ? acctData.accounts : [];
  const defaultAccount: string =
    typeof acctData.default_account === "string" ? acctData.default_account : "";
  const accountsByPartition: Record<string, string[]> = {};
  const assocs = Array.isArray(acctData.associations) ? acctData.associations : [];
  for (const a of assocs) {
    const part = a.partition;
    const acct = a.account;
    if (!part || !acct) continue;
    if (!accountsByPartition[part]) accountsByPartition[part] = [];
    if (!accountsByPartition[part].includes(acct)) {
      accountsByPartition[part].push(acct);
    }
  }
  const accountsProbed =
    !!acctProbe && acctProbe.ok === true && acctData.present === true;
  const noAccountsForUser =
    accountsProbed && accounts.length === 0 && !defaultAccount;
  return {
    batchSystem: bs,
    batchBinaries: bins,
    osLabel,
    arch,
    cpuModel: cpu.model || "",
    memoryGB: memKB > 0 ? Math.round((memKB / 1024 / 1024) * 10) / 10 : 0,
    home: fs.home || "",
    scratch: fs.scratch || "",
    sharedFS: fs.home_df?.filesystem || "",
    partitions,
    accounts,
    defaultAccount,
    accountsByPartition,
    accountsProbed,
    noAccountsForUser,
    accountsProbedUser: typeof acctData.user === "string" ? acctData.user : "",
    gpus,
    hasReport: !!report && Object.keys(p).length > 0,
  };
}

function acctUser(s: ProbeSummary): string {
  return s.accountsProbedUser || "$USER";
}

function Chip({
  label,
  value,
  emphasis,
}: {
  label: string;
  value: string;
  emphasis?: boolean;
}) {
  return (
    <span
      style={{
        display: "inline-block",
        padding: "0.2rem 0.55rem",
        borderRadius: 4,
        background: emphasis ? "#e3f0ff" : "#f0f0f0",
        fontSize: "0.78rem",
        marginRight: "0.4rem",
        marginBottom: "0.3rem",
      }}
    >
      <span style={{ opacity: 0.65 }}>{label}: </span>
      <strong style={{ fontFamily: "monospace" }}>{value}</strong>
    </span>
  );
}

// credKindLabel renders the wire-format credential kind as a
// human-friendly label.
function credKindLabel(kind: string): string {
  switch (kind) {
    case "private_key":
      return "Private key";
    case "private_key_passphrase":
      return "Private-key passphrase";
    case "password":
      return "Password";
    default:
      return kind;
  }
}

function credKindFormHints(kind: string): {
  label: string;
  placeholder: string;
  rows: number;
} {
  switch (kind) {
    case "private_key":
      return {
        label: "Private key (PEM / OpenSSH)",
        placeholder:
          "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA…\n-----END OPENSSH PRIVATE KEY-----",
        rows: 8,
      };
    case "private_key_passphrase":
      return {
        label: "Passphrase for the stored private key",
        placeholder: "passphrase used to decrypt the uploaded private key",
        rows: 1,
      };
    case "password":
      return {
        label: "Login password",
        placeholder: "single line; offered as the SSH `password` auth method",
        rows: 1,
      };
    default:
      return { label: "Value", placeholder: "", rows: 2 };
  }
}

function CredentialUploadForm({
  credKind,
  credValue,
  setCredKind,
  setCredValue,
  busy,
  onSubmit,
}: {
  credKind: "private_key" | "private_key_passphrase" | "password";
  credValue: string;
  setCredKind: (
    k: "private_key" | "private_key_passphrase" | "password",
  ) => void;
  setCredValue: (v: string) => void;
  busy: boolean;
  onSubmit: (e: React.FormEvent) => Promise<void> | void;
}) {
  const hints = credKindFormHints(credKind);
  return (
    <form
      onSubmit={onSubmit}
      style={{ display: "grid", gap: "0.5rem", marginTop: "0.75rem" }}
    >
      <label>
        Kind
        <select
          value={credKind}
          onChange={(e) =>
            setCredKind(
              e.target.value as "private_key" | "private_key_passphrase" | "password",
            )
          }
          style={{ marginLeft: "0.4rem" }}
        >
          <option value="private_key">private_key</option>
          <option value="private_key_passphrase">private_key_passphrase</option>
          <option value="password">password</option>
        </select>
      </label>
      <label>
        {hints.label}
        <textarea
          value={credValue}
          onChange={(e) => setCredValue(e.target.value)}
          placeholder={hints.placeholder}
          rows={hints.rows}
          required
          style={{
            width: "100%",
            fontFamily: credKind === "private_key" ? "monospace" : "inherit",
            fontSize: "0.85rem",
          }}
        />
      </label>
      <button type="submit" disabled={busy}>
        Upload credential
      </button>
    </form>
  );
}

function ProbeReportPanel({ targetID }: { targetID: string }) {
  const { data, mutate } = useSWR<{ report: any; updated?: string }>(
    `/api/v1/factory/targets/${targetID}/probe-report`,
    fetcher,
    { refreshInterval: 5000 },
  );
  const [copied, setCopied] = useState(false);
  // "idle" | "queued" | "error". We don't track a "running" state
  // explicitly — once the task is queued the SWR refresh picks up
  // the new report whenever the agent finishes; the operator sees
  // the (updated …) timestamp tick. baselineUpdated lets us tell
  // when the report actually changed so we can flip the indicator
  // back to idle.
  const [runState, setRunState] = useState<"idle" | "queued" | "error">("idle");
  const [runErr, setRunErr] = useState<string>("");
  const [baselineUpdated, setBaselineUpdated] = useState<string | undefined>();
  // When the report's `updated` field changes after a queued run,
  // flip back to idle.
  if (
    runState === "queued" &&
    data?.updated &&
    baselineUpdated &&
    data.updated !== baselineUpdated
  ) {
    // Set during render — useState updaters during render are
    // valid in React for this pattern (it re-renders once, then
    // settles).
    setRunState("idle");
    setBaselineUpdated(undefined);
  }

  async function rerunProbe() {
    setRunErr("");
    try {
      const resp = await fetch(
        `/api/v1/factory/targets/${targetID}/run-probe`,
        { method: "POST" },
      );
      if (!resp.ok) {
        const j = await resp.json().catch(() => ({}));
        setRunErr(j.error || `HTTP ${resp.status}`);
        setRunState("error");
        return;
      }
      // Capture the current updated-stamp so the indicator can
      // notice when the new report lands.
      setBaselineUpdated(data?.updated);
      setRunState("queued");
      // Speed up the first SWR pickup; otherwise the operator
      // waits up to 5s before the panel notices.
      setTimeout(() => mutate(), 1000);
    } catch (e: any) {
      setRunErr(String(e?.message || e));
      setRunState("error");
    }
  }

  if (!data || !data.report || Object.keys(data.report).length === 0) {
    return (
      <div>
        <h4 style={{ margin: "0 0 0.5rem 0" }}>Probe report</h4>
        <p style={{ opacity: 0.6, fontSize: "0.85rem" }}>
          The remote agent posts a probe report on startup (host, batch
          system, partitions, GPUs, etc). Dial the target to populate this.
        </p>
        <button
          type="button"
          onClick={rerunProbe}
          disabled={runState === "queued"}
          style={{ fontSize: "0.8rem" }}
        >
          {runState === "queued" ? "Queued…" : "Re-run probe"}
        </button>
        {runErr && (
          <span style={{ color: "#a00", marginLeft: "0.5rem", fontSize: "0.8rem" }}>
            {runErr}
          </span>
        )}
      </div>
    );
  }
  const report = data.report;
  const s = summarizeProbe(report);

  async function copyJSON() {
    try {
      await navigator.clipboard.writeText(JSON.stringify(report, null, 2));
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      /* ignored */
    }
  }

  return (
    <div>
      <h4 style={{ margin: "0 0 0.25rem 0", display: "flex", alignItems: "baseline", gap: "0.5rem", flexWrap: "wrap" }}>
        <span>Probe report</span>
        {data.updated && (
          <span style={{ fontSize: "0.75rem", opacity: 0.6, fontWeight: 400 }}>
            (updated {new Date(data.updated).toLocaleString()})
          </span>
        )}
        <button
          type="button"
          onClick={rerunProbe}
          disabled={runState === "queued"}
          title="Queue a fresh probe run on the remote agent. The agent will re-detect partitions, accounts, GPUs, etc., and POST a new report."
          style={{ fontSize: "0.75rem", padding: "0.1rem 0.5rem" }}
        >
          {runState === "queued" ? "Queued…" : "Re-run probe"}
        </button>
        {runErr && (
          <span style={{ color: "#a00", fontSize: "0.75rem", fontWeight: 400 }}>
            {runErr}
          </span>
        )}
      </h4>
      <div style={{ marginTop: "0.25rem" }}>
        {s.batchSystem && (
          <Chip label="batch" value={s.batchSystem} emphasis />
        )}
        {s.osLabel && <Chip label="os" value={s.osLabel} />}
        {s.arch && <Chip label="arch" value={s.arch} />}
        {s.cpuModel && <Chip label="cpu" value={s.cpuModel} />}
        {s.memoryGB > 0 && (
          <Chip label="mem" value={`${s.memoryGB} GB`} />
        )}
        {s.gpus && <Chip label="gpu" value={s.gpus} />}
      </div>
      {s.batchSystem === "slurm" && s.noAccountsForUser && (
        <div
          style={{
            marginTop: "0.5rem",
            padding: "0.5rem 0.75rem",
            background: "#fff3cd",
            border: "1px solid #f0c060",
            borderRadius: 6,
            fontSize: "0.85rem",
          }}
        >
          <strong>No SLURM accounts for this user.</strong>{" "}
          <span style={{ opacity: 0.85 }}>
            <code>sacctmgr</code> reports zero associations — submissions
            with <code>-A</code> will fail and submissions without
            <code> -A</code> will fail too if the site has accounting
            enforcement on. Contact the site admin to get an association
            (e.g. <code>sacctmgr add user {acctUser(s)} account=…</code>).
          </span>
        </div>
      )}
      {s.batchSystem === "slurm" && !s.accountsProbed && (
        <div
          style={{
            marginTop: "0.5rem",
            fontSize: "0.8rem",
            opacity: 0.7,
          }}
        >
          <code>sacctmgr</code> was not reachable on the remote host;
          if the site enforces accounting you'll need to set the account
          on each shape manually.
        </div>
      )}
      {(s.home || s.scratch || s.sharedFS) && (
        <div style={{ fontSize: "0.85rem", marginTop: "0.25rem" }}>
          {s.home && (
            <div>
              <span style={{ opacity: 0.65 }}>home:</span>{" "}
              <code>{s.home}</code>
            </div>
          )}
          {s.scratch && (
            <div>
              <span style={{ opacity: 0.65 }}>scratch:</span>{" "}
              <code>{s.scratch}</code>
            </div>
          )}
          {s.sharedFS && (
            <div>
              <span style={{ opacity: 0.65 }}>shared fs:</span>{" "}
              <code>{s.sharedFS}</code>
            </div>
          )}
          {s.accounts.length > 0 && (
            <div>
              <span style={{ opacity: 0.65 }}>accounts:</span>{" "}
              {s.accounts.map((a, i) => (
                <span key={a}>
                  {i > 0 ? ", " : ""}
                  <code>{a}</code>
                  {a === s.defaultAccount && (
                    <span style={{ opacity: 0.6 }}> (default)</span>
                  )}
                </span>
              ))}
            </div>
          )}
        </div>
      )}
      {s.partitions.length > 0 && (
        <details style={{ marginTop: "0.5rem" }}>
          <summary
            style={{
              cursor: "pointer",
              fontSize: "0.8rem",
              opacity: 0.75,
            }}
          >
            partitions ({s.partitions.length})
          </summary>
          <div
            style={{
              marginTop: "0.3rem",
              maxHeight: "16rem",
              overflow: "auto",
              border: "1px solid #eee",
              borderRadius: 4,
            }}
          >
            <table
              style={{
                width: "100%",
                fontSize: "0.8rem",
                borderCollapse: "collapse",
              }}
            >
              <thead
                style={{
                  position: "sticky",
                  top: 0,
                  background: "#fafafa",
                  zIndex: 1,
                }}
              >
                <tr style={{ textAlign: "left", borderBottom: "1px solid #ddd" }}>
                  <th style={{ padding: "0.2rem 0.4rem" }}>name</th>
                  <th style={{ padding: "0.2rem 0.4rem" }}>nodes</th>
                  <th style={{ padding: "0.2rem 0.4rem" }}>cpus</th>
                  <th style={{ padding: "0.2rem 0.4rem" }}>memory</th>
                  <th style={{ padding: "0.2rem 0.4rem" }}>gres</th>
                  <th style={{ padding: "0.2rem 0.4rem" }}>walltime</th>
                </tr>
              </thead>
              <tbody>
                {s.partitions.map((p) => (
                  <tr
                    key={p.name}
                    style={{
                      borderBottom: "1px solid #f0f0f0",
                      background: p.isDefault ? "#fcf6e6" : undefined,
                    }}
                  >
                    <td style={{ padding: "0.15rem 0.4rem" }}>
                      <code>{p.name}</code>
                      {p.isDefault && (
                        <span style={{ opacity: 0.6, marginLeft: "0.3rem" }}>
                          (default)
                        </span>
                      )}
                    </td>
                    <td style={{ padding: "0.15rem 0.4rem" }}>{p.nodes}</td>
                    <td style={{ padding: "0.15rem 0.4rem" }}>{p.cpus}</td>
                    <td style={{ padding: "0.15rem 0.4rem" }}>{p.memory}</td>
                    <td style={{ padding: "0.15rem 0.4rem" }}>
                      {p.gres && p.gres !== "(null)" ? p.gres : "—"}
                    </td>
                    <td style={{ padding: "0.15rem 0.4rem" }}>{p.timelimit}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </details>
      )}
      <details style={{ marginTop: "0.5rem" }}>
        <summary
          style={{
            cursor: "pointer",
            fontSize: "0.8rem",
            opacity: 0.75,
          }}
        >
          Raw report JSON
        </summary>
        <div style={{ marginTop: "0.4rem" }}>
          <button
            type="button"
            onClick={copyJSON}
            style={{ marginBottom: "0.4rem" }}
          >
            {copied ? "Copied" : "Copy JSON"}
          </button>
          <pre
            style={{
              margin: 0,
              fontSize: "0.75rem",
              background: "#1f1f1f",
              color: "#d6d6d6",
              padding: "0.5rem",
              borderRadius: 6,
              overflow: "auto",
              maxHeight: "20rem",
              whiteSpace: "pre-wrap",
              wordBreak: "break-word",
              overflowWrap: "anywhere",
              maxWidth: "100%",
            }}
          >
            {JSON.stringify(data.report, null, 2)}
          </pre>
        </div>
      </details>
    </div>
  );
}

// ---- shapes -----------------------------------------------------------

type Shape = {
  id: string;
  target_id: string;
  name: string;
  description: string;
  enabled: boolean;
  batch_system?: string;
  submit_command?: string;
  queue?: string;
  account?: string;
  cpus: number;
  memory_mb: number;
  disk_mb: number;
  gpus: number;
  whole_node: boolean;
  walltime_seconds: number;
  executable?: string;
  working_dir?: string;
  env: string;
  submit_args: string;
  extra: string;
  concurrent_jobs: number;
};

function emptyShape(targetID: string): Shape {
  return {
    id: "",
    target_id: targetID,
    name: "",
    description: "",
    enabled: true,
    batch_system: "",
    submit_command: "",
    queue: "",
    account: "",
    cpus: 1,
    memory_mb: 2048,
    disk_mb: 10240,
    gpus: 0,
    whole_node: false,
    walltime_seconds: 86400,
    executable: "",
    working_dir: "",
    env: "{}",
    submit_args: "[]",
    extra: "{}",
    concurrent_jobs: 1,
  };
}

// parseSlurmTimelimit converts SLURM's "%l" output to seconds. Formats:
//   "infinite" / "UNLIMITED" / "INVALID" → 24h default
//   "MM:SS" / "HH:MM:SS" / "D-HH:MM:SS" / "D-HH"
function parseSlurmTimelimit(s: string): number {
  if (!s) return 86400;
  const v = s.trim().toLowerCase();
  if (v === "infinite" || v === "unlimited" || v === "invalid" || v === "") {
    return 86400;
  }
  let days = 0;
  let rest = s.trim();
  const dash = rest.indexOf("-");
  if (dash > 0) {
    days = parseInt(rest.slice(0, dash), 10) || 0;
    rest = rest.slice(dash + 1);
  }
  const parts = rest.split(":").map((p) => parseInt(p, 10) || 0);
  let h = 0, m = 0, sec = 0;
  if (parts.length === 3) {
    [h, m, sec] = parts;
  } else if (parts.length === 2) {
    [m, sec] = parts;
  } else if (parts.length === 1) {
    if (dash > 0) {
      h = parts[0];
    } else {
      m = parts[0];
    }
  }
  const total = days * 86400 + h * 3600 + m * 60 + sec;
  return total > 0 ? total : 86400;
}

// parseSlurmMemoryMB pulls leading digits from sinfo's "%m" column.
// SLURM emits MB; some sites append "+" for variable nodes.
function parseSlurmMemoryMB(s: string): number {
  if (!s) return 0;
  const m = s.match(/^\d+/);
  return m ? parseInt(m[0], 10) : 0;
}

// deriveShapeDefaults seeds a fresh shape from a probe report.
function deriveShapeDefaults(targetID: string, probe: any): Shape {
  const out = emptyShape(targetID);
  if (!probe) return out;
  const s = summarizeProbe(probe);
  out.batch_system = s.batchSystem;
  if (s.partitions.length > 0) {
    const def =
      s.partitions.find((p) => p.isDefault) || s.partitions[0];
    out.queue = def.name;
    const mem = parseSlurmMemoryMB(def.memory);
    if (mem > 0) out.memory_mb = mem;
    out.walltime_seconds = parseSlurmTimelimit(def.timelimit);
    const cpusPerNode = parseInt(def.cpus, 10);
    if (cpusPerNode > 0 && cpusPerNode < 128) {
      // Use the partition's per-node CPU count as a sensible default
      // for whole-node-ish requests; operators can dial down later.
      out.cpus = Math.min(cpusPerNode, 8);
    }
  }
  if (s.gpus) out.gpus = 1;
  if (s.scratch) out.working_dir = s.scratch + "/htgoose";
  // Account: prefer the partition-specific account list, else the
  // sacctmgr-reported default account, else any known account.
  if (out.queue && s.accountsByPartition[out.queue]?.length) {
    const allowed = s.accountsByPartition[out.queue];
    out.account =
      (s.defaultAccount && allowed.includes(s.defaultAccount) ? s.defaultAccount : null) ||
      allowed[0];
  } else if (s.defaultAccount) {
    out.account = s.defaultAccount;
  } else if (s.accounts.length === 1) {
    out.account = s.accounts[0];
  }
  return out;
}

function ShapesPanel({ targetID }: { targetID: string }) {
  const { data, mutate } = useSWR<{ shapes: Shape[] }>(
    `/api/v1/factory/targets/${targetID}/shapes`,
    fetcher,
  );
  // Cache the probe report so "+ New shape" can seed defaults without
  // a round-trip; the panel above already polls it on a 5s interval.
  const { data: probeData } = useSWR<{ report: any }>(
    `/api/v1/factory/targets/${targetID}/probe-report`,
    fetcher,
  );
  const [editing, setEditing] = useState<Shape | null>(null);

  const shapes = data?.shapes || [];

  async function save(sh: Shape) {
    const isNew = !sh.id;
    const url = isNew
      ? `/api/v1/factory/targets/${targetID}/shapes`
      : `/api/v1/factory/targets/${targetID}/shapes/${sh.id}`;
    const resp = await fetch(url, {
      method: isNew ? "POST" : "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(sh),
    });
    if (resp.ok) {
      setEditing(null);
      mutate();
    } else {
      const body = await resp.json().catch(() => ({}));
      alert(body.error || `HTTP ${resp.status}`);
    }
  }

  async function remove(id: string) {
    if (!confirm("Delete shape?")) return;
    await fetch(`/api/v1/factory/targets/${targetID}/shapes/${id}`, {
      method: "DELETE",
    });
    mutate();
  }

  function startNew() {
    setEditing(deriveShapeDefaults(targetID, probeData?.report));
  }

  return (
    <div>
      <div
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
        }}
      >
        <h4 style={{ margin: "0 0 0.5rem 0" }}>Glidein shapes</h4>
        <button onClick={startNew}>+ New shape</button>
      </div>
      <p style={{ opacity: 0.75, fontSize: "0.85rem", marginTop: 0 }}>
        One row per resource/queue combination the factory is allowed to
        ask for. New shapes are pre-populated from the probe report above.
      </p>
      {shapes.length === 0 && !editing && (
        <p style={{ opacity: 0.6, fontStyle: "italic" }}>No shapes defined yet.</p>
      )}
      {shapes.map((sh) => (
        <ShapeRow
          key={sh.id}
          shape={sh}
          targetID={targetID}
          onEdit={() => setEditing(sh)}
          onDelete={() => remove(sh.id)}
        />
      ))}
      {editing && (
        <ShapeForm
          shape={editing}
          probe={probeData?.report}
          onCancel={() => setEditing(null)}
          onSave={save}
        />
      )}
    </div>
  );
}

// ---- list editors -----------------------------------------------------

type KV = { key: string; value: string };

function jsonToKV(json: string): KV[] {
  try {
    const obj = JSON.parse(json);
    if (obj && typeof obj === "object" && !Array.isArray(obj)) {
      return Object.entries(obj).map(([key, value]) => ({
        key,
        value: typeof value === "string" ? value : JSON.stringify(value),
      }));
    }
  } catch {
    /* fall through */
  }
  return [];
}

function kvToJSON(entries: KV[]): string {
  const out: Record<string, string> = {};
  for (const e of entries) {
    if (e.key) out[e.key] = e.value;
  }
  return JSON.stringify(out);
}

function jsonToList(json: string): string[] {
  try {
    const arr = JSON.parse(json);
    if (Array.isArray(arr)) return arr.map((v) => String(v));
  } catch {
    /* fall through */
  }
  return [];
}

function listToJSON(items: string[]): string {
  return JSON.stringify(items.filter((s) => s !== ""));
}

function EnvEditor({
  value,
  onChange,
}: {
  value: string;
  onChange: (json: string) => void;
}) {
  const [advanced, setAdvanced] = useState(false);
  const [entries, setEntries] = useState<KV[]>(() => jsonToKV(value));

  function update(next: KV[]) {
    setEntries(next);
    onChange(kvToJSON(next));
  }

  if (advanced) {
    return (
      <div>
        <textarea
          value={value}
          onChange={(e) => onChange(e.target.value)}
          rows={3}
          style={{ width: "100%", fontFamily: "monospace", fontSize: "0.85rem" }}
        />
        <button
          type="button"
          onClick={() => {
            setEntries(jsonToKV(value));
            setAdvanced(false);
          }}
          style={{ fontSize: "0.8rem", marginTop: "0.25rem" }}
        >
          Back to key/value editor
        </button>
      </div>
    );
  }

  return (
    <div>
      {entries.length === 0 && (
        <div style={{ opacity: 0.6, fontSize: "0.8rem", marginBottom: "0.25rem" }}>
          (no env vars)
        </div>
      )}
      {entries.map((e, i) => (
        <div
          key={i}
          style={{ display: "flex", gap: "0.4rem", marginBottom: "0.25rem" }}
        >
          <input
            value={e.key}
            placeholder="NAME"
            onChange={(ev) => {
              const next = [...entries];
              next[i] = { ...next[i], key: ev.target.value };
              update(next);
            }}
            style={{ flex: "0 0 12rem", fontFamily: "monospace" }}
          />
          <input
            value={e.value}
            placeholder="value"
            onChange={(ev) => {
              const next = [...entries];
              next[i] = { ...next[i], value: ev.target.value };
              update(next);
            }}
            style={{ flex: 1, fontFamily: "monospace" }}
          />
          <button
            type="button"
            onClick={() => update(entries.filter((_, j) => j !== i))}
            style={{ color: "#a00" }}
          >
            ×
          </button>
        </div>
      ))}
      <div style={{ display: "flex", gap: "0.5rem", marginTop: "0.25rem" }}>
        <button
          type="button"
          onClick={() => update([...entries, { key: "", value: "" }])}
        >
          + Add env var
        </button>
        <button
          type="button"
          onClick={() => setAdvanced(true)}
          style={{ fontSize: "0.8rem" }}
        >
          Edit as JSON
        </button>
      </div>
    </div>
  );
}

function ArgsEditor({
  value,
  onChange,
}: {
  value: string;
  onChange: (json: string) => void;
}) {
  const [advanced, setAdvanced] = useState(false);
  const [items, setItems] = useState<string[]>(() => jsonToList(value));

  function update(next: string[]) {
    setItems(next);
    onChange(listToJSON(next));
  }

  if (advanced) {
    return (
      <div>
        <textarea
          value={value}
          onChange={(e) => onChange(e.target.value)}
          rows={3}
          style={{ width: "100%", fontFamily: "monospace", fontSize: "0.85rem" }}
        />
        <button
          type="button"
          onClick={() => {
            setItems(jsonToList(value));
            setAdvanced(false);
          }}
          style={{ fontSize: "0.8rem", marginTop: "0.25rem" }}
        >
          Back to list editor
        </button>
      </div>
    );
  }

  return (
    <div>
      {items.length === 0 && (
        <div style={{ opacity: 0.6, fontSize: "0.8rem", marginBottom: "0.25rem" }}>
          (no extra args)
        </div>
      )}
      {items.map((v, i) => (
        <div
          key={i}
          style={{ display: "flex", gap: "0.4rem", marginBottom: "0.25rem" }}
        >
          <input
            value={v}
            placeholder="--exclusive  or  --mem-per-cpu=2G"
            onChange={(ev) => {
              const next = [...items];
              next[i] = ev.target.value;
              update(next);
            }}
            style={{ flex: 1, fontFamily: "monospace" }}
          />
          <button
            type="button"
            onClick={() => update(items.filter((_, j) => j !== i))}
            style={{ color: "#a00" }}
          >
            ×
          </button>
        </div>
      ))}
      <div style={{ display: "flex", gap: "0.5rem", marginTop: "0.25rem" }}>
        <button type="button" onClick={() => update([...items, ""])}>
          + Add arg
        </button>
        <button
          type="button"
          onClick={() => setAdvanced(true)}
          style={{ fontSize: "0.8rem" }}
        >
          Edit as JSON
        </button>
      </div>
      <div style={{ fontSize: "0.75rem", opacity: 0.65, marginTop: "0.3rem" }}>
        One flag per row. Templating tokens like <code>{"{{.CPUs}}"}</code>{" "}
        and <code>{"{{.Queue}}"}</code> will be substituted at submit time
        (templating is not yet wired through; the factory will pass these
        through verbatim for now).
      </div>
    </div>
  );
}

// ---- shape row + test-submit ------------------------------------------

type Task = {
  id: string;
  client_id: string;
  kind: string;
  payload: string;
  status: "pending" | "claimed" | "done" | "failed";
  result: string;
  error?: string;
  created_at: string;
  claimed_at?: string;
  finished_at?: string;
};

function ShapeRow({
  shape,
  targetID,
  onEdit,
  onDelete,
}: {
  shape: Shape;
  targetID: string;
  onEdit: () => void;
  onDelete: () => void;
}) {
  const [taskID, setTaskID] = useState<string | null>(null);
  const [testError, setTestError] = useState<string | null>(null);

  // Poll the task while it's open. SWR with refreshInterval is fine
  // here since the agent claim+run loop runs every ~5s; 2s polling
  // catches state transitions promptly.
  const { data: task } = useSWR<Task>(
    taskID ? `/api/v1/factory/tasks/${taskID}` : null,
    fetcher,
    {
      refreshInterval: (latest) =>
        latest && (latest.status === "done" || latest.status === "failed")
          ? 0
          : 2000,
    },
  );

  async function startTest() {
    setTestError(null);
    const resp = await fetch(
      `/api/v1/factory/targets/${targetID}/shapes/${shape.id}/test`,
      { method: "POST" },
    );
    if (!resp.ok) {
      const body = await resp.json().catch(() => ({}));
      setTestError(body.error || `HTTP ${resp.status}`);
      return;
    }
    const t: Task = await resp.json();
    setTaskID(t.id);
  }

  return (
    <div
      style={{
        border: "1px solid #ddd",
        borderRadius: 6,
        padding: "0.5rem 0.75rem",
        marginBottom: "0.5rem",
        background: shape.enabled ? "#fff" : "#f7f7f7",
        fontSize: "0.85rem",
      }}
    >
      <div
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
        }}
      >
        <div>
          <strong>{shape.name}</strong>{" "}
          <span style={{ opacity: 0.7 }}>
            [{shape.batch_system || "?"}] {shape.cpus} CPU /{" "}
            {(shape.memory_mb / 1024).toFixed(1)} GB
            {shape.gpus > 0 && ` / ${shape.gpus} GPU`}
            {shape.whole_node && " / whole-node"}
            {shape.queue && ` · queue ${shape.queue}`}
            {shape.account && ` · -A ${shape.account}`}
          </span>
        </div>
        <div style={{ display: "flex", gap: "0.5rem" }}>
          <button
            onClick={startTest}
            disabled={task ? task.status === "pending" || task.status === "claimed" : false}
            title="Submit a tiny test job through the local batch system and watch it run."
          >
            test submit
          </button>
          <button onClick={onEdit}>edit</button>
          <button onClick={onDelete} style={{ color: "#a00" }}>
            delete
          </button>
        </div>
      </div>
      {shape.description && (
        <div style={{ opacity: 0.75, marginTop: "0.25rem" }}>
          {shape.description}
        </div>
      )}
      {testError && (
        <div style={{ color: "#a00", marginTop: "0.3rem" }}>
          test submit failed: {testError}
        </div>
      )}
      {task && <TestTaskPanel task={task} onDismiss={() => setTaskID(null)} />}
    </div>
  );
}

function TestTaskPanel({
  task,
  onDismiss,
}: {
  task: Task;
  onDismiss: () => void;
}) {
  let result: any = null;
  try {
    result = task.result ? JSON.parse(task.result) : null;
  } catch {
    /* keep null */
  }
  const data = result?.data;

  const statusBg: Record<Task["status"], string> = {
    pending: "rgba(245,196,55,0.18)",
    claimed: "rgba(118,214,255,0.18)",
    done: "rgba(63,178,127,0.18)",
    failed: "rgba(220,53,69,0.18)",
  };
  const statusFg: Record<Task["status"], string> = {
    pending: "#856404",
    claimed: "#0a5577",
    done: "#1a7549",
    failed: "#a00",
  };

  const log: { at: string; state: string }[] = Array.isArray(data?.status_log)
    ? data.status_log
    : [];

  return (
    <div
      style={{
        marginTop: "0.5rem",
        padding: "0.5rem 0.6rem",
        border: "1px solid #e0e0e0",
        borderRadius: 6,
        background: "#fafafa",
      }}
    >
      <div
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          marginBottom: "0.3rem",
        }}
      >
        <div>
          <span
            style={{
              display: "inline-block",
              padding: "0.1rem 0.5rem",
              borderRadius: 999,
              fontSize: "0.75rem",
              background: statusBg[task.status],
              color: statusFg[task.status],
              marginRight: "0.4rem",
            }}
          >
            {task.status}
          </span>
          <code style={{ fontSize: "0.75rem" }}>{task.id}</code>
        </div>
        <button
          onClick={onDismiss}
          style={{
            background: "none",
            border: "none",
            cursor: "pointer",
            fontSize: "0.85rem",
            opacity: 0.65,
          }}
        >
          dismiss
        </button>
      </div>

      {task.status === "pending" && (
        <div style={{ fontSize: "0.8rem", opacity: 0.75 }}>
          Waiting for the agent to claim the task (≤5s)…
        </div>
      )}
      {task.status === "claimed" && (
        <div style={{ fontSize: "0.8rem", opacity: 0.75 }}>
          Agent is running the test. Submission + job-state polling can take a
          minute or two.
        </div>
      )}
      {task.error && (
        <div style={{ color: "#a00", fontSize: "0.85rem", marginBottom: "0.3rem" }}>
          error: {task.error}
        </div>
      )}

      {data && (
        <div style={{ fontSize: "0.8rem" }}>
          {data.job_id && (
            <div>
              <span style={{ opacity: 0.65 }}>job id:</span>{" "}
              <code>{data.job_id}</code>
              {data.final_state && (
                <>
                  {" · "}
                  <strong>{data.final_state}</strong>
                </>
              )}
              {data.elapsed && ` · elapsed ${data.elapsed}`}
            </div>
          )}
          {data.submit_command && (
            <div>
              <span style={{ opacity: 0.65 }}>submit:</span>{" "}
              <code style={{ wordBreak: "break-all" }}>{data.submit_command}</code>
            </div>
          )}
          {log.length > 0 && (
            <div style={{ marginTop: "0.25rem" }}>
              <span style={{ opacity: 0.65 }}>state log:</span>{" "}
              {log.map((s, i) => (
                <span key={i}>
                  {i > 0 ? " → " : ""}
                  <code>{s.state}</code>
                </span>
              ))}
            </div>
          )}
          {(data.submit_stdout || data.submit_stderr) && (
            <details style={{ marginTop: "0.3rem" }}>
              <summary style={{ cursor: "pointer", opacity: 0.75 }}>
                submit output
              </summary>
              {data.submit_stdout && (
                <pre
                  style={{
                    margin: "0.25rem 0 0 0",
                    fontSize: "0.75rem",
                    background: "#fff",
                    padding: "0.3rem",
                    overflow: "auto",
                    whiteSpace: "pre-wrap",
                    wordBreak: "break-word",
                  }}
                >
                  {data.submit_stdout}
                </pre>
              )}
              {data.submit_stderr && (
                <pre
                  style={{
                    margin: "0.25rem 0 0 0",
                    fontSize: "0.75rem",
                    background: "#1f1f1f",
                    color: "#d6d6d6",
                    padding: "0.3rem",
                    overflow: "auto",
                    whiteSpace: "pre-wrap",
                    wordBreak: "break-word",
                  }}
                >
                  {data.submit_stderr}
                </pre>
              )}
            </details>
          )}
        </div>
      )}
    </div>
  );
}

// ---- shape form -------------------------------------------------------

const linkButton: React.CSSProperties = {
  background: "none",
  border: "none",
  padding: 0,
  textDecoration: "underline",
  cursor: "pointer",
  color: "#0556c4",
  fontFamily: "monospace",
};

// queueLabelFor returns the right operator-facing label for the
// "queue" field given the chosen batch system. SLURM calls it a
// partition; HTCondor doesn't really have one; everyone else uses
// "queue".
function queueLabelFor(bs?: string): string {
  switch (bs) {
    case "slurm":
      return "Partition";
    case "htcondor":
      return "Schedd (rarely needed)";
    case "pbs":
    case "lsf":
    case "sge":
      return "Queue";
    default:
      return "Queue / partition";
  }
}

const fieldHint: React.CSSProperties = {
  fontSize: "0.75rem",
  opacity: 0.7,
  marginTop: "0.15rem",
};

function Field({
  label,
  hint,
  children,
}: {
  label: string;
  hint?: React.ReactNode;
  children: React.ReactNode;
}) {
  return (
    <div style={{ marginBottom: "0.6rem" }}>
      <div style={{ fontSize: "0.85rem", fontWeight: 600, marginBottom: "0.15rem" }}>
        {label}
      </div>
      {children}
      {hint && <div style={fieldHint}>{hint}</div>}
    </div>
  );
}

function Section({
  title,
  children,
}: {
  title: string;
  children: React.ReactNode;
}) {
  return (
    <fieldset
      style={{
        border: "1px solid #d8dde6",
        borderRadius: 6,
        padding: "0.6rem 0.8rem 0.4rem",
        margin: "0 0 0.75rem 0",
        background: "#fff",
      }}
    >
      <legend
        style={{
          fontSize: "0.8rem",
          fontWeight: 600,
          opacity: 0.75,
          padding: "0 0.4rem",
        }}
      >
        {title}
      </legend>
      {children}
    </fieldset>
  );
}

function ShapeForm({
  shape,
  probe,
  onCancel,
  onSave,
}: {
  shape: Shape;
  probe?: any;
  onCancel: () => void;
  onSave: (s: Shape) => Promise<void>;
}) {
  const [s, setS] = useState<Shape>(shape);
  function set<K extends keyof Shape>(k: K, v: Shape[K]) {
    setS((prev) => ({ ...prev, [k]: v }));
  }

  const summary = useMemo(
    () => (probe ? summarizeProbe(probe) : null),
    [probe],
  );
  const partition = useMemo(() => {
    if (!summary) return null;
    return summary.partitions.find((p) => p.name === s.queue) || null;
  }, [summary, s.queue]);

  // When the probe lands after the form mounted (likely, since the
  // probe panel polls), auto-fill working_dir if the operator hasn't
  // typed anything yet. We only do this once per form mount; touching
  // the field locks in the operator's choice forever after.
  const [wdAutoFilled, setWdAutoFilled] = useState(false);
  useEffect(() => {
    if (wdAutoFilled) return;
    if (s.working_dir && s.working_dir.length > 0) return;
    if (!summary?.scratch && !summary?.home) return;
    const path = summary.scratch
      ? summary.scratch + "/htgoose"
      : summary.home + "/.htgoose";
    setS((prev) =>
      prev.working_dir && prev.working_dir.length > 0
        ? prev
        : { ...prev, working_dir: path },
    );
    setWdAutoFilled(true);
  }, [summary, s.working_dir, wdAutoFilled]);

  // For HTCondor we submit via the embedded golang-htcondor
  // library (Schedd.Submit over QMGMT), so there is no submit
  // binary to override. Other batch systems still shell out, so
  // the field appears for them with the right default.
  const submitDefault = (() => {
    switch (s.batch_system) {
      case "slurm":
        return "sbatch";
      case "pbs":
        return "qsub";
      case "lsf":
        return "bsub";
      case "sge":
        return "qsub";
      default:
        return "";
    }
  })();
  const showSubmitCommand = s.batch_system !== "htcondor";

  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        onSave(s);
      }}
      style={{
        border: "1px solid #c8d8f0",
        borderRadius: 6,
        padding: "0.75rem",
        background: "#f4f7fb",
      }}
    >
      <Section title="Identity">
        <Field label="Name">
          <input
            value={s.name}
            onChange={(e) => set("name", e.target.value)}
            required
            style={{ width: "100%" }}
            placeholder="small / whole-node-gpu / debug"
          />
        </Field>
        <Field label="Description">
          <input
            value={s.description}
            onChange={(e) => set("description", e.target.value)}
            style={{ width: "100%" }}
          />
        </Field>
        <label style={{ fontSize: "0.85rem" }}>
          <input
            type="checkbox"
            checked={s.enabled}
            onChange={(e) => set("enabled", e.target.checked)}
          />{" "}
          Enabled
        </label>
      </Section>

      <Section title="Submission">
        <Field
          label="Batch system"
          hint={
            summary?.batchSystem
              ? `Probe detected: ${summary.batchSystem}`
              : "Pick the scheduler family of this target."
          }
        >
          <select
            value={s.batch_system || ""}
            onChange={(e) => {
              const next = e.target.value;
              // queue + account suggestions are batch-system-specific
              // (SLURM partitions, condor schedds, …). Wipe them when
              // the family changes so the operator doesn't ship a
              // stale combination.
              if (next !== s.batch_system) {
                setS((prev) => ({
                  ...prev,
                  batch_system: next,
                  queue: "",
                  account: "",
                  submit_command: "",
                }));
              }
            }}
            style={{ width: "100%" }}
          >
            <option value="">(unset)</option>
            <option value="slurm">slurm</option>
            <option value="htcondor">htcondor</option>
            <option value="pbs">pbs</option>
            <option value="lsf">lsf</option>
            <option value="sge">sge</option>
          </select>
        </Field>
        {showSubmitCommand && (
          <Field
            label="Submit command"
            hint={
              submitDefault
                ? `Defaults to ${submitDefault} when blank.`
                : "Override the default submit binary for this batch system."
            }
          >
            <input
              value={s.submit_command || ""}
              onChange={(e) => set("submit_command", e.target.value)}
              placeholder={submitDefault}
              style={{ width: "100%", fontFamily: "monospace" }}
            />
          </Field>
        )}
        <Field
          label={queueLabelFor(s.batch_system)}
          hint={(() => {
            // SLURM is the only batch system we currently probe for
            // queue-like enumerations. PBS/Condor schedds/etc. fall
            // back to free-text + a per-system hint.
            if (s.batch_system === "slurm") {
              if (summary && summary.partitions.length > 0) {
                return (
                  <>
                    Available partitions:{" "}
                    {summary.partitions.map((p, i) => (
                      <span key={p.name}>
                        {i > 0 ? ", " : ""}
                        <button
                          type="button"
                          onClick={() => set("queue", p.name)}
                          style={linkButton}
                        >
                          {p.name}
                        </button>
                        {p.isDefault && " (default)"}
                      </span>
                    ))}
                  </>
                );
              }
              return "Free-text partition name (passed as -p).";
            }
            switch (s.batch_system) {
              case "htcondor":
                return "HTCondor doesn't have queues per se. Leave blank, or set to a schedd name when you want to override discovery.";
              case "pbs":
                return "Free-text queue name (passed as -q).";
              case "lsf":
                return "Free-text queue name (passed as -q).";
              case "sge":
                return "Free-text queue name (passed as -q).";
              default:
                return "Free-text; the factory passes this through to the submit command.";
            }
          })()}
        >
          <input
            value={s.queue || ""}
            onChange={(e) => set("queue", e.target.value)}
            style={{ width: "100%", fontFamily: "monospace" }}
            placeholder={
              s.batch_system === "slurm"
                ? "partition"
                : s.batch_system === "htcondor"
                  ? "(usually blank)"
                  : "queue"
            }
          />
        </Field>
        {s.batch_system === "slurm" && (
          <Field
            label="Account"
            hint={(() => {
              if (!summary) {
                return "Sites with SLURM accounting require -A; leave blank otherwise.";
              }
              const partitionAccounts =
                (s.queue && summary.accountsByPartition[s.queue]) || null;
              const suggestions =
                partitionAccounts && partitionAccounts.length > 0
                  ? partitionAccounts
                  : summary.accounts;
              if (suggestions.length === 0) {
                if (summary.noAccountsForUser) {
                  return (
                    <span style={{ color: "#a00" }}>
                      Probe reported zero SLURM accounts for{" "}
                      <code>{acctUser(summary)}</code>. Submissions will fail
                      until the site grants an association.
                    </span>
                  );
                }
                if (summary.defaultAccount) {
                  return `Default account (sacctmgr): ${summary.defaultAccount}`;
                }
                if (!summary.accountsProbed) {
                  return "sacctmgr was not reachable; fill in manually if the site enforces accounting.";
                }
                return "Sites with SLURM accounting require -A; leave blank otherwise.";
              }
              return (
                <>
                  {partitionAccounts
                    ? `Accounts valid on ${s.queue}: `
                    : "Accounts available: "}
                  {suggestions.map((a, i) => (
                    <span key={a}>
                      {i > 0 ? ", " : ""}
                      <button
                        type="button"
                        onClick={() => set("account", a)}
                        style={linkButton}
                      >
                        {a}
                      </button>
                      {a === summary.defaultAccount && " (default)"}
                    </span>
                  ))}
                </>
              );
            })()}
          >
            <input
              value={s.account || ""}
              onChange={(e) => set("account", e.target.value)}
              style={{ width: "100%", fontFamily: "monospace" }}
              placeholder="sbatch -A <account>; blank = no -A"
            />
          </Field>
        )}
        <Field
          label="Executable"
          hint="Path on the remote host of the script that should run as the glidein. Leave blank to use the factory default."
        >
          <input
            value={s.executable || ""}
            onChange={(e) => set("executable", e.target.value)}
            placeholder="/path/to/glidein/wrapper.sh"
            style={{ width: "100%", fontFamily: "monospace" }}
          />
        </Field>
        <Field
          label="Extra submit args"
          hint={null}
        >
          <ArgsEditor
            value={s.submit_args}
            onChange={(v) => set("submit_args", v)}
          />
        </Field>
      </Section>

      <Section title="Resources">
        <div
          style={{
            display: "grid",
            gridTemplateColumns: "1fr 1fr",
            columnGap: "0.75rem",
          }}
        >
          <Field
            label="CPUs"
            hint={
              partition
                ? `Partition reports ${partition.cpus} CPUs per node.`
                : undefined
            }
          >
            <input
              type="number"
              value={s.cpus}
              onChange={(e) => set("cpus", parseInt(e.target.value, 10) || 1)}
              style={{ width: "100%" }}
            />
          </Field>
          <Field
            label="Memory (MB)"
            hint={
              partition
                ? `Partition node ceiling: ${partition.memory} MB.`
                : "Per-glidein memory request."
            }
          >
            <input
              type="number"
              value={s.memory_mb}
              onChange={(e) =>
                set("memory_mb", parseInt(e.target.value, 10) || 0)
              }
              style={{ width: "100%" }}
            />
          </Field>
          <Field label="Disk (MB)" hint="Per-glidein scratch request.">
            <input
              type="number"
              value={s.disk_mb}
              onChange={(e) => set("disk_mb", parseInt(e.target.value, 10) || 0)}
              style={{ width: "100%" }}
            />
          </Field>
          <Field
            label="GPUs"
            hint={
              summary?.gpus
                ? `Probe saw: ${summary.gpus}`
                : "GPUs per glidein. 0 = no GPU request."
            }
          >
            <input
              type="number"
              value={s.gpus}
              onChange={(e) => set("gpus", parseInt(e.target.value, 10) || 0)}
              style={{ width: "100%" }}
            />
          </Field>
          <Field
            label="Walltime (sec)"
            hint={
              partition
                ? `Partition limit: ${partition.timelimit}.`
                : "Glidein lifetime in seconds (86400 = 24h)."
            }
          >
            <input
              type="number"
              value={s.walltime_seconds}
              onChange={(e) =>
                set("walltime_seconds", parseInt(e.target.value, 10) || 0)
              }
              style={{ width: "100%" }}
            />
          </Field>
          <Field
            label="Concurrent jobs"
            hint="Operator-set ceiling on simultaneously-queued glideins of this shape."
          >
            <input
              type="number"
              value={s.concurrent_jobs}
              onChange={(e) =>
                set("concurrent_jobs", parseInt(e.target.value, 10) || 1)
              }
              style={{ width: "100%" }}
            />
          </Field>
        </div>
        <label style={{ fontSize: "0.85rem" }}>
          <input
            type="checkbox"
            checked={s.whole_node}
            onChange={(e) => set("whole_node", e.target.checked)}
          />{" "}
          Whole node
          <span style={{ opacity: 0.65, marginLeft: "0.4rem" }}>
            (requests entire nodes; CPU/memory above become per-node lower
            bounds)
          </span>
        </label>
      </Section>

      <Section title="Runtime">
        <Field
          label="Working directory"
          hint={(() => {
            // Suggestions, ranked by preference:
            //   1. probe scratch (HPC-friendly fast scratch)
            //   2. probe home (always there; slower but reliable)
            //   3. /tmp on the remote
            // Each rendered as a clickable chip that fills the field.
            const suggestions: string[] = [];
            if (summary?.scratch) suggestions.push(summary.scratch + "/htgoose");
            if (summary?.home) suggestions.push(summary.home + "/.htgoose");
            suggestions.push("/tmp/htgoose-$USER");
            return (
              <>
                Suggestions:{" "}
                {suggestions.map((p, i) => (
                  <span key={p}>
                    {i > 0 ? " · " : ""}
                    <button
                      type="button"
                      onClick={() => set("working_dir", p)}
                      style={linkButton}
                    >
                      {p}
                    </button>
                  </span>
                ))}
              </>
            );
          })()}
        >
          <input
            value={s.working_dir || ""}
            onChange={(e) => set("working_dir", e.target.value)}
            placeholder={
              summary?.scratch
                ? summary.scratch + "/htgoose"
                : "$SCRATCH/htgoose"
            }
            style={{ width: "100%", fontFamily: "monospace" }}
          />
        </Field>
        <Field label="Environment variables">
          <EnvEditor value={s.env} onChange={(v) => set("env", v)} />
        </Field>
      </Section>

      <div style={{ display: "flex", gap: "0.5rem" }}>
        <button type="submit">Save</button>
        <button type="button" onClick={onCancel}>
          Cancel
        </button>
      </div>
    </form>
  );
}

// ---------------------------------------------------------------
// DialTerminal: an xterm-styled pane that combines the streaming
// SSE dial events with an inline keyboard-interactive prompt.
//
// Why a real terminal feel: the old UI rendered prompts as a yellow
// card with stock <input> boxes, which broke the "I'm typing into
// my login session" mental model. Here the prompt's instruction
// text and each question print as terminal lines, and the active
// question's input is a transparent text-input visually fused to
// the last line — type, see (or not see, for non-echoing prompts)
// the caret advance, hit Enter.
//
// We don't render asterisks for non-echoing prompts. Real OpenSSH
// password prompts show absolutely nothing as you type — only a
// stationary cursor. We mirror that to avoid telegraphing the
// password length to anyone shoulder-surfing.
//
// Multi-question prompts (e.g. password + verification code) are
// answered one row at a time. Enter on the last question POSTs all
// answers together; the form submission is done by the parent.
// ---------------------------------------------------------------

type DialTerminalProps = {
  dialing: boolean;
  dialEvents: {
    kind: string;
    time: string;
    host?: string;
    message?: string;
    method?: string;
  }[];
  committedPromptLines: string[];
  pendingPrompt: {
    session_id: string;
    host: string;
    user: string;
    instruction: string;
    questions: string[];
    echos: boolean[];
  } | null;
  promptSubmitting: boolean;
  activeQ: number;
  answers: string[];
  onAnswerChange: (i: number, v: string) => void;
  onAdvance: () => void;
};

function DialTerminal(props: DialTerminalProps) {
  const {
    dialing,
    dialEvents,
    committedPromptLines,
    pendingPrompt,
    promptSubmitting,
    activeQ,
    answers,
    onAnswerChange,
    onAdvance,
  } = props;

  // Keep the scroll position pinned to the bottom as new events
  // arrive — same UX as `tail -f`. Users who scrolled up to read
  // history can click into the pane to disable auto-follow via the
  // pinned check below; we keep this simple: always scroll on new
  // content. Operators rarely scroll a 50-line dial log.
  const termRef = React.useRef<HTMLDivElement>(null);
  React.useEffect(() => {
    const el = termRef.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [dialEvents.length, committedPromptLines.length, pendingPrompt, activeQ]);

  // Focus the active prompt's input whenever the active row shifts.
  const inputRef = React.useRef<HTMLInputElement>(null);
  React.useEffect(() => {
    if (pendingPrompt && inputRef.current) inputRef.current.focus();
  }, [pendingPrompt, activeQ]);

  // Map a DialEvent kind to a colour. Same palette as the previous
  // grey pre block — operators already learned it.
  const kindColor = (kind: string): string => {
    if (kind === "dial.error") return "#ff7676";
    if (kind === "dial.success" || kind === "hop.connected") return "#76ff76";
    if (kind === "auth.prompt") return "#ffc76b";
    return "#76d6ff";
  };

  const dialingLine =
    dialing && dialEvents.length === 0 && !pendingPrompt
      ? "Connecting…"
      : null;

  return (
    <div
      ref={termRef}
      onClick={() => {
        if (!pendingPrompt || !inputRef.current) return;
        // Don't steal focus when the operator just made a text
        // selection (click-drag to copy). Calling .focus() on
        // an input element clears the document's text selection
        // in most browsers, which made it impossible to copy the
        // device-code URL out of the scrollback.
        const sel = typeof window !== "undefined" ? window.getSelection() : null;
        if (sel && sel.toString().length > 0) return;
        inputRef.current.focus();
      }}
      style={{
        maxHeight: "22rem",
        overflow: "auto",
        background: "#0a0a0a",
        color: "#d6d6d6",
        padding: "0.55rem 0.8rem",
        fontSize: "0.78rem",
        fontFamily:
          "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace",
        lineHeight: 1.5,
        borderRadius: 6,
        border: "1px solid #2a2a2a",
        boxShadow: "inset 0 0 0 1px rgba(0,0,0,0.5)",
        whiteSpace: "pre-wrap",
        wordBreak: "break-word",
        overflowWrap: "anywhere",
        cursor: pendingPrompt ? "text" : "default",
      }}
    >
      {dialingLine && <div style={{ opacity: 0.7 }}>{dialingLine}</div>}

      {dialEvents.map((e, i) => {
        const t = new Date(e.time).toLocaleTimeString();
        const host = e.host ? ` ${e.host}` : "";
        const method = e.method ? ` [${e.method}]` : "";
        const msg = e.message || "";
        return (
          <div key={i}>
            <span style={{ color: "#7e7e7e" }}>{t}</span>{" "}
            <span style={{ color: kindColor(e.kind) }}>{e.kind}</span>
            {host}
            {method}
            {msg ? " " + msg : ""}
          </div>
        );
      })}

      {committedPromptLines.map((line, i) => (
        <div key={`pp-${i}`}>{line}</div>
      ))}

      {promptSubmitting && (
        <div style={{ opacity: 0.7, fontStyle: "italic" }}>
          submitting answer…
        </div>
      )}

      {pendingPrompt && (
        <div>
          {/* Banner line: who's asking. Once. */}
          <div style={{ color: "#ffc76b" }}>
            {pendingPrompt.host} login as {pendingPrompt.user}
          </div>
          {/* Instruction (may be multi-line). */}
          {pendingPrompt.instruction.trim() &&
            pendingPrompt.instruction.split("\n").map((line, i) => (
              <div key={`inst-${i}`}>{line}</div>
            ))}
          {/* Previously-answered questions of this prompt. */}
          {pendingPrompt.questions.slice(0, activeQ).map((q, i) => (
            <div key={`done-${i}`}>
              {q}
              {pendingPrompt.echos[i] ? answers[i] : ""}
            </div>
          ))}
          {/* Active question: prompt + inline transparent input + caret. */}
          <div style={{ display: "flex", alignItems: "baseline" }}>
            <span>{pendingPrompt.questions[activeQ]}</span>
            <PromptCaretInput
              echo={!!pendingPrompt.echos[activeQ]}
              value={answers[activeQ] ?? ""}
              onChange={(v) => onAnswerChange(activeQ, v)}
              onSubmit={onAdvance}
              inputRef={inputRef}
            />
          </div>
        </div>
      )}
    </div>
  );
}

// PromptCaretInput is a transparent <input> that visually merges
// into the terminal: typed characters are rendered as plain text
// (when echo=true) inside the same line, and a CSS-animated caret
// shows the insertion point. For echo=false we render nothing for
// the value — only the caret advances feel, even — to match what
// OpenSSH does on a real `Password:` prompt.
function PromptCaretInput({
  echo,
  value,
  onChange,
  onSubmit,
  inputRef,
}: {
  echo: boolean;
  value: string;
  onChange: (v: string) => void;
  onSubmit: () => void;
  inputRef: React.RefObject<HTMLInputElement>;
}) {
  return (
    <span
      style={{
        display: "inline-flex",
        alignItems: "baseline",
        position: "relative",
      }}
    >
      {/* Visible echoed text (or empty for non-echo). */}
      <span aria-hidden style={{ whiteSpace: "pre" }}>
        {echo ? value : ""}
      </span>
      {/* Blinking block caret. position+z-index lift it above the
          transparent <input> below, which is absolute-positioned
          and would otherwise paint over the caret pixels. The
          input is what actually receives keystrokes, so we make
          the caret pointer-transparent — clicks fall through to
          the input. */}
      <span
        aria-hidden
        style={{
          display: "inline-block",
          width: "0.55em",
          height: "1.05em",
          marginLeft: "1px",
          background: "#d6d6d6",
          animation: "htgoose-cursor-blink 1.1s steps(2,start) infinite",
          verticalAlign: "text-top",
          position: "relative",
          zIndex: 2,
          pointerEvents: "none",
        }}
      />
      {/* The actual input, made invisible but still receiving
          keystrokes. Stretched to cover the rendered echo span so
          mouse-click anywhere on the line lands the caret. */}
      <input
        ref={inputRef}
        // type="text" + autocomplete off in both branches: with
        // type=password the browser may surface its own
        // password-manager UI on top of the terminal, which breaks
        // the illusion. We do the "don't echo" job in render.
        type="text"
        autoComplete="off"
        spellCheck={false}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        onKeyDown={(e) => {
          if (e.key === "Enter") {
            e.preventDefault();
            onSubmit();
          }
        }}
        style={{
          position: "absolute",
          inset: 0,
          width: "100%",
          height: "100%",
          background: "transparent",
          color: "transparent",
          caretColor: "transparent",
          border: "none",
          outline: "none",
          padding: 0,
          margin: 0,
          font: "inherit",
        }}
      />
      <style>{`@keyframes htgoose-cursor-blink {
        0%, 49% { opacity: 1; }
        50%, 100% { opacity: 0; }
      }`}</style>
    </span>
  );
}

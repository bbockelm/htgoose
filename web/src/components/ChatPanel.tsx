"use client";

import { useChat } from "@ai-sdk/react";
import useSWR from "swr";
import { useEffect, useRef, useState } from "react";

const fetcher = (url: string) =>
  fetch(url).then((r) => (r.ok ? r.json() : { enabled: false }));

// ChatPanel renders the htgoose AI assistant. It probes /api/v1/chat/info
// before showing the panel; when the backend reports disabled (no
// API key file configured) we render nothing — same gating pattern
// golang-htcondor uses.
export default function ChatPanel({
  contextHint,
}: {
  contextHint?: string;
}) {
  const { data: info } = useSWR("/api/v1/chat/info", fetcher, {
    revalidateOnFocus: false,
  });
  const [enabled, setEnabled] = useState<null | boolean>(null);

  useEffect(() => {
    if (!info) return;
    setEnabled(Boolean(info.enabled));
  }, [info]);

  const { messages, input, handleInputChange, handleSubmit, isLoading } =
    useChat({
      api: "/api/v1/chat",
      streamProtocol: "text",
      credentials: "include",
      // Seed the system context for the assistant by prefixing the
      // first user message; the system prompt itself lives server-
      // side, but contextHint lets the page pass current form state.
      onError: (err) => {
        console.error("chat error:", err);
      },
    });

  const streamRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (streamRef.current) {
      streamRef.current.scrollTop = streamRef.current.scrollHeight;
    }
  }, [messages]);

  if (enabled === null) return null;
  if (!enabled) return null;

  return (
    <section className="card">
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "baseline" }}>
        <h3 style={{ margin: 0 }}>Assistant</h3>
        <span style={{ fontSize: "0.75rem", color: "var(--fg-muted)" }}>
          {info?.model || ""}
        </span>
      </div>
      <p style={{ fontSize: "0.85rem", color: "var(--fg-muted)", marginTop: "0.35rem" }}>
        Ask about HTCondor classad expressions, glidein matching, or pressure
        signals. Answers are streamed; nothing is logged.
      </p>

      <div className="chat-panel">
        <div className="chat-stream" ref={streamRef}>
          {messages.length === 0 ? (
            <p className="chat-empty">
              Try: <em>“suggest a constraint for idle GPU jobs”</em> or
              {" "}<em>“why might my pressure show 0 jobs?”</em>
            </p>
          ) : (
            messages.map((m) => (
              <div key={m.id} className={`chat-msg ${m.role}`}>
                {m.content}
              </div>
            ))
          )}
        </div>
        <form onSubmit={handleSubmit} className="chat-input-row">
          <input
            type="text"
            value={input}
            onChange={handleInputChange}
            placeholder={contextHint || "Ask the assistant…"}
            disabled={isLoading}
          />
          <button type="submit" className="primary" disabled={isLoading || !input.trim()}>
            {isLoading ? "…" : "Send"}
          </button>
        </form>
      </div>
    </section>
  );
}

"use client";

// Invite landing page. Recipients arrive here via the URL minted
// from /admin/users (group → mint invite). The flow is:
//   1. read ?token=… from the URL,
//   2. peek the invite via /api/v1/invites/peek to render group
//      name + role + email pin without committing,
//   3. if the recipient isn't signed in yet, hold their hand back
//      to /api/v1/auth/login with a return_to that lands them
//      right back on this page (the token survives in the URL),
//   4. on confirm, POST the token to /api/v1/invites/accept and
//      redirect to /profile so the new group shows up in the
//      memberships table.

import { Suspense, useEffect, useMemo, useState } from "react";
import { useRouter, useSearchParams } from "next/navigation";
import useSWR from "swr";

const fetcher = async (url: string) => {
  const r = await fetch(url);
  if (!r.ok) {
    const body = await r.json().catch(() => ({}));
    throw new Error(body.error || `HTTP ${r.status}`);
  }
  return r.json();
};

type Peek = {
  status: "pending" | "used" | "expired";
  group_id: string;
  group_name: string;
  display_name?: string;
  role: string;
  email_pin?: string;
  expires_at?: string;
};

type Me = {
  authenticated: boolean;
  id?: string;
  username?: string;
  display_name?: string;
  email?: string;
};

function AcceptInner() {
  const router = useRouter();
  const params = useSearchParams();
  const token = params.get("token") || "";

  const { data: me, error: meErr } = useSWR<Me>("/api/v1/me", fetcher);
  const peekURL = token ? `/api/v1/invites/peek?token=${encodeURIComponent(token)}` : null;
  const { data: peek, error: peekErr } = useSWR<Peek>(peekURL, fetcher);

  const [submitting, setSubmitting] = useState(false);
  const [acceptErr, setAcceptErr] = useState<string | null>(null);

  const loginHref = useMemo(() => {
    if (typeof window === "undefined") return "/api/v1/auth/login";
    const here = window.location.pathname + window.location.search;
    return `/api/v1/auth/login?return_to=${encodeURIComponent(here)}`;
  }, []);

  const emailMismatch =
    !!peek?.email_pin &&
    !!me?.email &&
    peek.email_pin.toLowerCase() !== me.email.toLowerCase();

  async function accept() {
    setSubmitting(true);
    setAcceptErr(null);
    try {
      const r = await fetch("/api/v1/invites/accept", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ token }),
      });
      if (!r.ok) {
        const body = await r.json().catch(() => ({}));
        throw new Error(body.error || `HTTP ${r.status}`);
      }
      router.push("/profile/");
    } catch (e) {
      setAcceptErr(e instanceof Error ? e.message : String(e));
    } finally {
      setSubmitting(false);
    }
  }

  if (!token) {
    return (
      <section className="card">
        <h2 style={{ marginTop: 0 }}>Invite</h2>
        <p style={{ color: "#a00" }}>Missing invite token in the URL.</p>
      </section>
    );
  }
  if (peekErr) {
    return (
      <section className="card">
        <h2 style={{ marginTop: 0 }}>Invite</h2>
        <p style={{ color: "#a00" }}>
          We could not look up that invite. It may have been revoked or the
          link copied incorrectly.
        </p>
        <p style={hint}>{String(peekErr.message)}</p>
      </section>
    );
  }
  if (meErr) {
    return (
      <section className="card">
        <h2 style={{ marginTop: 0 }}>Invite</h2>
        <p style={{ color: "#a00" }}>Failed to load your account: {String(meErr.message)}</p>
      </section>
    );
  }
  if (!peek || !me) {
    return <section className="card">Loading…</section>;
  }

  const groupLabel = peek.display_name
    ? `${peek.display_name} (${peek.group_name})`
    : peek.group_name;

  return (
    <section className="card" style={{ maxWidth: "40rem" }}>
      <h2 style={{ marginTop: 0 }}>Group invitation</h2>

      <p>
        You have been invited to join the group{" "}
        <strong>{groupLabel}</strong> as <code>{peek.role}</code>.
      </p>

      <dl style={dlGrid}>
        <dt style={dtStyle}>Group</dt>
        <dd style={ddStyle}><code>{peek.group_name}</code></dd>

        {peek.display_name && (
          <>
            <dt style={dtStyle}>Display name</dt>
            <dd style={ddStyle}>{peek.display_name}</dd>
          </>
        )}

        <dt style={dtStyle}>Role you will get</dt>
        <dd style={ddStyle}><code>{peek.role}</code></dd>

        {peek.email_pin && (
          <>
            <dt style={dtStyle}>Pinned to email</dt>
            <dd style={ddStyle}><code>{peek.email_pin}</code></dd>
          </>
        )}

        {peek.expires_at && (
          <>
            <dt style={dtStyle}>Expires</dt>
            <dd style={ddStyle}>{new Date(peek.expires_at).toLocaleString()}</dd>
          </>
        )}

        <dt style={dtStyle}>Status</dt>
        <dd style={ddStyle}>
          <code>{peek.status}</code>
        </dd>
      </dl>

      <Outcome
        peek={peek}
        me={me}
        loginHref={loginHref}
        emailMismatch={emailMismatch}
        submitting={submitting}
        acceptErr={acceptErr}
        onAccept={accept}
      />
    </section>
  );
}

function Outcome({
  peek, me, loginHref, emailMismatch, submitting, acceptErr, onAccept,
}: {
  peek: Peek;
  me: Me;
  loginHref: string;
  emailMismatch: boolean;
  submitting: boolean;
  acceptErr: string | null;
  onAccept: () => void;
}) {
  if (peek.status === "used") {
    return (
      <p style={{ color: "#a00", marginTop: "1rem" }}>
        This invite has already been used.
      </p>
    );
  }
  if (peek.status === "expired") {
    return (
      <p style={{ color: "#a00", marginTop: "1rem" }}>
        This invite has expired. Ask the group admin for a new one.
      </p>
    );
  }
  if (!me.authenticated) {
    return (
      <div style={{ marginTop: "1rem" }}>
        <p>You need to sign in to accept this invite.</p>
        <a className="btn" href={loginHref}>Sign in to continue</a>
      </div>
    );
  }
  if (emailMismatch) {
    return (
      <div style={{ marginTop: "1rem", color: "#a00" }}>
        <p>
          This invite is pinned to <code>{peek.email_pin}</code>, but you are
          signed in as <code>{me.email}</code>. Sign in with the matching
          account to accept.
        </p>
      </div>
    );
  }
  return (
    <div style={{ marginTop: "1rem" }}>
      <button
        className="btn"
        onClick={onAccept}
        disabled={submitting}
      >
        {submitting ? "Accepting…" : `Accept and join ${peek.group_name}`}
      </button>
      {acceptErr && (
        <p style={{ color: "#a00", marginTop: "0.75rem" }}>{acceptErr}</p>
      )}
    </div>
  );
}

export default function AcceptInvitePage() {
  return (
    <Suspense fallback={<section className="card">Loading…</section>}>
      <AcceptInner />
    </Suspense>
  );
}

const dlGrid: React.CSSProperties = {
  display: "grid",
  gridTemplateColumns: "max-content 1fr",
  gap: "0.3rem 0.75rem",
  margin: "0.75rem 0 0",
};
const dtStyle: React.CSSProperties = { opacity: 0.7, fontWeight: 500 };
const ddStyle: React.CSSProperties = { margin: 0 };
const hint: React.CSSProperties = { opacity: 0.6, fontSize: "0.85rem" };

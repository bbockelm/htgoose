"use client";

// Profile page. Renders the current operator's view of themselves:
// immutable UUID + immutable username, mutable display name, the
// SSO identities linked to the account, the operator's group
// memberships, and the effective-role set the rest of the UI
// gates on. Read-only — admin actions live on /admin/users.

import useSWR from "swr";
import Link from "next/link";

import { formatUserLabel } from "@/lib/userLabel";
import { relativeTime } from "@/lib/relativeTime";

const fetcher = async (url: string) => {
  const r = await fetch(url);
  if (!r.ok) {
    const body = await r.json().catch(() => ({}));
    throw new Error(body.error || `HTTP ${r.status}`);
  }
  return r.json();
};

type Me = {
  authenticated: boolean;
  id?: string;
  username?: string;
  display_name?: string;
  label?: string;
  email?: string;
  status?: string;
  last_login?: string;
  created_at?: string;
  updated_at?: string;
  roles?: string[];
  identities?: { issuer: string; subject: string; idp_name?: string }[];
  groups?: { id: string; name: string; display_name?: string; role: string }[];
  can_manage_users?: boolean;
  is_admin?: boolean;
};

export default function ProfilePage() {
  const { data, error } = useSWR<Me>("/api/v1/me", fetcher,
    { refreshInterval: 30000 });

  if (error) {
    return (
      <section className="card">
        <h2 style={{ marginTop: 0 }}>Profile</h2>
        <p style={{ color: "#a00" }}>Failed to load: {String(error.message)}</p>
      </section>
    );
  }
  if (!data) {
    return <section className="card">Loading…</section>;
  }
  if (!data.authenticated) {
    return (
      <section className="card">
        <h2 style={{ marginTop: 0 }}>Profile</h2>
        <p>You are not signed in. <a href="/api/v1/auth/login">Sign in</a>.</p>
      </section>
    );
  }

  return (
    <>
      <section className="card">
        <h2 style={{ marginTop: 0 }}>{formatUserLabel(data)}</h2>
        <dl style={dlGrid}>
          <dt style={dtStyle}>Username</dt>
          <dd style={ddStyle}>
            <code>{data.username || "(none)"}</code>
            <span style={hint}>
              {" "}immutable to you — an admin can rename you via the user
              management page.
            </span>
          </dd>

          <dt style={dtStyle}>Display name</dt>
          <dd style={ddStyle}>{data.display_name || "(none)"}</dd>

          <dt style={dtStyle}>Email</dt>
          <dd style={ddStyle}>{data.email || "(none)"}</dd>

          <dt style={dtStyle}>Status</dt>
          <dd style={ddStyle}>{data.status || "active"}</dd>

          <dt style={dtStyle}>Last login</dt>
          <dd style={ddStyle}>
            {data.last_login ? (
              <>
                {new Date(data.last_login).toLocaleString()}
                <span style={hint}> ({relativeTime(data.last_login)})</span>
              </>
            ) : "(never)"}
          </dd>

          <dt style={dtStyle}>Created</dt>
          <dd style={ddStyle}>
            {data.created_at ? (
              <>
                {new Date(data.created_at).toLocaleString()}
                <span style={hint}> ({relativeTime(data.created_at)})</span>
              </>
            ) : "—"}
          </dd>
        </dl>
        {data.can_manage_users && (
          <p style={{ marginTop: "0.75rem", fontSize: "0.9rem" }}>
            You have user-admin privileges.{" "}
            <Link href="/admin/users/">Manage users and groups →</Link>
          </p>
        )}
      </section>

      <section className="card">
        <h3 style={{ marginTop: 0 }}>Effective roles</h3>
        {data.roles && data.roles.length > 0 ? (
          <ul style={{ margin: 0, paddingLeft: "1.25rem" }}>
            {data.roles.map((r) => (
              <li key={r}><code>{r}</code></li>
            ))}
          </ul>
        ) : (
          <p style={{ opacity: 0.7, margin: 0 }}>No roles assigned.</p>
        )}
        <p style={hint}>
          The role set above is the union of roles assigned directly to
          you and roles attached to groups you belong to.
        </p>
      </section>

      <section className="card">
        <h3 style={{ marginTop: 0 }}>Group memberships</h3>
        {data.groups && data.groups.length > 0 ? (
          <table style={tableStyle}>
            <thead>
              <tr style={trHead}>
                <th style={thStyle}>Group</th>
                <th style={thStyle}>Display name</th>
                <th style={thStyle}>Your role</th>
              </tr>
            </thead>
            <tbody>
              {data.groups.map((g) => (
                <tr key={g.id} style={trBody}>
                  <td style={tdStyle}><code>{g.name}</code></td>
                  <td style={tdStyle}>{g.display_name || "—"}</td>
                  <td style={tdStyle}>{g.role}</td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : (
          <p style={{ opacity: 0.7, margin: 0 }}>You are not in any groups yet.</p>
        )}
      </section>

      <section className="card">
        <h3 style={{ marginTop: 0 }}>Linked identities</h3>
        {data.identities && data.identities.length > 0 ? (
          <ul style={{ margin: 0, paddingLeft: "1.25rem", fontSize: "0.85rem" }}>
            {data.identities.map((i, idx) => (
              <li key={idx}>
                <code>{i.issuer}</code>{" → "}<code>{i.subject}</code>
                {i.idp_name && <span style={hint}> ({i.idp_name})</span>}
              </li>
            ))}
          </ul>
        ) : (
          <p style={{ opacity: 0.7, margin: 0 }}>No linked identities.</p>
        )}
      </section>
    </>
  );
}

const dlGrid: React.CSSProperties = {
  display: "grid",
  gridTemplateColumns: "max-content 1fr",
  gap: "0.3rem 0.75rem",
  margin: 0,
};
const dtStyle: React.CSSProperties = {
  opacity: 0.7,
  fontWeight: 500,
};
const ddStyle: React.CSSProperties = { margin: 0 };
const hint: React.CSSProperties = { opacity: 0.6, fontSize: "0.85rem" };
const tableStyle: React.CSSProperties = {
  width: "100%",
  borderCollapse: "collapse",
  fontSize: "0.9rem",
};
const trHead: React.CSSProperties = {
  textAlign: "left",
  borderBottom: "1px solid #ddd",
};
const trBody: React.CSSProperties = { borderBottom: "1px solid #f0f0f0" };
const thStyle: React.CSSProperties = { padding: "0.4rem 0.5rem" };
const tdStyle: React.CSSProperties = { padding: "0.4rem 0.5rem" };

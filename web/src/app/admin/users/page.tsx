"use client";

// Admin pane for users and user groups. Requires admin OR user_admin.
// Two tabs:
//
//   - Users: list every live user with their effective roles; rename
//     (admin path that overwrites the immutable handle); grant/revoke
//     roles (subject to CanGrantRole — user_admin can't grant
//     admin); soft-delete.
//   - User groups: list every live group with members and attached
//     roles; create new groups; soft-delete; manage memberships +
//     attached roles + mint invite links. Protected groups (those
//     carrying the admin role) are visually flagged; user_admin
//     callers can't manipulate them.

import useSWR, { mutate } from "swr";
import { useState } from "react";
import Link from "next/link";

import { formatUserLabel } from "@/lib/userLabel";
import { relativeTime } from "@/lib/relativeTime";
import { MultiPicker, PickerItem } from "@/components/MultiPicker";

const fetcher = async (url: string) => {
  const r = await fetch(url);
  if (!r.ok) {
    const body = await r.json().catch(() => ({}));
    throw new Error(body.error || `HTTP ${r.status}`);
  }
  return r.json();
};

type AdminUser = {
  id: string;
  username: string;
  display_name: string;
  label: string;
  email: string;
  status: string;
  last_login?: string;
  created_at: string;
  updated_at: string;
  roles?: string[];
};

type AdminGroup = {
  id: string;
  name: string;
  display_name: string;
  description: string;
  owner_id: string;
  owner_label?: string;
  created_at: string;
  updated_at: string;
  protected: boolean;
  roles?: string[];
  members?: { user_id: string; username: string; display_name: string; label: string; role: string }[];
};

type Me = { is_admin?: boolean; can_manage_users?: boolean };

export default function AdminUsersPage() {
  const { data: me } = useSWR<Me>("/api/v1/me", fetcher);
  const [tab, setTab] = useState<"users" | "groups">("users");

  if (me && me.can_manage_users === false) {
    return (
      <section className="card">
        <h2 style={{ marginTop: 0 }}>Forbidden</h2>
        <p>You need the <code>admin</code> or <code>user_admin</code> role.</p>
        <p><Link href="/profile/">Back to your profile</Link></p>
      </section>
    );
  }

  return (
    <>
      <section className="card">
        <h2 style={{ marginTop: 0 }}>User &amp; group administration</h2>
        <p style={{ opacity: 0.75, marginBottom: 0 }}>
          You are signed in as{" "}
          {me?.is_admin ? <strong>admin</strong> : <strong>user_admin</strong>}.
          {me?.can_manage_users && !me?.is_admin && (
            <>
              {" "}You can grant and revoke any role <em>except</em>{" "}
              <code>admin</code>, and you cannot modify groups that
              carry the <code>admin</code> role.
            </>
          )}
        </p>
      </section>

      <div style={{ display: "flex", gap: "0.5rem", marginBottom: "1rem" }}>
        <button onClick={() => setTab("users")}
          style={tabBtn(tab === "users")}>
          Users
        </button>
        <button onClick={() => setTab("groups")}
          style={tabBtn(tab === "groups")}>
          Groups
        </button>
      </div>

      {tab === "users" ? <UsersPanel me={me} /> : <GroupsPanel me={me} />}
    </>
  );
}

function tabBtn(active: boolean): React.CSSProperties {
  return {
    padding: "0.4rem 0.9rem",
    fontWeight: active ? 600 : 400,
    background: active ? "#1f1f1f" : "#eee",
    color: active ? "white" : "#222",
    border: "1px solid #ccc",
    borderRadius: 4,
    cursor: "pointer",
  };
}

// ---- Users tab ---------------------------------------------------

function UsersPanel({ me }: { me?: Me }) {
  const { data, error } = useSWR<{ users: AdminUser[] }>(
    "/api/v1/admin/users", fetcher, { refreshInterval: 10000 });

  if (error) {
    return (
      <section className="card">
        <p style={{ color: "#a00" }}>Failed: {String(error.message)}</p>
      </section>
    );
  }
  if (!data) return <section className="card">Loading…</section>;

  return (
    <section className="card">
      <h3 style={{ marginTop: 0 }}>Users ({data.users.length})</h3>
      <table style={tableStyle}>
        <thead>
          <tr style={trHead}>
            <th style={thStyle}>User</th>
            <th style={thStyle}>Email</th>
            <th style={thStyle}>Status</th>
            <th style={thStyle}>Roles</th>
            <th style={thStyle}>Last login</th>
            <th style={thStyle}>Actions</th>
          </tr>
        </thead>
        <tbody>
          {data.users.map((u) => (
            <UserRow key={u.id} u={u} me={me} />
          ))}
        </tbody>
      </table>
    </section>
  );
}

function UserRow({ u, me }: { u: AdminUser; me?: Me }) {
  const [renaming, setRenaming] = useState(false);
  const [newUsername, setNewUsername] = useState(u.username);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");

  async function call(url: string, init: RequestInit) {
    setBusy(true);
    setErr("");
    try {
      const r = await fetch(url, init);
      if (!r.ok) {
        const b = await r.json().catch(() => ({}));
        throw new Error(b.error || `HTTP ${r.status}`);
      }
      await mutate("/api/v1/admin/users");
    } catch (e: any) {
      setErr(String(e?.message || e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <tr style={trBody}>
      <td style={tdStyle}>
        {formatUserLabel(u)}
        <div style={{ fontSize: "0.7rem", opacity: 0.5 }}>{u.id}</div>
        {err && <div style={{ color: "#a00", fontSize: "0.75rem" }}>{err}</div>}
        {renaming && (
          <div style={{ marginTop: "0.3rem", display: "flex", gap: "0.3rem" }}>
            <input value={newUsername}
              onChange={(e) => setNewUsername(e.target.value)}
              style={{ fontFamily: "monospace", padding: "0.2rem 0.4rem" }} />
            <button disabled={busy} onClick={() =>
              call(`/api/v1/admin/users/${u.id}/rename`, {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ username: newUsername }),
              }).then(() => setRenaming(false))
            }>Save</button>
            <button onClick={() => setRenaming(false)}>Cancel</button>
          </div>
        )}
      </td>
      <td style={tdStyle}>{u.email}</td>
      <td style={tdStyle}>{u.status}</td>
      <td style={tdStyle}>
        <RolePills user={u} me={me} onChange={() =>
          mutate("/api/v1/admin/users")} />
      </td>
      <td style={tdStyle}>
        {u.last_login ? (
          <>
            {new Date(u.last_login).toLocaleDateString()}
            <span style={{ opacity: 0.6, fontSize: "0.8rem" }}>
              {" "}({relativeTime(u.last_login)})
            </span>
          </>
        ) : (
          <span style={{ opacity: 0.5 }}>never</span>
        )}
      </td>
      <td style={tdStyle}>
        <div style={{ display: "flex", gap: "0.3rem", flexWrap: "wrap" }}>
          {!renaming && (
            <button onClick={() => setRenaming(true)} disabled={busy}
              style={smallBtn}>Rename</button>
          )}
          <button onClick={() => {
            if (!confirm(`Delete ${u.username}? They can be restored later.`)) return;
            call(`/api/v1/admin/users/${u.id}`, { method: "DELETE" });
          }} disabled={busy} style={dangerBtn}>Delete</button>
        </div>
      </td>
    </tr>
  );
}

function RolePills({ user, me, onChange }: {
  user: AdminUser; me?: Me; onChange: () => void
}) {
  const { data: rolesResp } = useSWR<{ roles: string[] }>(
    "/api/v1/admin/roles", fetcher);
  const [showAdd, setShowAdd] = useState(false);

  async function grantMany(roles: string[]) {
    for (const role of roles) {
      const r = await fetch(`/api/v1/admin/users/${user.id}/roles`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ role }),
      });
      if (!r.ok) {
        const b = await r.json().catch(() => ({}));
        alert(b.error || `HTTP ${r.status}`);
      }
    }
    setShowAdd(false);
    onChange();
  }
  async function revoke(role: string) {
    const r = await fetch(
      `/api/v1/admin/users/${user.id}/roles/${encodeURIComponent(role)}`,
      { method: "DELETE" });
    if (!r.ok) {
      const b = await r.json().catch(() => ({}));
      alert(b.error || `HTTP ${r.status}`);
      return;
    }
    onChange();
  }

  const assigned = new Set(user.roles || []);
  const universe = rolesResp?.roles || [];
  // user_admin callers should not see "admin" as an addable role —
  // the server would 403 anyway. Filter it out of the picker too.
  const offerable = universe.filter((r) => me?.is_admin || r !== "admin");
  const items: PickerItem[] = offerable.map((r) => ({ value: r, label: r }));
  const allAssigned = offerable.every((r) => assigned.has(r));

  return (
    <div style={{ display: "grid", gap: "0.4rem" }}>
      <div style={{ display: "flex", flexWrap: "wrap", gap: "0.25rem", alignItems: "center" }}>
        {(user.roles || []).map((r) => {
          const adminGated = r === "admin" && !me?.is_admin;
          return (
            <span key={r} style={{
              padding: "0.1rem 0.45rem",
              borderRadius: 999,
              fontSize: "0.7rem",
              background: r === "admin" ? "#fce8e6"
                : r === "user_admin" ? "#fff4e0" : "#eee",
              color: r === "admin" ? "#a01" : "#222",
            }}>
              <code>{r}</code>
              <button title={adminGated
                ? "Only a full admin may revoke this role"
                : "Revoke this role"}
                disabled={adminGated}
                onClick={() => revoke(r)}
                style={{
                  marginLeft: "0.25rem", padding: 0, border: "none",
                  background: "transparent", cursor: adminGated ? "default" : "pointer",
                  opacity: adminGated ? 0.4 : 0.7,
                }}>×</button>
            </span>
          );
        })}
        {!allAssigned && !showAdd && (
          <button onClick={() => setShowAdd(true)} style={smallBtn}>
            + Add role
          </button>
        )}
      </div>
      {showAdd && !allAssigned && (
        <MultiPicker
          items={items}
          excluded={assigned}
          placeholder="Filter roles…"
          submitLabel="Grant"
          onSubmit={grantMany}
        />
      )}
    </div>
  );
}

// ---- Groups tab --------------------------------------------------

function GroupsPanel({ me }: { me?: Me }) {
  const { data, error } = useSWR<{ groups: AdminGroup[] }>(
    "/api/v1/admin/user-groups", fetcher, { refreshInterval: 10000 });
  const [showCreate, setShowCreate] = useState(false);

  if (error) {
    return (
      <section className="card">
        <p style={{ color: "#a00" }}>Failed: {String(error.message)}</p>
      </section>
    );
  }
  if (!data) return <section className="card">Loading…</section>;

  return (
    <>
      <section className="card">
        <div style={{ display: "flex", justifyContent: "space-between",
          alignItems: "baseline" }}>
          <h3 style={{ margin: 0 }}>Groups ({data.groups.length})</h3>
          <button onClick={() => setShowCreate(!showCreate)}>
            {showCreate ? "Cancel" : "+ New group"}
          </button>
        </div>
        {showCreate && <CreateGroup onCreated={() => {
          setShowCreate(false);
          mutate("/api/v1/admin/user-groups");
        }} />}
      </section>
      {data.groups.map((g) => <GroupCard key={g.id} g={g} me={me} />)}
    </>
  );
}

function CreateGroup({ onCreated }: { onCreated: () => void }) {
  const [name, setName] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [description, setDescription] = useState("");
  const [err, setErr] = useState("");

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    const r = await fetch("/api/v1/admin/user-groups", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name, display_name: displayName, description,
      }),
    });
    if (!r.ok) {
      const b = await r.json().catch(() => ({}));
      setErr(b.error || `HTTP ${r.status}`);
      return;
    }
    setErr("");
    onCreated();
  }

  return (
    <form onSubmit={submit} style={{ marginTop: "0.75rem",
      display: "grid", gap: "0.5rem", maxWidth: 480 }}>
      <label style={{ display: "grid", gap: "0.25rem" }}>
        <span>Name (slug)</span>
        <input value={name} required onChange={(e) => setName(e.target.value)}
          style={inputStyle} placeholder="platform" />
      </label>
      <label style={{ display: "grid", gap: "0.25rem" }}>
        <span>Display name</span>
        <input value={displayName} onChange={(e) => setDisplayName(e.target.value)}
          style={inputStyle} placeholder="Platform team" />
      </label>
      <label style={{ display: "grid", gap: "0.25rem" }}>
        <span>Description</span>
        <input value={description} onChange={(e) => setDescription(e.target.value)}
          style={inputStyle} />
      </label>
      {err && <p style={{ color: "#a00", margin: 0 }}>{err}</p>}
      <button type="submit">Create</button>
    </form>
  );
}

function GroupCard({ g, me }: { g: AdminGroup; me?: Me }) {
  const { data: detail } = useSWR<AdminGroup>(
    `/api/v1/admin/user-groups/${g.id}`, fetcher, { refreshInterval: 15000 });
  const dg = detail || g;
  const canManage = me?.is_admin || !g.protected;
  const [busy, setBusy] = useState(false);

  async function softDelete() {
    if (!confirm(`Delete group "${g.name}"?`)) return;
    setBusy(true);
    try {
      const r = await fetch(`/api/v1/admin/user-groups/${g.id}`,
        { method: "DELETE" });
      if (!r.ok) {
        const b = await r.json().catch(() => ({}));
        alert(b.error || `HTTP ${r.status}`);
        return;
      }
      mutate("/api/v1/admin/user-groups");
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="card">
      <div style={{ display: "flex", justifyContent: "space-between",
        alignItems: "baseline", flexWrap: "wrap", gap: "0.5rem" }}>
        <h3 style={{ margin: 0 }}>
          {dg.display_name || dg.name}{" "}
          <span style={{ fontWeight: 400, opacity: 0.6, fontSize: "0.85rem" }}>
            <code>{dg.name}</code>
          </span>
          {dg.protected && (
            <span style={{ marginLeft: "0.5rem", fontSize: "0.7rem",
              background: "#fce8e6", color: "#a01", padding: "0.1rem 0.4rem",
              borderRadius: 4 }}>
              admin-role group
            </span>
          )}
        </h3>
        <button onClick={softDelete} disabled={busy || !canManage}
          style={canManage ? dangerBtn : { ...dangerBtn, opacity: 0.5 }}>
          Delete
        </button>
      </div>
      {dg.description && <p style={{ marginTop: "0.25rem", opacity: 0.7 }}>{dg.description}</p>}
      <p style={{ fontSize: "0.8rem", opacity: 0.6, margin: "0.25rem 0 0.75rem" }}>
        Owner: {dg.owner_label || dg.owner_id}
        {" · "}created {new Date(dg.created_at).toLocaleDateString()}
        {" ("}{relativeTime(dg.created_at)}{")"}
      </p>

      <h4 style={{ margin: "0.5rem 0 0.25rem" }}>Attached roles</h4>
      <GroupRolePills group={dg} canManage={canManage} me={me} />

      <h4 style={{ margin: "0.75rem 0 0.25rem" }}>Members</h4>
      <GroupMembers group={dg} canManage={canManage} />

      <h4 style={{ margin: "0.75rem 0 0.25rem" }}>Invite</h4>
      <InviteMint groupID={g.id} canManage={canManage} />
    </section>
  );
}

function GroupRolePills({ group, canManage, me }: {
  group: AdminGroup; canManage: boolean; me?: Me
}) {
  const { data: rolesResp } = useSWR<{ roles: string[] }>(
    "/api/v1/admin/roles", fetcher);
  const [showAdd, setShowAdd] = useState(false);

  async function attachMany(roles: string[]) {
    for (const role of roles) {
      const r = await fetch(`/api/v1/admin/user-groups/${group.id}/roles`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ role }),
      });
      if (!r.ok) {
        const b = await r.json().catch(() => ({}));
        alert(b.error || `HTTP ${r.status}`);
      }
    }
    setShowAdd(false);
    mutate(`/api/v1/admin/user-groups/${group.id}`);
    mutate("/api/v1/admin/user-groups");
  }
  async function detach(role: string) {
    const r = await fetch(
      `/api/v1/admin/user-groups/${group.id}/roles/${encodeURIComponent(role)}`,
      { method: "DELETE" });
    if (!r.ok) {
      const b = await r.json().catch(() => ({}));
      alert(b.error || `HTTP ${r.status}`);
      return;
    }
    mutate(`/api/v1/admin/user-groups/${group.id}`);
    mutate("/api/v1/admin/user-groups");
  }

  const roles = group.roles || [];
  const assigned = new Set(roles);
  const universe = rolesResp?.roles || [];
  const offerable = universe.filter((r) => me?.is_admin || r !== "admin");
  const items: PickerItem[] = offerable.map((r) => ({ value: r, label: r }));
  const allAssigned = offerable.every((r) => assigned.has(r));

  return (
    <div style={{ display: "grid", gap: "0.4rem" }}>
      <div style={{ display: "flex", flexWrap: "wrap", gap: "0.3rem", alignItems: "center" }}>
        {roles.length === 0 && (
          <span style={{ opacity: 0.5, fontSize: "0.85rem" }}>(no roles)</span>
        )}
        {roles.map((r) => {
          const adminGated = r === "admin" && !me?.is_admin;
          return (
            <span key={r} style={{
              padding: "0.1rem 0.45rem", borderRadius: 999, fontSize: "0.75rem",
              background: r === "admin" ? "#fce8e6" : "#eee",
              color: r === "admin" ? "#a01" : "#222",
            }}>
              <code>{r}</code>
              <button disabled={!canManage || adminGated} onClick={() => detach(r)}
                style={{
                  marginLeft: "0.25rem", border: "none", padding: 0,
                  background: "transparent", cursor: (canManage && !adminGated) ? "pointer" : "default",
                  opacity: (canManage && !adminGated) ? 0.7 : 0.3,
                }}>×</button>
            </span>
          );
        })}
        {canManage && !allAssigned && !showAdd && (
          <button onClick={() => setShowAdd(true)} style={smallBtn}>
            + Attach role
          </button>
        )}
      </div>
      {showAdd && canManage && !allAssigned && (
        <MultiPicker
          items={items}
          excluded={assigned}
          placeholder="Filter roles…"
          submitLabel="Attach"
          onSubmit={attachMany}
        />
      )}
    </div>
  );
}

function GroupMembers({ group, canManage }: {
  group: AdminGroup; canManage: boolean
}) {
  const { data: usersResp } = useSWR<{ users: AdminUser[] }>(
    canManage ? "/api/v1/admin/users" : null, fetcher);
  const [showAdd, setShowAdd] = useState(false);
  const members = group.members || [];

  async function addMany(userIDs: string[]) {
    for (const uid of userIDs) {
      const r = await fetch(`/api/v1/admin/user-groups/${group.id}/members`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ user_id: uid }),
      });
      if (!r.ok) {
        const b = await r.json().catch(() => ({}));
        alert(b.error || `HTTP ${r.status}`);
      }
    }
    setShowAdd(false);
    mutate(`/api/v1/admin/user-groups/${group.id}`);
  }
  async function remove(uid: string) {
    if (!confirm("Remove this member?")) return;
    const r = await fetch(
      `/api/v1/admin/user-groups/${group.id}/members/${uid}`,
      { method: "DELETE" });
    if (!r.ok) {
      const b = await r.json().catch(() => ({}));
      alert(b.error || `HTTP ${r.status}`);
      return;
    }
    mutate(`/api/v1/admin/user-groups/${group.id}`);
  }

  const assigned = new Set(members.map((m) => m.user_id));
  const items: PickerItem[] = (usersResp?.users || []).map((u) => ({
    value: u.id,
    label: formatUserLabel(u),
    hint: u.email || undefined,
  }));

  return (
    <div>
      <table style={tableStyle}>
        <thead>
          <tr style={trHead}>
            <th style={thStyle}>Member</th>
            <th style={thStyle}>Role</th>
            <th style={thStyle}></th>
          </tr>
        </thead>
        <tbody>
          {members.map((m) => (
            <tr key={m.user_id} style={trBody}>
              <td style={tdStyle}>{formatUserLabel(m)}</td>
              <td style={tdStyle}>{m.role}</td>
              <td style={tdStyle}>
                {canManage && m.user_id !== group.owner_id && (
                  <button onClick={() => remove(m.user_id)} style={smallBtn}>
                    Remove
                  </button>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {canManage && (
        <div style={{ marginTop: "0.5rem" }}>
          {!showAdd ? (
            <button onClick={() => setShowAdd(true)} style={smallBtn}>
              + Add members
            </button>
          ) : (
            <MultiPicker
              items={items}
              excluded={assigned}
              placeholder="Search users by name, username, or email…"
              submitLabel="Add"
              onSubmit={addMany}
            />
          )}
        </div>
      )}
    </div>
  );
}

function InviteMint({ groupID, canManage }: {
  groupID: string; canManage: boolean
}) {
  const [email, setEmail] = useState("");
  const [role, setRole] = useState("member");
  const [allowsReg, setAllowsReg] = useState(true);
  const [ttlHours, setTTLHours] = useState(168); // 1 week
  const [mintedURL, setMintedURL] = useState("");
  const [err, setErr] = useState("");

  async function mint() {
    setErr("");
    const r = await fetch(`/api/v1/admin/user-groups/${groupID}/invites`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email, role,
        allows_registration: allowsReg,
        ttl_hours: ttlHours,
      }),
    });
    if (!r.ok) {
      const b = await r.json().catch(() => ({}));
      setErr(b.error || `HTTP ${r.status}`);
      return;
    }
    const b = await r.json();
    setMintedURL(b.url);
  }

  if (!canManage) {
    return <p style={{ opacity: 0.6, fontSize: "0.85rem", margin: 0 }}>
      Only admins may mint invites for this group.</p>;
  }
  return (
    <div>
      <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr",
        gap: "0.4rem", maxWidth: 540 }}>
        <label style={{ display: "grid", gap: "0.2rem" }}>
          <span>Email (optional pin)</span>
          <input value={email} onChange={(e) => setEmail(e.target.value)}
            style={inputStyle} />
        </label>
        <label style={{ display: "grid", gap: "0.2rem" }}>
          <span>Role on accept</span>
          <select value={role} onChange={(e) => setRole(e.target.value)}
            style={inputStyle}>
            <option value="member">member</option>
            <option value="admin">admin (group-scoped)</option>
          </select>
        </label>
        <label style={{ display: "grid", gap: "0.2rem" }}>
          <span>TTL (hours)</span>
          <input type="number" value={ttlHours}
            onChange={(e) => setTTLHours(parseInt(e.target.value, 10) || 168)}
            style={inputStyle} />
        </label>
        <label style={{ display: "flex", alignItems: "center",
          gap: "0.3rem", marginTop: "1rem" }}>
          <input type="checkbox" checked={allowsReg}
            onChange={(e) => setAllowsReg(e.target.checked)} />
          <span>Allow new-user registration via this invite</span>
        </label>
      </div>
      <div style={{ marginTop: "0.5rem", display: "flex", gap: "0.4rem" }}>
        <button onClick={mint}>Mint invite</button>
      </div>
      {err && <p style={{ color: "#a00", margin: "0.4rem 0 0" }}>{err}</p>}
      {mintedURL && (
        <div style={{ marginTop: "0.5rem",
          padding: "0.5rem", background: "#f4f4f4", borderRadius: 4 }}>
          <div style={{ fontSize: "0.8rem", opacity: 0.7, marginBottom: "0.25rem" }}>
            Share this URL (shown exactly once):
          </div>
          <code style={{ wordBreak: "break-all" }}>{mintedURL}</code>
          <button onClick={() => navigator.clipboard.writeText(mintedURL)}
            style={{ marginLeft: "0.5rem", fontSize: "0.75rem" }}>Copy</button>
        </div>
      )}
    </div>
  );
}

// ---- Shared styles -----------------------------------------------

const tableStyle: React.CSSProperties = {
  width: "100%", borderCollapse: "collapse", fontSize: "0.9rem",
};
const trHead: React.CSSProperties = {
  textAlign: "left", borderBottom: "1px solid #ddd",
};
const trBody: React.CSSProperties = { borderBottom: "1px solid #f0f0f0" };
const thStyle: React.CSSProperties = { padding: "0.35rem 0.5rem" };
const tdStyle: React.CSSProperties = { padding: "0.4rem 0.5rem" };
const inputStyle: React.CSSProperties = {
  width: "100%", boxSizing: "border-box", padding: "0.3rem 0.5rem",
};
const smallBtn: React.CSSProperties = {
  fontSize: "0.75rem", padding: "0.2rem 0.5rem",
};
const dangerBtn: React.CSSProperties = {
  fontSize: "0.75rem", padding: "0.2rem 0.5rem", color: "#a00",
};

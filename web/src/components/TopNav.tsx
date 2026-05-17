"use client";

// Top navigation. Client-side so the Profile / Admin entries can
// be gated on /api/v1/me — the static layout would otherwise show
// admin links to anonymous visitors and hide Profile from logged-
// in operators. Falls back to a sign-in link when /me reports
// authenticated=false.

import useSWR from "swr";

type Me = {
  authenticated: boolean;
  username?: string;
  display_name?: string;
  label?: string;
  can_manage_users?: boolean;
};

const fetcher = (url: string) =>
  fetch(url).then((r) => (r.ok ? r.json() : { authenticated: false }));

export default function TopNav() {
  const { data } = useSWR<Me>("/api/v1/me", fetcher,
    { refreshInterval: 30000 });

  return (
    <nav>
      <a href="/groups/">Groups</a>
      <a href="/factories/">Factories</a>
      <a href="/targets/">Targets</a>
      <a href="/clients/">Clients</a>
      <a href="/glideins/">Glideins</a>
      <a href="/archives/">Archives</a>
      <a href="/settings/">Target Pool</a>
      <span style={spacer} />
      {data?.authenticated ? (
        <>
          {data.can_manage_users && <a href="/admin/users/">Admin</a>}
          <a href="/profile/" title={data.label || data.username}>
            Profile{data.username ? <span style={chip}>{data.username}</span> : null}
          </a>
          <a href="/api/v1/auth/logout">Sign out</a>
        </>
      ) : (
        <a href="/api/v1/auth/login">Sign in</a>
      )}
    </nav>
  );
}

const spacer: React.CSSProperties = { flex: 1 };
const chip: React.CSSProperties = {
  marginLeft: "0.35rem",
  padding: "0.05rem 0.4rem",
  borderRadius: "0.6rem",
  background: "var(--bg)",
  fontSize: "0.75rem",
  fontWeight: 600,
  opacity: 0.75,
};

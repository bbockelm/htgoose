// Shared user-label formatter, matching internal/auth/label.go.
//
// Render order: "Display Name (username)" always when both are
// present. Anywhere the SPA renders a user — admin tables, group
// member lists, audit logs, recent-activity widgets — must call
// this helper. Two users with the same display_name would
// otherwise look identical in the UI and lead to wrong-target
// authorization decisions.

export type UserLike = {
  display_name?: string;
  username?: string;
  // Some endpoints return the pre-formatted label so the client
  // doesn't have to do the work. Prefer that when present.
  label?: string;
};

export function formatUserLabel(u: UserLike | null | undefined): string {
  if (!u) return "(unknown user)";
  if (u.label && u.label.trim()) return u.label;
  const display = (u.display_name || "").trim();
  const username = (u.username || "").trim();
  if (display && username) return `${display} (${username})`;
  if (display) return display;
  if (username) return username;
  return "(unknown user)";
}

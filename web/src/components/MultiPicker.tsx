"use client";

// Generic "pick one or more items from a known set with a text
// filter" widget used by the admin pane for both role pickers
// (well-known role names) and user pickers (visible-users list).
// Renders inline — a search input plus a scrollable checkbox
// list. The caller decides what `items` are, what to label them
// with, and what to do with the selected set.
//
// `excluded` is the set of items the caller has already attached
// to the target; entries in that set are filtered out so the
// list never offers a duplicate add. When `excluded` covers
// every available item, the whole widget renders empty placeholder
// text — the caller can also skip mounting it entirely.

import { useMemo, useState } from "react";

export type PickerItem = {
  value: string;        // Stable identifier sent to the server.
  label: string;        // Primary display text.
  hint?: string;        // Optional small secondary text (email, slug…).
};

export function MultiPicker({
  items, excluded, placeholder, submitLabel, onSubmit, disabled,
}: {
  items: PickerItem[];
  excluded?: Set<string>;
  placeholder?: string;
  submitLabel: string;
  onSubmit: (values: string[]) => Promise<void> | void;
  disabled?: boolean;
}) {
  const [filter, setFilter] = useState("");
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [busy, setBusy] = useState(false);

  const filtered = useMemo(() => {
    const ex = excluded ?? new Set<string>();
    const needle = filter.trim().toLowerCase();
    return items
      .filter((i) => !ex.has(i.value))
      .filter((i) => {
        if (!needle) return true;
        return (
          i.value.toLowerCase().includes(needle) ||
          i.label.toLowerCase().includes(needle) ||
          (i.hint ? i.hint.toLowerCase().includes(needle) : false)
        );
      });
  }, [items, excluded, filter]);

  if (items.length > 0 && filtered.length === 0 && !filter) {
    // Nothing left to pick — caller can render placeholder text
    // around this case, but we still want a sensible message if
    // they decide to keep us mounted anyway.
    return (
      <p style={emptyHint}>Nothing left to add.</p>
    );
  }

  function toggle(value: string) {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(value)) next.delete(value);
      else next.add(value);
      return next;
    });
  }

  async function commit() {
    if (selected.size === 0) return;
    setBusy(true);
    try {
      await onSubmit(Array.from(selected));
      setSelected(new Set());
      setFilter("");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div style={wrap}>
      <input
        placeholder={placeholder || "Filter…"}
        value={filter}
        onChange={(e) => setFilter(e.target.value)}
        style={input}
      />
      <div style={list}>
        {filtered.length === 0 && (
          <p style={emptyHint}>No matches for &ldquo;{filter}&rdquo;.</p>
        )}
        {filtered.map((i) => (
          <label key={i.value} style={row}>
            <input
              type="checkbox"
              checked={selected.has(i.value)}
              onChange={() => toggle(i.value)}
            />
            <span style={{ flex: 1 }}>
              <span style={{ fontWeight: 500 }}>{i.label}</span>
              {i.hint && (
                <span style={hintStyle}> · {i.hint}</span>
              )}
            </span>
          </label>
        ))}
      </div>
      <div style={{ display: "flex", gap: "0.4rem", alignItems: "center" }}>
        <button
          type="button"
          onClick={commit}
          disabled={busy || disabled || selected.size === 0}
        >
          {submitLabel}
          {selected.size > 0 ? ` (${selected.size})` : ""}
        </button>
        {selected.size > 0 && (
          <button
            type="button"
            onClick={() => setSelected(new Set())}
            disabled={busy}
            style={{ fontSize: "0.8rem" }}
          >
            Clear
          </button>
        )}
      </div>
    </div>
  );
}

const wrap: React.CSSProperties = {
  display: "grid", gap: "0.4rem", maxWidth: 420,
};
const input: React.CSSProperties = {
  padding: "0.3rem 0.5rem", boxSizing: "border-box", width: "100%",
};
const list: React.CSSProperties = {
  border: "1px solid #ddd", borderRadius: 4,
  maxHeight: "10rem", overflowY: "auto", background: "var(--bg-card, #fff)",
};
const row: React.CSSProperties = {
  display: "flex", alignItems: "center", gap: "0.5rem",
  padding: "0.25rem 0.5rem", cursor: "pointer",
  borderBottom: "1px solid #f0f0f0",
};
const hintStyle: React.CSSProperties = {
  opacity: 0.6, fontSize: "0.8rem",
};
const emptyHint: React.CSSProperties = {
  margin: 0, padding: "0.5rem", opacity: 0.6, fontSize: "0.85rem",
};

// Human-readable "5 days ago" / "in 2 hours" formatter used by
// the profile + admin views. Backed by Intl.RelativeTimeFormat so
// the strings localise correctly without an extra dependency.

const RTF = typeof Intl !== "undefined" && Intl.RelativeTimeFormat
  ? new Intl.RelativeTimeFormat(undefined, { numeric: "auto" })
  : null;

const UNITS: { unit: Intl.RelativeTimeFormatUnit; seconds: number }[] = [
  { unit: "year", seconds: 365 * 24 * 60 * 60 },
  { unit: "month", seconds: 30 * 24 * 60 * 60 },
  { unit: "week", seconds: 7 * 24 * 60 * 60 },
  { unit: "day", seconds: 24 * 60 * 60 },
  { unit: "hour", seconds: 60 * 60 },
  { unit: "minute", seconds: 60 },
  { unit: "second", seconds: 1 },
];

export function relativeTime(input: Date | string | undefined | null): string {
  if (!input) return "";
  const d = typeof input === "string" ? new Date(input) : input;
  if (isNaN(d.getTime())) return "";
  const diffMs = d.getTime() - Date.now();
  const sign = diffMs < 0 ? -1 : 1;
  const absSec = Math.abs(diffMs) / 1000;
  if (absSec < 30) return "just now";
  for (const { unit, seconds } of UNITS) {
    if (absSec >= seconds || unit === "second") {
      const value = Math.round(absSec / seconds) * sign;
      if (RTF) return RTF.format(value, unit);
      // Fallback (very old browsers / SSR without Intl): English-only.
      const abs = Math.abs(value);
      const u = abs === 1 ? unit : unit + "s";
      return value < 0 ? `${abs} ${u} ago` : `in ${abs} ${u}`;
    }
  }
  return "";
}

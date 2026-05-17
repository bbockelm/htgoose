"use client";

import useSWR from "swr";
import { useMemo, useState } from "react";

// fetcher throws on non-2xx so SWR populates its `error` slot
// rather than handing the server's error JSON to the rendering
// code, which then tries to .map() over a non-array and crashes.
const fetcher = async (url: string) => {
  const r = await fetch(url);
  if (!r.ok) {
    let detail = "";
    try {
      const body = await r.json();
      detail = body?.error ? `: ${body.error}` : "";
    } catch {
      /* not JSON; ignore */
    }
    throw new Error(`HTTP ${r.status}${detail}`);
  }
  return r.json();
};

type Archive = {
  id: string;
  group_id: string;
  group_name: string;
  entry_id: string;
  entry_name: string;
  resource_name: string;
  cluster_id: number;
  proc_id: number;
  final_state: string;
  size_bytes: number;
  created_at: string;
  expires_at: string;
};

type SearchHit = {
  archive_id: string;
  group_name: string;
  entry_name: string;
  resource_name: string;
  file_name: string;
  line_number: number;
  line: string;
};

type SearchResult = {
  hits: SearchHit[];
  archives_scanned: number;
  archives_matching: number;
  truncated: boolean;
  truncation_reason?: string;
};

// FilterMode is the listing scope. We expose two — by group or by
// entry — to match the backend's required filter shape. Search and
// bundle endpoints follow the same scoping.
type FilterMode = "group" | "entry";

export default function Archives() {
  const [filterMode, setFilterMode] = useState<FilterMode>("group");
  const [filterValue, setFilterValue] = useState("");
  // Query the listing only when a filter value is present; empty
  // string would just 400 against the backend.
  const listURL = useMemo(() => {
    if (!filterValue.trim()) return null;
    const key = filterMode === "group" ? "group_id" : "entry_id";
    return `/api/v1/factory/archive/glidein-logs?${key}=${encodeURIComponent(filterValue)}&limit=200`;
  }, [filterMode, filterValue]);
  const { data: archivesRaw, error: listError, isLoading: listLoading } =
    useSWR<Archive[]>(listURL, fetcher);
  // Defensive: never let the renderer below treat a non-array body
  // as iterable.
  const archives: Archive[] | undefined = Array.isArray(archivesRaw)
    ? archivesRaw
    : undefined;

  // Search is fired manually; we don't search-as-you-type because
  // each search decrypts every matching archive on the server.
  const [query, setQuery] = useState("");
  const [caseInsensitive, setCaseInsensitive] = useState(true);
  const [searchResult, setSearchResult] = useState<SearchResult | null>(null);
  const [searching, setSearching] = useState(false);
  const [searchError, setSearchError] = useState<string | null>(null);

  // Multi-select for the "download these specific archives as one
  // tarball" workflow.
  const [selectedIDs, setSelectedIDs] = useState<Set<string>>(new Set());

  const runSearch = async () => {
    if (!filterValue.trim() || !query.trim()) {
      setSearchError("filter and query are both required");
      return;
    }
    setSearching(true);
    setSearchError(null);
    const key = filterMode === "group" ? "group_id" : "entry_id";
    const url = `/api/v1/factory/archive/glidein-logs/search?${key}=${encodeURIComponent(filterValue)}&q=${encodeURIComponent(query)}&ci=${caseInsensitive ? 1 : 0}`;
    try {
      const r = await fetch(url);
      if (!r.ok) {
        const body = await r.text();
        throw new Error(`HTTP ${r.status}: ${body}`);
      }
      setSearchResult(await r.json());
    } catch (err) {
      setSearchError(String(err));
      setSearchResult(null);
    } finally {
      setSearching(false);
    }
  };

  const toggleSelect = (id: string) => {
    setSelectedIDs((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const selectAllVisible = () => {
    const next = new Set<string>();
    (archives || []).forEach((a) => next.add(a.id));
    setSelectedIDs(next);
  };
  const clearSelection = () => setSelectedIDs(new Set());

  const bundleScopeURL = () => {
    if (selectedIDs.size > 0) {
      return `/api/v1/factory/archive/glidein-logs/bundle?ids=${[...selectedIDs].join(",")}`;
    }
    if (!filterValue.trim()) return null;
    const key = filterMode === "group" ? "group_id" : "entry_id";
    return `/api/v1/factory/archive/glidein-logs/bundle?${key}=${encodeURIComponent(filterValue)}`;
  };

  const bundleURL = bundleScopeURL();
  // Archive ids the search produced — when search is in effect the
  // "matching" set narrows the bundle scope.
  const searchMatchedIDs = useMemo(() => {
    if (!searchResult) return null;
    const ids = new Set<string>();
    searchResult.hits.forEach((h) => ids.add(h.archive_id));
    return ids;
  }, [searchResult]);
  const bundleFromSearchURL = searchMatchedIDs && searchMatchedIDs.size > 0
    ? `/api/v1/factory/archive/glidein-logs/bundle?ids=${[...searchMatchedIDs].join(",")}`
    : null;

  return (
    <>
      <section className="card">
        <h2 style={{ marginTop: 0 }}>Glidein log archives</h2>
        <p style={{ opacity: 0.8 }}>
          Logs from completed glideins. Retained 90 days by default.
        </p>

        <div style={{ display: "flex", gap: "0.75rem", alignItems: "flex-end", flexWrap: "wrap", marginBottom: "1rem" }}>
          <label>
            Filter by{" "}
            <select
              value={filterMode}
              onChange={(e) => {
                setFilterMode(e.target.value as FilterMode);
                clearSelection();
                setSearchResult(null);
              }}
            >
              <option value="group">group id</option>
              <option value="entry">entry id</option>
            </select>
          </label>
          <label style={{ flex: 1, minWidth: "20rem" }}>
            {filterMode === "group" ? "Group ID" : "Entry ID"}
            <input
              type="text"
              value={filterValue}
              onChange={(e) => {
                setFilterValue(e.target.value);
                clearSelection();
                setSearchResult(null);
              }}
              placeholder={filterMode === "group" ? "e.g. uw-cms" : "e.g. CHTC-OSG"}
            />
          </label>
          {bundleURL && (
            <a
              className="btn primary"
              href={bundleURL}
              download
              style={{ whiteSpace: "nowrap" }}
            >
              Download all matching ({selectedIDs.size > 0 ? `${selectedIDs.size} selected` : "filter"})
            </a>
          )}
        </div>

        <div style={{ display: "flex", gap: "0.75rem", alignItems: "flex-end", flexWrap: "wrap" }}>
          <label style={{ flex: 1, minWidth: "20rem" }}>
            Search inside log contents
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="substring across every archived log file"
              onKeyDown={(e) => {
                if (e.key === "Enter") runSearch();
              }}
            />
          </label>
          <label className="checkbox-row">
            <input
              type="checkbox"
              checked={caseInsensitive}
              onChange={(e) => setCaseInsensitive(e.target.checked)}
            />{" "}
            case-insensitive
          </label>
          <button onClick={runSearch} disabled={searching}>
            {searching ? "Searching…" : "Search"}
          </button>
          {bundleFromSearchURL && (
            <a className="btn" href={bundleFromSearchURL} download>
              Download matching ({searchMatchedIDs?.size})
            </a>
          )}
        </div>
        {searchError && (
          <p style={{ color: "var(--err, #c00)", marginTop: "0.5rem" }}>{searchError}</p>
        )}
      </section>

      {searchResult && (
        <section className="card">
          <h3 style={{ marginTop: 0 }}>Search hits</h3>
          <p style={{ opacity: 0.7 }}>
            Scanned <strong>{searchResult.archives_scanned}</strong> archive(s);{" "}
            <strong>{searchResult.archives_matching}</strong> had matches;{" "}
            <strong>{searchResult.hits.length}</strong> total line(s).
            {searchResult.truncated && (
              <>
                {" "}
                <em>(truncated: {searchResult.truncation_reason})</em>
              </>
            )}
          </p>
          {searchResult.hits.length === 0 ? (
            <p>No hits.</p>
          ) : (
            <table>
              <thead>
                <tr>
                  <th>archive</th>
                  <th>file:line</th>
                  <th>line</th>
                </tr>
              </thead>
              <tbody>
                {searchResult.hits.map((h, i) => (
                  <tr key={`${h.archive_id}:${h.file_name}:${h.line_number}:${i}`}>
                    <td>
                      <a href={`/api/v1/factory/archive/glidein-logs/${h.archive_id}/download`}>
                        {h.resource_name || h.archive_id.slice(0, 8)}
                      </a>
                    </td>
                    <td style={{ fontFamily: "monospace", whiteSpace: "nowrap" }}>
                      {h.file_name}:{h.line_number}
                    </td>
                    <td style={{ fontFamily: "monospace", whiteSpace: "pre" }}>
                      {h.line}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </section>
      )}

      <section className="card">
        <h3 style={{ marginTop: 0 }}>
          Matching archives{" "}
          {archives && <span style={{ opacity: 0.6 }}>({archives.length})</span>}
        </h3>
        {listLoading && <p>Loading…</p>}
        {listError && <p style={{ color: "var(--err, #c00)" }}>{String(listError)}</p>}
        {!filterValue.trim() && (
          <p style={{ opacity: 0.7 }}>
            Set a filter above to load archives.
          </p>
        )}
        {archives && (
          <>
            <div style={{ marginBottom: "0.5rem", display: "flex", gap: "0.5rem" }}>
              <button onClick={selectAllVisible}>Select visible</button>
              <button onClick={clearSelection} disabled={selectedIDs.size === 0}>
                Clear ({selectedIDs.size})
              </button>
            </div>
            <table>
              <thead>
                <tr>
                  <th></th>
                  <th>resource</th>
                  <th>group</th>
                  <th>entry</th>
                  <th>final state</th>
                  <th>size</th>
                  <th>created</th>
                  <th>expires</th>
                  <th></th>
                </tr>
              </thead>
              <tbody>
                {archives.map((a) => (
                  <tr key={a.id}>
                    <td>
                      <input
                        type="checkbox"
                        checked={selectedIDs.has(a.id)}
                        onChange={() => toggleSelect(a.id)}
                      />
                    </td>
                    <td style={{ fontFamily: "monospace" }}>{a.resource_name}</td>
                    <td>{a.group_name}</td>
                    <td>{a.entry_name}</td>
                    <td>{a.final_state}</td>
                    <td>{formatBytes(a.size_bytes)}</td>
                    <td>{formatDate(a.created_at)}</td>
                    <td>{formatDate(a.expires_at)}</td>
                    <td>
                      <a
                        href={`/api/v1/factory/archive/glidein-logs/${a.id}/download`}
                        download
                      >
                        download
                      </a>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </>
        )}
      </section>
    </>
  );
}

function formatBytes(n: number) {
  if (!n) return "0";
  const units = ["B", "KiB", "MiB", "GiB"];
  let i = 0;
  let v = n;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v.toFixed(v >= 10 ? 0 : 1)} ${units[i]}`;
}

function formatDate(s: string) {
  if (!s) return "";
  const d = new Date(s);
  if (isNaN(d.getTime())) return s;
  return d.toISOString().replace("T", " ").slice(0, 16) + "Z";
}

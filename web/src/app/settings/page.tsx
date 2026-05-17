"use client";

// The "Target Pool" page: the single HTCondor pool this htgoose
// instance provisions glideins into. Holds the pool's collector,
// trust domain, and the signing key used to mint per-glidein
// IDTOKENs.

import useSWR from "swr";
import type React from "react";
import { useEffect, useState } from "react";

const fetcher = (url: string) => fetch(url).then((r) => r.json());

type Settings = Record<string, string>;

// Each row in the form. Adding a row here is the only step needed to
// surface a new setting in the UI; the backend bag is schemaless.
const FIELDS: Array<{
  key: string;
  label: string;
  placeholder?: string;
  hint: string;
  type?: "text" | "number";
}> = [
  {
    key: "target_pool",
    label: "Collector",
    placeholder: "collector.example.org:9618",
    hint: "COLLECTOR_HOST glideins advertise to.",
  },
  {
    key: "trust_domain",
    label: "Trust domain",
    placeholder: "wisc.edu",
    hint: "TRUST_DOMAIN of the target pool.",
  },
  {
    key: "frontend_name",
    label: "Frontend name",
    placeholder: "htgoose",
    hint: "Identity htgoose advertises in the FrontendName field of every glideclient ad. Must match the <frontend name=…> entry in any legacy GlideinWMS factory's frontend.descript. Leave blank if you don't route any factories through the glideinwms path.",
  },
  {
    key: "pressure_refresh_s",
    label: "Pressure refresh (seconds)",
    placeholder: "30",
    type: "number",
    hint: "How often the group-detail page re-queries pressure.",
  },
];

export default function SettingsPage() {
  const { data, mutate } = useSWR<Settings>("/api/v1/settings", fetcher);
  const [draft, setDraft] = useState<Settings>({});
  const [saving, setSaving] = useState(false);
  const [savedAt, setSavedAt] = useState<number | null>(null);

  useEffect(() => {
    if (data) setDraft({ ...data });
  }, [data]);

  async function save() {
    setSaving(true);
    try {
      const r = await fetch("/api/v1/settings", {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(draft),
      });
      if (!r.ok) throw new Error(await r.text());
      await mutate();
      setSavedAt(Date.now());
    } catch (e: any) {
      alert("Save failed: " + (e?.message || String(e)));
    } finally {
      setSaving(false);
    }
  }

  return (
    <>
      <section className="card">
        <h2 style={{ marginTop: 0 }}>Target Pool</h2>
        {FIELDS.map((f) => (
          <div key={f.key} className="field">
            <label>{f.label}</label>
            <input
              type={f.type || "text"}
              placeholder={f.placeholder}
              value={draft[f.key] ?? ""}
              onChange={(e) => setDraft({ ...draft, [f.key]: e.target.value })}
            />
            <div className="field-hint">{f.hint}</div>
          </div>
        ))}

        <div style={{ display: "flex", gap: "0.6rem", marginTop: "1rem", alignItems: "center" }}>
          <button className="primary" onClick={save} disabled={saving}>
            {saving ? "Saving…" : "Save"}
          </button>
          {savedAt ? (
            <span style={{ color: "var(--fg-muted)", fontSize: "0.85rem" }}>
              Saved {new Date(savedAt).toLocaleTimeString()}.
            </span>
          ) : null}
        </div>
      </section>

      <UserPoolPanel />
      <BundlesPanel />
    </>
  );
}

// BundlesPanel surfaces the HTCondor release tarball (still a
// legacy filesystem-path knob) at the top, then delegates the
// customization bundle to CustomizationBundleLibrary — the in-UI
// library + active pointer + clone + audit affordances.
function BundlesPanel() {
  type TarballInfo = {
    configured: boolean;
    url?: string;
    sha256?: string;
    size_bytes?: number;
    filename?: string;
  };
  const { data: condor } = useSWR<TarballInfo>(
    "/api/v1/factory/condor-tarball",
    fetcher,
  );
  return (
    <>
      <section className="card">
        <h2 style={{ marginTop: 0 }}>Bundles</h2>
        <p style={{ color: "var(--fg-muted)" }}>
          What every submitted glidein downloads before it runs.
          The HTCondor release tarball is configured by setting{" "}
          <code>HTGOOSE_FACTORY_CONDOR_TARBALL</code> in the daemon's
          HTCondor config and restarting htgoose. The customization
          bundle is an in-UI library: upload one or more, mark one
          active, and every newly-submitted glidein verifies the
          SHA-256 before unpacking.
        </p>
        <BundleRow title="HTCondor release" info={condor} required />
      </section>
      <CustomizationBundleLibrary />
    </>
  );
}

// CustomizationBundleLibrary is the in-UI library for the bundle
// the glidein unpacks alongside its condor install. Operators
// upload either a prebuilt .tar.gz or a directory of loose files
// (the daemon packs the latter), mark exactly one row "active" to
// drive new glidein submissions, and clone existing rows when they
// want to fork one for editing. Audit columns (who uploaded / who
// flipped the active pointer + when) come from the server.
//
// Convention reminder for hint text: a bundle's well-known
// entries are condor_config (appended), validate.sh (run at
// startup), and files/ (made available to those scripts) — same
// shape internal/glidein/customization.go expects.
function CustomizationBundleLibrary() {
  type Bundle = {
    id: string;
    name: string;
    description: string;
    filename: string;
    sha256: string;
    size_bytes: number;
    cloned_from_id?: string;
    created_at: string;
    created_by_user_id?: string;
    created_by_username?: string;
  };
  type ListResp = { bundles: Bundle[]; active_id: string };

  const { data, mutate, error } = useSWR<ListResp>(
    "/api/v1/factory/customization-bundles",
    fetcher,
  );
  const [busy, setBusy] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<string | null>(null);
  const [feedbackErr, setFeedbackErr] = useState<string | null>(null);
  const [uploadOpen, setUploadOpen] = useState(false);

  async function setActive(id: string) {
    setBusy("active:" + id);
    setFeedbackErr(null);
    try {
      const r = await fetch("/api/v1/factory/customization-bundles/active", {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ bundle_id: id }),
      });
      if (!r.ok) throw new Error(`HTTP ${r.status}: ${await r.text()}`);
      setFeedback("Active bundle updated.");
      await mutate();
    } catch (e: any) {
      setFeedbackErr(e?.message || String(e));
    } finally {
      setBusy(null);
    }
  }

  async function clearActive() {
    setBusy("active:clear");
    setFeedbackErr(null);
    try {
      const r = await fetch("/api/v1/factory/customization-bundles/active", {
        method: "DELETE",
      });
      if (r.status !== 204 && !r.ok) {
        throw new Error(`HTTP ${r.status}: ${await r.text()}`);
      }
      setFeedback("Cleared active bundle.");
      await mutate();
    } catch (e: any) {
      setFeedbackErr(e?.message || String(e));
    } finally {
      setBusy(null);
    }
  }

  async function deleteBundle(b: Bundle) {
    if (!confirm(`Delete bundle “${b.name}”? This cannot be undone.`)) return;
    setBusy("delete:" + b.id);
    setFeedbackErr(null);
    try {
      const r = await fetch(
        "/api/v1/factory/customization-bundles/" + b.id,
        { method: "DELETE" },
      );
      if (r.status !== 204 && !r.ok) {
        throw new Error(`HTTP ${r.status}: ${await r.text()}`);
      }
      setFeedback(`Deleted “${b.name}”.`);
      await mutate();
    } catch (e: any) {
      setFeedbackErr(e?.message || String(e));
    } finally {
      setBusy(null);
    }
  }

  async function cloneBundle(b: Bundle) {
    const name = prompt(`Clone “${b.name}” as:`, b.name + " (copy)");
    if (!name) return;
    setBusy("clone:" + b.id);
    setFeedbackErr(null);
    try {
      const r = await fetch(
        "/api/v1/factory/customization-bundles/" + b.id + "/clone",
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ name, description: b.description }),
        },
      );
      if (!r.ok) throw new Error(`HTTP ${r.status}: ${await r.text()}`);
      setFeedback(`Cloned to “${name}”.`);
      await mutate();
    } catch (e: any) {
      setFeedbackErr(e?.message || String(e));
    } finally {
      setBusy(null);
    }
  }

  const bundles = data?.bundles || [];
  const activeID = data?.active_id || "";

  return (
    <section className="card">
      <div style={{ display: "flex", alignItems: "center", gap: "0.5rem" }}>
        <h2 style={{ marginTop: 0, marginBottom: 0, flex: 1 }}>
          Customization bundles
        </h2>
        <button
          className="primary"
          onClick={() => setUploadOpen((v) => !v)}
          disabled={!!busy}
        >
          {uploadOpen ? "Cancel upload" : "Upload new"}
        </button>
      </div>
      <p style={{ color: "var(--fg-muted)", marginTop: "0.4rem" }}>
        Library of tarballs the glidein unpacks alongside its
        HTCondor install. The row marked <strong>Active</strong>{" "}
        is the one new glidein submissions pull from{" "}
        <code>/dl/customization</code>. Each bundle is a gzipped tar
        with the convention: <code>condor_config</code> (appended),{" "}
        <code>validate.sh</code> (run at startup), and{" "}
        <code>files/</code> (made available to those scripts). No
        active row means new glideins skip the customization step.
      </p>

      {error && (
        <p style={{ color: "var(--err, #c00)" }}>
          {String((error as Error).message || error)}
        </p>
      )}

      {uploadOpen && (
        <CustomizationBundleUploader
          onDone={async (msg) => {
            setFeedback(msg);
            setFeedbackErr(null);
            setUploadOpen(false);
            await mutate();
          }}
          onError={(e) => setFeedbackErr(e)}
        />
      )}

      {(feedback || feedbackErr) && (
        <div style={{ margin: "0.5rem 0" }}>
          {feedback && (
            <span style={{ color: "var(--fg-muted)", fontSize: "0.85rem" }}>
              {feedback}
            </span>
          )}
          {feedbackErr && (
            <span style={{ color: "var(--err, #c00)", fontSize: "0.85rem" }}>
              {feedbackErr}
            </span>
          )}
        </div>
      )}

      {bundles.length === 0 ? (
        <p style={{ color: "var(--fg-muted)", fontStyle: "italic" }}>
          No bundles uploaded yet. Click <em>Upload new</em> to add one.
        </p>
      ) : (
        <table style={{ width: "100%", borderCollapse: "collapse", fontSize: "0.88rem" }}>
          <thead>
            <tr style={{ textAlign: "left", borderBottom: "1px solid var(--border, #ccc)" }}>
              <th style={{ padding: "0.4rem 0.3rem", width: "1%" }}>Active</th>
              <th style={{ padding: "0.4rem 0.3rem" }}>Name</th>
              <th style={{ padding: "0.4rem 0.3rem" }}>SHA-256 / size</th>
              <th style={{ padding: "0.4rem 0.3rem" }}>Uploaded by</th>
              <th style={{ padding: "0.4rem 0.3rem", width: "1%" }}></th>
            </tr>
          </thead>
          <tbody>
            {bundles.map((b) => {
              const isActive = activeID === b.id;
              return (
                <tr
                  key={b.id}
                  style={{
                    borderBottom: "1px solid var(--border, #eee)",
                    background: isActive ? "rgba(63,178,127,0.08)" : undefined,
                  }}
                >
                  <td style={{ padding: "0.4rem 0.3rem", verticalAlign: "top" }}>
                    <input
                      type="radio"
                      name="active-bundle"
                      checked={isActive}
                      disabled={!!busy}
                      onChange={() => setActive(b.id)}
                      title={isActive ? "Currently active" : "Make this the active bundle"}
                    />
                  </td>
                  <td style={{ padding: "0.4rem 0.3rem", verticalAlign: "top" }}>
                    <div style={{ fontWeight: 600 }}>{b.name}</div>
                    {b.description && (
                      <div style={{ color: "var(--fg-muted)", fontSize: "0.82rem" }}>
                        {b.description}
                      </div>
                    )}
                    {b.cloned_from_id && (
                      <div style={{ fontSize: "0.78rem", opacity: 0.6 }}>
                        cloned from <code>{b.cloned_from_id.slice(0, 8)}…</code>
                      </div>
                    )}
                  </td>
                  <td style={{ padding: "0.4rem 0.3rem", verticalAlign: "top", fontFamily: "monospace", fontSize: "0.78rem" }}>
                    <div style={{ wordBreak: "break-all" }}>{b.sha256.slice(0, 16)}…</div>
                    <div style={{ opacity: 0.6 }}>{formatSize(b.size_bytes)}</div>
                  </td>
                  <td style={{ padding: "0.4rem 0.3rem", verticalAlign: "top", fontSize: "0.82rem" }}>
                    <div>{b.created_by_username || "—"}</div>
                    <div style={{ opacity: 0.6 }}>{formatDate(b.created_at)}</div>
                  </td>
                  <td style={{ padding: "0.4rem 0.3rem", verticalAlign: "top", whiteSpace: "nowrap" }}>
                    <a
                      href={"/api/v1/factory/customization-bundles/" + b.id + "/download"}
                      style={{ marginRight: "0.4rem" }}
                    >
                      Download
                    </a>
                    <button
                      onClick={() => cloneBundle(b)}
                      disabled={!!busy}
                      style={{ marginRight: "0.4rem" }}
                    >
                      Clone
                    </button>
                    <button
                      onClick={() => deleteBundle(b)}
                      disabled={!!busy || isActive}
                      title={
                        isActive
                          ? "Choose another active bundle before deleting this one"
                          : "Delete this bundle"
                      }
                      style={{ color: isActive ? undefined : "var(--err, #c00)" }}
                    >
                      Delete
                    </button>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      )}

      {activeID && (
        <div style={{ marginTop: "0.5rem", textAlign: "right" }}>
          <button onClick={clearActive} disabled={!!busy} style={{ fontSize: "0.85rem" }}>
            Clear active (glideins will skip customization)
          </button>
        </div>
      )}
    </section>
  );
}

// CustomizationBundleUploader posts a multipart upload to the
// library API. Two file-input modes:
//
//   - "tarball" — single .tar.gz the operator already built;
//     uploaded verbatim under the "tarball" form field.
//   - "files"   — a folder picker (webkitdirectory) or any number
//     of individual files; the browser exposes webkitRelativePath
//     for each entry, which we resend as the per-part filename so
//     the daemon's PackBundle reproduces the directory layout.
function CustomizationBundleUploader({
  onDone,
  onError,
}: {
  onDone: (msg: string) => void | Promise<void>;
  onError: (msg: string) => void;
}) {
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [mode, setMode] = useState<"tarball" | "files">("files");
  const [tarball, setTarball] = useState<File | null>(null);
  const [files, setFiles] = useState<File[]>([]);
  const [uploading, setUploading] = useState(false);

  async function submit(ev: React.FormEvent) {
    ev.preventDefault();
    if (!name.trim()) {
      onError("name is required");
      return;
    }
    if (mode === "tarball" && !tarball) {
      onError("choose a .tar.gz file");
      return;
    }
    if (mode === "files" && files.length === 0) {
      onError("choose at least one file or a directory");
      return;
    }
    setUploading(true);
    try {
      const form = new FormData();
      form.append("name", name.trim());
      form.append("description", description);
      if (mode === "tarball" && tarball) {
        form.append("tarball", tarball, tarball.name);
      } else {
        for (const f of files) {
          // webkitRelativePath is "" for plain multi-file uploads
          // and "<root>/sub/file" for webkitdirectory; either way
          // we want the path that should land inside the tarball.
          const rel = (f as any).webkitRelativePath || f.name;
          form.append("files", f, rel);
        }
      }
      const r = await fetch("/api/v1/factory/customization-bundles", {
        method: "POST",
        body: form,
      });
      if (!r.ok) throw new Error(`HTTP ${r.status}: ${await r.text()}`);
      const created = await r.json();
      await onDone(`Uploaded “${created?.name || name}”.`);
      setName("");
      setDescription("");
      setTarball(null);
      setFiles([]);
    } catch (e: any) {
      onError(e?.message || String(e));
    } finally {
      setUploading(false);
    }
  }

  return (
    <form
      onSubmit={submit}
      style={{
        border: "1px solid var(--border, #ccc)",
        borderRadius: 6,
        padding: "0.75rem",
        margin: "0.6rem 0",
      }}
    >
      <div className="field">
        <label>Name</label>
        <input
          type="text"
          value={name}
          onChange={(e) => setName(e.target.value)}
          placeholder="e.g. site-cvmfs-with-eos"
        />
      </div>
      <div className="field">
        <label>Description (optional)</label>
        <input
          type="text"
          value={description}
          onChange={(e) => setDescription(e.target.value)}
          placeholder="what this bundle does and when to pick it"
        />
      </div>
      <div className="field">
        <label>Source</label>
        <div style={{ display: "flex", gap: "1rem", fontSize: "0.9rem" }}>
          <label style={{ fontWeight: "normal" }}>
            <input
              type="radio"
              checked={mode === "files"}
              onChange={() => setMode("files")}
            />{" "}
            Loose files / directory (packed server-side)
          </label>
          <label style={{ fontWeight: "normal" }}>
            <input
              type="radio"
              checked={mode === "tarball"}
              onChange={() => setMode("tarball")}
            />{" "}
            Pre-built <code>.tar.gz</code>
          </label>
        </div>
      </div>
      {mode === "tarball" ? (
        <div className="field">
          <label>Tarball</label>
          <input
            type="file"
            accept=".tar.gz,.tgz,application/gzip,application/x-gzip"
            onChange={(e) => setTarball(e.target.files?.[0] ?? null)}
          />
          {tarball && (
            <div className="field-hint">
              {tarball.name} · {formatSize(tarball.size)}
            </div>
          )}
        </div>
      ) : (
        <div className="field">
          <label>Files</label>
          <div style={{ display: "flex", gap: "1rem", flexWrap: "wrap" }}>
            <input
              type="file"
              multiple
              onChange={(e) =>
                setFiles(e.target.files ? Array.from(e.target.files) : [])
              }
            />
            <DirectoryInput
              onPick={(picked) => setFiles(picked)}
            />
          </div>
          {files.length > 0 && (
            <div className="field-hint">
              {files.length} file{files.length === 1 ? "" : "s"}
              {" · "}
              {formatSize(files.reduce((s, f) => s + f.size, 0))}
              <ul
                style={{
                  margin: "0.3rem 0 0",
                  paddingLeft: "1rem",
                  maxHeight: 180,
                  overflowY: "auto",
                  fontFamily: "monospace",
                  fontSize: "0.78rem",
                }}
              >
                {files.slice(0, 50).map((f, i) => (
                  <li key={i}>
                    {(f as any).webkitRelativePath || f.name}
                  </li>
                ))}
                {files.length > 50 && (
                  <li style={{ opacity: 0.6 }}>
                    … and {files.length - 50} more
                  </li>
                )}
              </ul>
            </div>
          )}
        </div>
      )}
      <div style={{ display: "flex", gap: "0.5rem", marginTop: "0.5rem" }}>
        <button className="primary" type="submit" disabled={uploading}>
          {uploading ? "Uploading…" : "Upload"}
        </button>
      </div>
    </form>
  );
}

// DirectoryInput wraps <input type=file webkitdirectory>. Split
// out because React types don't include the non-standard
// `webkitdirectory` attribute and ts-ignore reads cleaner when
// localized.
function DirectoryInput({
  onPick,
}: {
  onPick: (files: File[]) => void;
}) {
  return (
    <input
      type="file"
      // @ts-expect-error — non-standard but supported in Chrome/Edge/Safari
      webkitdirectory=""
      directory=""
      multiple
      onChange={(e) =>
        onPick(e.target.files ? Array.from(e.target.files) : [])
      }
    />
  );
}

function formatSize(n: number): string {
  if (!n) return "0 B";
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(1)} MiB`;
  return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GiB`;
}

function formatDate(iso: string): string {
  try {
    return new Date(iso).toLocaleString();
  } catch {
    return iso;
  }
}

function BundleRow({
  title,
  info,
  required,
  hintWhenUnset,
}: {
  title: string;
  info?: {
    configured: boolean;
    url?: string;
    sha256?: string;
    size_bytes?: number;
    filename?: string;
  };
  required?: boolean;
  hintWhenUnset?: React.ReactNode;
}) {
  const configured = !!info?.configured;
  return (
    <div className="field" style={{ marginBottom: "1rem" }}>
      <label style={{ display: "flex", alignItems: "center", gap: "0.5rem" }}>
        <span>{title}</span>
        {configured ? (
          <span style={{ color: "var(--ok, #198754)", fontSize: "0.8rem" }}>
            ✓ serving
          </span>
        ) : required ? (
          <span style={{ color: "var(--err, #c00)", fontSize: "0.8rem" }}>
            not configured — glideins will fail to start
          </span>
        ) : (
          <span style={{ opacity: 0.6, fontSize: "0.8rem" }}>not configured</span>
        )}
      </label>
      {configured ? (
        <dl
          style={{
            display: "grid",
            gridTemplateColumns: "max-content 1fr",
            gap: "0.15rem 0.7rem",
            margin: "0.25rem 0 0",
            fontFamily: "monospace",
            fontSize: "0.82rem",
          }}
        >
          <dt style={{ opacity: 0.65 }}>file</dt>
          <dd style={{ margin: 0 }}>{info?.filename}</dd>
          <dt style={{ opacity: 0.65 }}>url</dt>
          <dd style={{ margin: 0, wordBreak: "break-all" }}>{info?.url}</dd>
          <dt style={{ opacity: 0.65 }}>sha256</dt>
          <dd style={{ margin: 0, wordBreak: "break-all" }}>{info?.sha256}</dd>
          <dt style={{ opacity: 0.65 }}>size</dt>
          <dd style={{ margin: 0 }}>
            {info?.size_bytes
              ? `${(info.size_bytes / (1024 * 1024)).toFixed(1)} MiB`
              : "—"}
          </dd>
        </dl>
      ) : (
        hintWhenUnset && (
          <div className="field-hint" style={{ marginTop: "0.25rem" }}>
            {hintWhenUnset}
          </div>
        )
      )}
    </div>
  );
}

// UserPoolPanel manages the frontend-wide HTCondor user-pool
// signing key. The factory mints a fresh per-glidein IDTOKEN
// (unique JTI, subject "<entry>@<trust_domain>") off this key on
// every submit; nothing else is stored about the token. The key
// itself is envelope-encrypted at rest by the same KEK that
// protects glidein_credentials.
//
// Lives on the settings page because collector + trust_domain
// (the matched pool coordinates) already live here as target_pool
// and trust_domain — this panel adds the signing key alongside
// them so the operator has one place to configure the pool.
function UserPoolPanel() {
  // active_strategy is the wire-level "what will Mint do" flag:
  // "signing_key" (preferred when present), "static_token"
  // (fallback when only a token is configured), or empty when
  // neither credential is set.
  // Public claims of the stored static token. Surfaced by the
  // server's Get so the operator can see "what did I upload?"
  // without us ever returning the token's signature. All fields
  // optional; absent ones are hidden from the UI.
  type JWTClaims = {
    subject?: string;
    issuer?: string;
    issued_at?: number;
    expires_at?: number;
    scope?: string;
  };
  type UPConfig = {
    collector: string;
    trust_domain: string;
    key_id: string;
    has_signing_key: boolean;
    has_static_token: boolean;
    active_strategy: "" | "signing_key" | "static_token";
    updated_at?: string;
    static_token_claims?: JWTClaims;
  };
  const { data, error, mutate } = useSWR<UPConfig>(
    "/api/v1/user-pool",
    async (url: string) => {
      const r = await fetch(url);
      if (r.status === 404) {
        // No config yet — render the empty form.
        return {
          collector: "",
          trust_domain: "",
          key_id: "POOL",
          has_signing_key: false,
          has_static_token: false,
          active_strategy: "" as const,
          static_token_claims: {},
        };
      }
      if (r.status === 503) {
        // KEK not loaded — caller can't paste a credential. We
        // still return a stub so the form can render an
        // explanatory hint; the actual error is surfaced inline.
        throw new Error("KEK not loaded on the daemon");
      }
      if (!r.ok) throw new Error(`HTTP ${r.status}: ${await r.text()}`);
      return r.json();
    },
  );

  // TestResult shape mirrors the server's UserPoolStore.TestResult.
  type TestResult = {
    ok: boolean;
    strategy: string;
    stage: string;
    error?: string;
    subject?: string;
    collector?: string;
    trust_domain?: string;
    negotiated_auth_method?: string;
    authenticated_user?: string;
    encryption?: boolean;
  };

  const [keyID, setKeyID] = useState("POOL");
  const [signingKeyB64, setSigningKeyB64] = useState("");
  const [staticToken, setStaticToken] = useState("");
  const [saving, setSaving] = useState(false);
  const [saveErr, setSaveErr] = useState<string | null>(null);
  const [savedAt, setSavedAt] = useState<number | null>(null);
  // Test state is per-strategy — operator can have an in-flight
  // test of the signing key showing a result while they edit the
  // static-token textarea.
  const [keyTest, setKeyTest] = useState<TestResult | null>(null);
  const [tokenTest, setTokenTest] = useState<TestResult | null>(null);
  const [testing, setTesting] = useState<"" | "signing_key" | "static_token">("");

  useEffect(() => {
    if (data?.key_id) setKeyID(data.key_id);
  }, [data?.key_id]);

  // saveOne writes just one credential through the PUT endpoint.
  // Empty fields on the wire mean "leave alone", so by sending
  // only the strategy's own field we never touch the other half.
  async function saveOne(which: "signing_key" | "static_token") {
    setSaving(true);
    setSaveErr(null);
    try {
      const body: Record<string, string> = { key_id: keyID };
      if (which === "signing_key") {
        if (signingKeyB64.trim() === "") {
          throw new Error("paste the base64 signing key first");
        }
        body.signing_key_b64 = signingKeyB64.trim();
      } else {
        if (staticToken.trim() === "") {
          throw new Error("paste the IDTOKEN first");
        }
        body.static_token = staticToken.trim();
      }
      const r = await fetch("/api/v1/user-pool", {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      if (!r.ok) {
        const txt = await r.text();
        throw new Error(`HTTP ${r.status}: ${txt}`);
      }
      // Clear the just-saved input — sealed, no reason to keep
      // the cleartext lingering in the form.
      if (which === "signing_key") setSigningKeyB64("");
      else setStaticToken("");
      setSavedAt(Date.now());
      await mutate();
    } catch (e: any) {
      setSaveErr(e?.message || String(e));
    } finally {
      setSaving(false);
    }
  }

  // testOne posts to /user-pool/test forcing the specific
  // strategy. If the paste textarea has draft bytes those flow
  // in, otherwise the test uses whatever's stored. Result lands
  // in the per-strategy slot and renders inline.
  async function testOne(which: "signing_key" | "static_token") {
    setTesting(which);
    const setter = which === "signing_key" ? setKeyTest : setTokenTest;
    setter(null);
    try {
      const body: Record<string, string> = {
        strategy: which,
        key_id: keyID,
      };
      if (which === "signing_key" && signingKeyB64.trim() !== "") {
        body.signing_key_b64 = signingKeyB64.trim();
      }
      if (which === "static_token" && staticToken.trim() !== "") {
        body.static_token = staticToken.trim();
      }
      const r = await fetch("/api/v1/user-pool/test", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      if (!r.ok) {
        const txt = await r.text();
        throw new Error(`HTTP ${r.status}: ${txt}`);
      }
      setter(await r.json());
    } catch (e: any) {
      setter({
        ok: false,
        strategy: which,
        stage: "request",
        error: e?.message || String(e),
      });
    } finally {
      setTesting("");
    }
  }

  // clearOne wipes a single credential via the per-credential
  // DELETE endpoint. Used so the operator can "swap" credential
  // strategy without nuking the other half.
  async function clearOne(which: "signing-key" | "static-token", label: string) {
    if (!confirm(`Delete the stored ${label}?`)) return;
    setSaving(true);
    setSaveErr(null);
    try {
      const r = await fetch(`/api/v1/user-pool/${which}`, { method: "DELETE" });
      if (r.status !== 204 && !r.ok) {
        throw new Error(`HTTP ${r.status}: ${await r.text()}`);
      }
      setSavedAt(Date.now());
      await mutate();
    } catch (e: any) {
      setSaveErr(e?.message || String(e));
    } finally {
      setSaving(false);
    }
  }

  const collectorMissing = !data?.collector;
  const trustDomainMissing = !data?.trust_domain;
  const keyConfigured = !!data?.has_signing_key;
  const tokenConfigured = !!data?.has_static_token;
  const activeStrategy = data?.active_strategy || "";

  return (
    <section className="card">
      <h2 style={{ marginTop: 0 }}>User-pool credential</h2>
      <p style={{ color: "var(--fg-muted)" }}>
        How glideins authenticate to the user pool. Two options;
        both are sealed at rest by the credential KEK and never
        returned by any API:
        <br />
        <strong>Signing key</strong> (production): paste the pool
        password file. The daemon mints a fresh per-glidein JWT
        per submit, with a unique <code>jti</code> and subject{" "}
        <code>&lt;entry&gt;@&lt;trust_domain&gt;</code>.
        <br />
        <strong>Static IDTOKEN</strong> (testing): paste a
        pre-minted token. The daemon hands the same bytes to every
        glidein. Easier for bring-up; weaker security (no
        per-glidein JTI; one leak compromises every active glidein).
        <br />
        <em>When both are configured the signing key wins.</em>
      </p>

      {error && (
        <p style={{ color: "var(--err, #c00)" }}>
          {String((error as Error).message || error)}
        </p>
      )}

      <div className="field">
        <label>Status</label>
        <div style={{ fontSize: "0.9rem" }}>
          <div>
            collector:{" "}
            {collectorMissing ? (
              <span style={{ color: "var(--err, #c00)" }}>
                not set — configure <code>target_pool</code> above
              </span>
            ) : (
              <code>{data?.collector}</code>
            )}
          </div>
          <div>
            trust domain:{" "}
            {trustDomainMissing ? (
              <span style={{ color: "var(--err, #c00)" }}>
                not set — configure <code>trust_domain</code> above
              </span>
            ) : (
              <code>{data?.trust_domain}</code>
            )}
          </div>
          <div>
            signing key:{" "}
            {keyConfigured ? (
              <span style={{ color: "var(--ok, #198754)" }}>
                ✓ configured ({data?.key_id})
              </span>
            ) : (
              <span style={{ opacity: 0.6 }}>not set</span>
            )}
          </div>
          <div>
            static token:{" "}
            {tokenConfigured ? (
              <span style={{ color: "var(--ok, #198754)" }}>✓ configured</span>
            ) : (
              <span style={{ opacity: 0.6 }}>not set</span>
            )}
          </div>
          <div style={{ marginTop: "0.3rem" }}>
            active strategy:{" "}
            {activeStrategy === "signing_key" && (
              <strong style={{ color: "var(--ok, #198754)" }}>
                signing-key (per-glidein minting)
              </strong>
            )}
            {activeStrategy === "static_token" && (
              <strong style={{ color: "var(--warn, #856404)" }}>
                static token (fallback)
              </strong>
            )}
            {activeStrategy === "" && (
              <span style={{ color: "var(--err, #c00)" }}>
                none — glidein submissions will fail
              </span>
            )}
            {data?.updated_at && (
              <span style={{ opacity: 0.6 }}>
                {" "}
                — updated {new Date(data.updated_at).toLocaleString()}
              </span>
            )}
          </div>
        </div>
      </div>

      {/* Two collapsible methods. Default which one opens based
          on current state: prefer the production path on a fresh
          install or when it's already configured; otherwise open
          the static-token block if that's the only thing set. */}
      <details
        open={keyConfigured || (!keyConfigured && !tokenConfigured)}
        style={accordionStyle(activeStrategy === "signing_key")}
      >
        <summary style={accordionSummaryStyle}>
          <span>
            <strong>Signing key</strong>{" "}
            <span style={{ opacity: 0.7, fontWeight: "normal" }}>
              (production · mints a fresh per-glidein JWT)
            </span>
          </span>
          <span style={{ marginLeft: "auto", fontSize: "0.8rem" }}>
            {keyConfigured ? (
              <span style={{ color: "var(--ok, #198754)" }}>
                ✓ configured ({data?.key_id})
              </span>
            ) : (
              <span style={{ opacity: 0.6 }}>not set</span>
            )}
          </span>
        </summary>
        <div style={{ padding: "0.75rem 0.5rem 0.25rem" }}>
          <div className="field">
            <label>Key ID (kid)</label>
            <input
              type="text"
              value={keyID}
              onChange={(e) => setKeyID(e.target.value)}
              placeholder="POOL"
            />
            <div className="field-hint">
              The JWT <code>kid</code> header — typically{" "}
              <code>POOL</code>, matching the filename under{" "}
              <code>SEC_PASSWORD_DIRECTORY</code>.
            </div>
          </div>
          <div className="field">
            <label>Signing key (base64)</label>
            <textarea
              value={signingKeyB64}
              onChange={(e) => setSigningKeyB64(e.target.value)}
              rows={4}
              style={{ fontFamily: "monospace", fontSize: "0.78rem", width: "100%" }}
              placeholder={
                keyConfigured
                  ? "(stored — paste to replace)"
                  : "paste the output of: base64 < /etc/condor/passwords.d/POOL"
              }
            />
            <div className="field-hint">
              Sealed at rest, never returned. Leave blank to keep the
              stored key.
            </div>
          </div>
          <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap", alignItems: "center" }}>
            <button
              className="primary"
              onClick={() => saveOne("signing_key")}
              disabled={saving || signingKeyB64.trim() === ""}
              title={
                signingKeyB64.trim() === ""
                  ? "paste a key first"
                  : "seal + store the pasted key"
              }
            >
              Save key
            </button>
            <button
              onClick={() => testOne("signing_key")}
              disabled={testing === "signing_key" || (collectorMissing && !data)}
              title="Mint a 60-second token from the pasted (or stored) key and ping the collector"
            >
              {testing === "signing_key" ? "Testing…" : "Test"}
            </button>
            {keyConfigured && (
              <button
                onClick={() => clearOne("signing-key", "signing key")}
                disabled={saving}
                style={{ color: "var(--err, #c00)" }}
              >
                Delete stored key
              </button>
            )}
          </div>
          <TestResultLine result={keyTest} />
        </div>
      </details>

      <details
        open={tokenConfigured && !keyConfigured}
        style={accordionStyle(activeStrategy === "static_token")}
      >
        <summary style={accordionSummaryStyle}>
          <span>
            <strong>Static IDTOKEN</strong>{" "}
            <span style={{ opacity: 0.7, fontWeight: "normal" }}>
              (testing · same token for every glidein)
            </span>
          </span>
          <span style={{ marginLeft: "auto", fontSize: "0.8rem" }}>
            {tokenConfigured ? (
              <span style={{ color: "var(--ok, #198754)" }}>✓ configured</span>
            ) : (
              <span style={{ opacity: 0.6 }}>not set</span>
            )}
          </span>
        </summary>
        <div style={{ padding: "0.75rem 0.5rem 0.25rem" }}>
          {tokenConfigured && (
            <StoredTokenClaims claims={data?.static_token_claims} />
          )}
          <div className="field">
            <label>Static IDTOKEN (raw JWT)</label>
            <textarea
              value={staticToken}
              onChange={(e) => setStaticToken(e.target.value)}
              rows={3}
              style={{ fontFamily: "monospace", fontSize: "0.78rem", width: "100%" }}
              placeholder={
                tokenConfigured
                  ? "(stored — paste to replace)"
                  : "paste output of: condor_token_create -identity ..."
              }
            />
            <div className="field-hint">
              Sealed at rest, never returned. Leave blank to keep the
              stored token.
            </div>
          </div>
          <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap", alignItems: "center" }}>
            <button
              className="primary"
              onClick={() => saveOne("static_token")}
              disabled={saving || staticToken.trim() === ""}
              title={
                staticToken.trim() === ""
                  ? "paste a token first"
                  : "seal + store the pasted token"
              }
            >
              Save token
            </button>
            <button
              onClick={() => testOne("static_token")}
              disabled={testing === "static_token" || (collectorMissing && !data)}
              title="Ping the collector with the pasted (or stored) token"
            >
              {testing === "static_token" ? "Testing…" : "Test"}
            </button>
            {tokenConfigured && (
              <button
                onClick={() => clearOne("static-token", "static token")}
                disabled={saving}
                style={{ color: "var(--err, #c00)" }}
              >
                Delete stored token
              </button>
            )}
          </div>
          <TestResultLine result={tokenTest} />
        </div>
      </details>

      {(savedAt || saveErr) && (
        <div style={{ marginTop: "0.5rem", display: "flex", gap: "0.5rem", alignItems: "center" }}>
          {savedAt && (
            <span style={{ color: "var(--fg-muted)", fontSize: "0.85rem" }}>
              Saved {new Date(savedAt).toLocaleTimeString()}.
            </span>
          )}
          {saveErr && (
            <span style={{ color: "var(--err, #c00)", fontSize: "0.85rem" }}>
              {saveErr}
            </span>
          )}
        </div>
      )}
    </section>
  );
}

// accordionStyle marks the active strategy with a left-edge bar
// so the operator can spot at a glance which method the daemon
// would use right now even when both panels are collapsed.
function accordionStyle(active: boolean): React.CSSProperties {
  return {
    border: "1px solid var(--border, #ccc)",
    borderRadius: 6,
    marginBottom: "0.6rem",
    background: "var(--bg, transparent)",
    borderLeft: active
      ? "4px solid var(--ok, #198754)"
      : "1px solid var(--border, #ccc)",
  };
}

const accordionSummaryStyle: React.CSSProperties = {
  cursor: "pointer",
  padding: "0.55rem 0.75rem",
  display: "flex",
  alignItems: "center",
  gap: "0.5rem",
  userSelect: "none",
};

// TestResultLine renders one structured test result inline. The
// server's response distinguishes mint-stage failures (bad key
// bytes, missing key, etc) from ping-stage failures (collector
// unreachable, auth rejected), so the operator gets actionable
// feedback rather than just "test failed".
function TestResultLine({ result }: { result: TestResultForUI | null }) {
  if (!result) return null;
  if (result.ok) {
    return (
      <div
        style={{
          marginTop: "0.5rem",
          padding: "0.5rem 0.7rem",
          background: "rgba(63,178,127,0.12)",
          border: "1px solid rgba(63,178,127,0.5)",
          borderRadius: 4,
          fontSize: "0.85rem",
        }}
      >
        ✓ Authenticated to <code>{result.collector}</code> as{" "}
        <code>{result.authenticated_user || "(unknown)"}</code>{" "}
        via <code>{result.negotiated_auth_method || "?"}</code>
        {result.encryption ? " · encrypted" : ""}
      </div>
    );
  }
  return (
    <div
      style={{
        marginTop: "0.5rem",
        padding: "0.5rem 0.7rem",
        background: "rgba(220,53,69,0.10)",
        border: "1px solid rgba(220,53,69,0.4)",
        borderRadius: 4,
        fontSize: "0.85rem",
      }}
    >
      ✗ {result.stage === "mint" && "Mint failed: "}
      {result.stage === "ping" && "Ping failed: "}
      {result.stage === "config" && "Config error: "}
      {result.stage === "request" && "Request error: "}
      <span style={{ fontFamily: "monospace" }}>
        {result.error || "(no error message)"}
      </span>
    </div>
  );
}

// TestResultForUI mirrors the TestResult type declared inside
// UserPoolPanel — duplicated here so TestResultLine can be
// extracted as a sibling helper without the panel having to
// pass an inline type. Kept in sync by code review.
type TestResultForUI = {
  ok: boolean;
  strategy: string;
  stage: string;
  error?: string;
  subject?: string;
  collector?: string;
  trust_domain?: string;
  negotiated_auth_method?: string;
  authenticated_user?: string;
  encryption?: boolean;
};

// StoredTokenClaims surfaces the public JWT claims of whatever
// static token is currently stored. The full token stays sealed
// at rest and is never returned over the API — only the claims,
// which are public JSON inside the JWT anyway.
//
// Renders nothing when no claims are available (server returned
// an empty struct, or all individual fields are absent).
function StoredTokenClaims({ claims }: { claims: StoredClaims | undefined }) {
  if (!claims) return null;
  const { subject, issuer, issued_at, expires_at, scope } = claims;
  if (!subject && !issuer && !issued_at && !expires_at && !scope) {
    return null;
  }
  const now = Math.floor(Date.now() / 1000);
  const expired = !!expires_at && expires_at < now;
  const expSoon = !!expires_at && !expired && expires_at - now < 7 * 86400;
  return (
    <div
      style={{
        marginBottom: "0.75rem",
        padding: "0.5rem 0.7rem",
        background: "rgba(0,0,0,0.04)",
        borderRadius: 4,
        fontSize: "0.82rem",
      }}
    >
      <div style={{ marginBottom: "0.2rem", opacity: 0.7 }}>
        Stored token claims
      </div>
      <dl
        style={{
          display: "grid",
          gridTemplateColumns: "max-content 1fr",
          gap: "0.1rem 0.7rem",
          margin: 0,
          fontFamily: "monospace",
        }}
      >
        {subject && (
          <>
            <dt style={{ opacity: 0.65 }}>sub</dt>
            <dd style={{ margin: 0 }}>{subject}</dd>
          </>
        )}
        {issuer && (
          <>
            <dt style={{ opacity: 0.65 }}>iss</dt>
            <dd style={{ margin: 0 }}>{issuer}</dd>
          </>
        )}
        {issued_at !== undefined && issued_at > 0 && (
          <>
            <dt style={{ opacity: 0.65 }}>iat</dt>
            <dd style={{ margin: 0 }}>{formatUnix(issued_at)}</dd>
          </>
        )}
        {expires_at !== undefined && expires_at > 0 && (
          <>
            <dt style={{ opacity: 0.65 }}>exp</dt>
            <dd
              style={{
                margin: 0,
                color: expired
                  ? "var(--err, #c00)"
                  : expSoon
                    ? "var(--warn, #856404)"
                    : undefined,
              }}
            >
              {formatUnix(expires_at)}
              {expired && " (expired)"}
              {!expired && expSoon && " (expires soon)"}
            </dd>
          </>
        )}
        {scope && (
          <>
            <dt style={{ opacity: 0.65 }}>scope</dt>
            <dd style={{ margin: 0 }}>{scope}</dd>
          </>
        )}
      </dl>
    </div>
  );
}

type StoredClaims = {
  subject?: string;
  issuer?: string;
  issued_at?: number;
  expires_at?: number;
  scope?: string;
};

function formatUnix(unix: number): string {
  try {
    return new Date(unix * 1000).toISOString().replace("T", " ").slice(0, 16) + "Z";
  } catch {
    return String(unix);
  }
}

"use client";

// Credentials section for the factory detail page. Three credential
// kinds — paste / signing_key / oauth2 — share one form whose fields
// switch on the selected kind. Per-credential "Test" button calls
// the backend's test endpoint (decodes for paste, signs for
// signing_key, refreshes for oauth2) and renders the result inline.

import { useState } from "react";
import useSWR from "swr";

const fetcher = (url: string) => fetch(url).then((r) => r.json());

type Credential = {
  id: string;
  factory_id: string;
  entry_name?: string;
  kind: "paste" | "signing_key" | "oauth2" | "idtoken";
  description?: string;
  config?: Record<string, any>;
  has_secret: boolean;
  created_at: string;
  updated_at: string;
};

type CredListResp = {
  credentials: Credential[] | null;
  has_seal: boolean;
};

type TestResult = {
  token?: string;
  token_type?: string;
  header?: Record<string, any>;
  claims?: Record<string, any>;
  expires_in_seconds?: number;
  source?: string;
  warnings?: string[];
  error?: string;
};

const KIND_LABELS: Record<Credential["kind"], string> = {
  paste:        "Paste a SciToken",
  signing_key:  "Signing key (sign on demand)",
  oauth2:       "OAuth2 client (refresh on demand)",
  idtoken:      "Frontend→factory IDTOKEN (paste)",
};

export default function FactoryCredentials({
  factoryID,
  authMethods,
}: {
  factoryID: string;
  authMethods?: string[];
}) {
  const { data, mutate, error: listError } = useSWR<CredListResp>(
    `/api/v1/factories/${factoryID}/credentials`,
    fetcher,
  );
  const creds: Credential[] = data?.credentials || [];
  const sealMissing = data && data.has_seal === false;

  const [adding, setAdding] = useState(false);

  return (
    <section className="card">
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "baseline" }}>
        <h3 style={{ margin: 0 }}>Credentials</h3>
        {!sealMissing ? (
          <button onClick={() => setAdding(true)} className="primary" disabled={adding}>
            + Add credential
          </button>
        ) : null}
      </div>
      <p style={{ color: "var(--fg-muted)", marginTop: "0.4rem", marginBottom: "0.75rem", fontSize: "0.88rem" }}>
        SciToken material htgoose uses when requesting glideins from this factory.
        {authMethods && authMethods.length > 0 ? (
          <> Entries advertise: {authMethods.map((m) => <code key={m} style={{ marginRight: "0.4rem" }}>{m}</code>)}</>
        ) : null}
      </p>

      {sealMissing ? (
        <div className="warning-banner">
          <strong>Credential storage disabled.</strong>{" "}
          The encryption KEK isn't loaded — htgoose refuses to store secrets in plaintext.
          Set <code>HTGOOSE_CRED_KEK_FILE</code> (auto-mints if missing) and restart.
        </div>
      ) : null}

      {listError ? (
        <div className="warning-banner">Failed to load credentials.</div>
      ) : null}

      {adding ? (
        <CredentialForm
          factoryID={factoryID}
          onSaved={() => { setAdding(false); mutate(); }}
          onCancel={() => setAdding(false)}
        />
      ) : null}

      {creds.length === 0 && !adding ? (
        <p style={{ color: "var(--fg-muted)", fontStyle: "italic", margin: 0 }}>
          No credentials configured yet.
        </p>
      ) : (
        <div style={{ display: "flex", flexDirection: "column", gap: "0.65rem", marginTop: adding ? "1rem" : 0 }}>
          {creds.map((c) => (
            <CredentialCard key={c.id} cred={c} onChanged={mutate} />
          ))}
        </div>
      )}
    </section>
  );
}

// ---------------------------------------------------------------------
// Per-credential row + inline test result.
// ---------------------------------------------------------------------
function CredentialCard({ cred, onChanged }: { cred: Credential; onChanged: () => void }) {
  const [test, setTest] = useState<TestResult | null>(null);
  const [testing, setTesting] = useState(false);
  const [overrideEntry, setOverrideEntry] = useState<string>("");

  async function runTest() {
    setTesting(true);
    setTest(null);
    try {
      const r = await fetch(`/api/v1/factories/${cred.factory_id}/credentials/${cred.id}/test`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ entry_name: overrideEntry || cred.entry_name || "" }),
      });
      const body: TestResult = await r.json();
      if (!r.ok && !body.error) body.error = `HTTP ${r.status}`;
      setTest(body);
    } catch (e: any) {
      setTest({ error: e?.message || String(e) });
    } finally {
      setTesting(false);
    }
  }

  async function deleteCred() {
    if (!confirm("Delete this credential? Its secret will be unrecoverable.")) return;
    await fetch(`/api/v1/factories/${cred.factory_id}/credentials/${cred.id}`, { method: "DELETE" });
    onChanged();
  }

  return (
    <div style={{ border: "1px solid var(--border)", borderRadius: 8, padding: "0.85rem 1rem" }}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "baseline", gap: "0.5rem", flexWrap: "wrap" }}>
        <div>
          <strong>{KIND_LABELS[cred.kind] || cred.kind}</strong>
          {cred.entry_name ? (
            <span style={{ color: "var(--fg-muted)", marginLeft: "0.5rem", fontSize: "0.85rem" }}>
              for entry <code>{cred.entry_name}</code>
            </span>
          ) : (
            <span style={{ color: "var(--fg-muted)", marginLeft: "0.5rem", fontSize: "0.85rem" }}>
              factory-wide
            </span>
          )}
        </div>
        <div style={{ display: "flex", gap: "0.4rem" }}>
          {cred.kind === "signing_key" ? (
            <input
              type="text"
              placeholder="entry to sign for (optional)"
              value={overrideEntry}
              onChange={(e) => setOverrideEntry(e.target.value)}
              style={{ fontSize: "0.82rem", padding: "0.2rem 0.5rem", width: "auto" }}
            />
          ) : null}
          <button onClick={runTest} disabled={testing || !cred.has_secret}>
            {testing ? "Testing…" : "Test"}
          </button>
          <button onClick={deleteCred} style={{ color: "crimson" }}>Delete</button>
        </div>
      </div>
      {cred.description ? (
        <p style={{ color: "var(--fg-muted)", margin: "0.3rem 0 0", fontSize: "0.88rem" }}>{cred.description}</p>
      ) : null}
      {!cred.has_secret ? (
        <p style={{ color: "crimson", fontSize: "0.82rem", margin: "0.4rem 0 0" }}>
          No secret stored — test will fail until you paste one.
        </p>
      ) : null}
      <CredConfigSummary cred={cred} />
      {test ? <TestResultView res={test} /> : null}
    </div>
  );
}

function CredConfigSummary({ cred }: { cred: Credential }) {
  const cfg = cred.config || {};
  const fields: [string, any][] = [];
  if (cred.kind === "signing_key") {
    if (cfg.algorithm)         fields.push(["algorithm", cfg.algorithm]);
    if (cfg.issuer)            fields.push(["issuer", cfg.issuer]);
    if (cfg.subject)           fields.push(["subject", cfg.subject]);
    if (cfg.scopes)            fields.push(["scopes", cfg.scopes]);
    if (cfg.lifetime_seconds)  fields.push(["lifetime", `${cfg.lifetime_seconds}s`]);
    const aud = cfg.audience_static || cfg.audience_template;
    if (aud)                   fields.push(["audience", aud]);
  } else if (cred.kind === "oauth2") {
    if (cfg.token_url)         fields.push(["token_url", cfg.token_url]);
    if (cfg.client_id)         fields.push(["client_id", cfg.client_id]);
    if (cfg.scopes)            fields.push(["scopes", cfg.scopes]);
    if (cfg.audience)          fields.push(["audience", cfg.audience]);
  }
  if (fields.length === 0) return null;
  return (
    <dl style={{ marginTop: "0.5rem", display: "grid", gridTemplateColumns: "auto 1fr", gap: "0.1rem 0.75rem", fontSize: "0.82rem" }}>
      {fields.map(([k, v]) => (
        <div key={k} style={{ display: "contents" }}>
          <dt style={{ color: "var(--fg-muted)" }}>{k}</dt>
          <dd style={{ margin: 0 }}><code>{String(v)}</code></dd>
        </div>
      ))}
    </dl>
  );
}

function TestResultView({ res }: { res: TestResult }) {
  if (res.error) {
    return (
      <div className="warning-banner" style={{ marginTop: "0.75rem" }}>
        <strong>Test failed:</strong> <code>{res.error}</code>
      </div>
    );
  }
  return (
    <div style={{ marginTop: "0.75rem", border: "1px solid var(--brand-600)", borderRadius: 6, padding: "0.6rem 0.8rem", background: "var(--brand-50)" }}>
      <div style={{ display: "flex", gap: "0.6rem", flexWrap: "wrap", alignItems: "baseline" }}>
        <span className="metric">via {res.source}</span>
        {res.expires_in_seconds ? (
          <span className="metric muted">
            expires in <span className="num">{res.expires_in_seconds}</span>s
          </span>
        ) : null}
        {(res.warnings || []).map((w, i) => (
          <span key={i} style={{ fontSize: "0.78rem", color: "var(--brand-700)", fontStyle: "italic" }}>
            ⚠ {w}
          </span>
        ))}
      </div>
      {res.token ? (
        <details style={{ marginTop: "0.5rem" }}>
          <summary style={{ cursor: "pointer", color: "var(--brand-700)", fontSize: "0.82rem" }}>
            Token (click to reveal — copy with care)
          </summary>
          <textarea
            readOnly
            value={res.token}
            onClick={(e) => (e.target as HTMLTextAreaElement).select()}
            style={{ marginTop: "0.4rem", fontSize: "0.72rem", height: 80 }}
          />
        </details>
      ) : null}
      {res.claims ? (
        <details style={{ marginTop: "0.4rem" }} open>
          <summary style={{ cursor: "pointer", color: "var(--brand-700)", fontSize: "0.82rem" }}>
            Decoded claims
          </summary>
          <pre style={{ marginTop: "0.4rem", fontSize: "0.78rem", maxHeight: 240, overflow: "auto", background: "var(--bg-card)", padding: "0.5rem", borderRadius: 4 }}>
            {JSON.stringify(res.claims, null, 2)}
          </pre>
        </details>
      ) : null}
    </div>
  );
}

// ---------------------------------------------------------------------
// Add-credential form. Kind selector + kind-conditional fields.
// ---------------------------------------------------------------------
function CredentialForm({
  factoryID,
  onSaved,
  onCancel,
}: {
  factoryID: string;
  onSaved: () => void;
  onCancel: () => void;
}) {
  const [kind, setKind] = useState<Credential["kind"]>("paste");
  const [entryName, setEntryName] = useState("");
  const [description, setDescription] = useState("");

  // Paste mode
  const [pasteToken, setPasteToken] = useState("");

  // Signing mode
  const [pem, setPem] = useState("");
  const [signAlg, setSignAlg] = useState<"RS256" | "ES256">("RS256");
  const [signIssuer, setSignIssuer] = useState("");
  const [signSubject, setSignSubject] = useState("");
  const [signScopes, setSignScopes] = useState("compute.create compute.cancel compute.read");
  const [signLifetime, setSignLifetime] = useState(3600);
  const [signAudTemplate, setSignAudTemplate] = useState("{gatekeeper}");
  const [signAudStatic, setSignAudStatic] = useState("");
  const [signKid, setSignKid] = useState("");

  // OAuth2 mode
  const [oauthTokenURL, setOauthTokenURL] = useState("");
  const [oauthAuthURL, setOauthAuthURL] = useState("");
  const [oauthClientID, setOauthClientID] = useState("");
  const [oauthClientSecret, setOauthClientSecret] = useState("");
  const [oauthRefresh, setOauthRefresh] = useState("");
  const [oauthScopes, setOauthScopes] = useState("");
  const [oauthAudience, setOauthAudience] = useState("");

  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);

    const body: any = {
      kind,
      entry_name: entryName.trim(),
      description: description.trim(),
      config: {},
    };
    if (kind === "paste") {
      if (!pasteToken.trim()) { setError("paste a token"); return; }
      body.config = { format: "scitoken" };
      body.secret = pasteToken.trim();
    } else if (kind === "idtoken") {
      if (!pasteToken.trim()) { setError("paste an IDTOKEN"); return; }
      body.config = { format: "idtoken" };
      body.secret = pasteToken.trim();
    } else if (kind === "signing_key") {
      if (!pem.trim()) { setError("paste a PEM private key"); return; }
      if (!signIssuer.trim()) { setError("issuer is required"); return; }
      body.config = {
        algorithm: signAlg,
        issuer: signIssuer.trim(),
        subject: signSubject.trim(),
        scopes: signScopes.trim(),
        lifetime_seconds: signLifetime,
        audience_template: signAudTemplate.trim(),
        audience_static: signAudStatic.trim(),
        key_id: signKid.trim(),
      };
      body.secret = pem;
    } else {
      if (!oauthTokenURL.trim()) { setError("token URL is required"); return; }
      if (!oauthClientID.trim()) { setError("client_id is required"); return; }
      body.config = {
        token_url: oauthTokenURL.trim(),
        authorization_url: oauthAuthURL.trim(),
        client_id: oauthClientID.trim(),
        scopes: oauthScopes.trim(),
        audience: oauthAudience.trim(),
      };
      body.client_secret = oauthClientSecret;
      body.refresh_token = oauthRefresh.trim();
    }

    setBusy(true);
    try {
      const r = await fetch(`/api/v1/factories/${factoryID}/credentials`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      if (!r.ok) throw new Error(await r.text());
      onSaved();
    } catch (e: any) {
      setError(e?.message || String(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <form onSubmit={submit} style={{ border: "1px solid var(--brand-600)", borderRadius: 8, padding: "1rem", background: "var(--brand-50)" }}>
      <h4 style={{ marginTop: 0 }}>Add credential</h4>

      <div className="field">
        <label>Mode</label>
        <div role="radiogroup" style={{ display: "flex", flexDirection: "column", gap: "0.3rem" }}>
          {(["paste", "signing_key", "oauth2", "idtoken"] as const).map((k) => (
            <label key={k} className="checkbox-row">
              <input type="radio" name="kind" checked={kind === k} onChange={() => setKind(k)} style={{ width: "auto" }} />
              <span style={{ color: "var(--fg)" }}>{KIND_LABELS[k]}</span>
            </label>
          ))}
        </div>
      </div>

      <div className="field">
        <label>Scope to entry (optional)</label>
        <input type="text" value={entryName} placeholder="e.g. IceCube_DE_KIT_…" onChange={(e) => setEntryName(e.target.value)} />
        <div className="field-hint">
          Leave blank to apply this credential to every entry on the factory.
          For signing-key mode, the per-entry audience template still resolves
          at sign time even when this is blank.
        </div>
      </div>

      <div className="field">
        <label>Description (optional)</label>
        <input type="text" value={description} placeholder="how this credential is meant to be used" onChange={(e) => setDescription(e.target.value)} />
      </div>

      {kind === "paste" ? (
        <div className="field">
          <label>SciToken (raw JWT)</label>
          <textarea rows={5} value={pasteToken} onChange={(e) => setPasteToken(e.target.value)} placeholder="eyJhbGc…" />
          <div className="field-hint">
            htgoose stores the token sealed; it's only revealed via the per-credential
            Test button. Signature is not verified.
          </div>
        </div>
      ) : kind === "idtoken" ? (
        <div className="field">
          <label>IDTOKEN (raw JWT)</label>
          <textarea rows={5} value={pasteToken} onChange={(e) => setPasteToken(e.target.value)} placeholder="eyJhbGc…" />
          <div className="field-hint">
            The IDTOKEN the factory admin gave you for cedar IDTOKENS auth.
            htgoose stamps the JWT's <code>sub</code> claim onto every glideclient ad
            as <code>AuthenticatedID</code>. Validated at save time (must parse as a
            JWT with a non-empty <code>sub</code> claim). Stored sealed; never
            re-signed — the bytes ride the wire unchanged.
          </div>
        </div>
      ) : kind === "signing_key" ? (
        <>
          <div className="field">
            <label>Private key (PEM)</label>
            <textarea rows={6} value={pem} onChange={(e) => setPem(e.target.value)} placeholder="-----BEGIN RSA PRIVATE KEY-----…" />
            <div className="field-hint">
              RSA (RS256) or EC (ES256). Stored encrypted. htgoose signs a
              fresh JWT on each Test/request — never reuses one.
            </div>
          </div>
          <div className="field" style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "0.5rem" }}>
            <div>
              <label>Algorithm</label>
              <select value={signAlg} onChange={(e) => setSignAlg(e.target.value as any)}>
                <option value="RS256">RS256</option>
                <option value="ES256">ES256</option>
              </select>
            </div>
            <div>
              <label>Key ID (kid)</label>
              <input type="text" value={signKid} onChange={(e) => setSignKid(e.target.value)} placeholder="default" />
            </div>
          </div>
          <div className="field">
            <label>Issuer (iss)</label>
            <input type="text" value={signIssuer} onChange={(e) => setSignIssuer(e.target.value)} placeholder="https://htgoose.example.org" />
          </div>
          <div className="field">
            <label>Subject (sub)</label>
            <input type="text" value={signSubject} onChange={(e) => setSignSubject(e.target.value)} placeholder="htgoose@example.org" />
          </div>
          <div className="field">
            <label>Scopes</label>
            <input type="text" value={signScopes} onChange={(e) => setSignScopes(e.target.value)} placeholder="compute.create compute.cancel compute.read" />
            <div className="field-hint">Space-separated, written into the <code>scope</code> claim.</div>
          </div>
          <div className="field" style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "0.5rem" }}>
            <div>
              <label>Audience template</label>
              <input type="text" value={signAudTemplate} onChange={(e) => setSignAudTemplate(e.target.value)} placeholder="{gatekeeper}" />
              <div className="field-hint">
                <code>{"{gatekeeper}"}</code> is substituted from the entry's
                <code> GLIDEIN_Gatekeeper</code> at sign time — the strategic
                narrow-aud case.
              </div>
            </div>
            <div>
              <label>Static audience (overrides template)</label>
              <input type="text" value={signAudStatic} onChange={(e) => setSignAudStatic(e.target.value)} placeholder="" />
            </div>
          </div>
          <div className="field">
            <label>Lifetime (seconds)</label>
            <input type="number" value={signLifetime} onChange={(e) => setSignLifetime(parseInt(e.target.value || "3600", 10))} />
          </div>
        </>
      ) : (
        <>
          <div className="field">
            <label>Token URL</label>
            <input type="text" value={oauthTokenURL} onChange={(e) => setOauthTokenURL(e.target.value)} placeholder="https://idp.example.org/token" />
          </div>
          <div className="field">
            <label>Authorization URL (optional)</label>
            <input type="text" value={oauthAuthURL} onChange={(e) => setOauthAuthURL(e.target.value)} placeholder="https://idp.example.org/authorize" />
            <div className="field-hint">
              Used by a future interactive grant flow. For now obtain the
              refresh_token externally and paste it below.
            </div>
          </div>
          <div className="field">
            <label>Client ID</label>
            <input type="text" value={oauthClientID} onChange={(e) => setOauthClientID(e.target.value)} placeholder="htgoose-prod" />
          </div>
          <div className="field">
            <label>Client secret</label>
            <input type="password" value={oauthClientSecret} onChange={(e) => setOauthClientSecret(e.target.value)} />
          </div>
          <div className="field">
            <label>Refresh token</label>
            <textarea rows={3} value={oauthRefresh} onChange={(e) => setOauthRefresh(e.target.value)} placeholder="paste a long-lived refresh token" />
            <div className="field-hint">
              Sealed alongside the client secret. htgoose exchanges it for an
              access token at each Test/request, persisting any rotation the
              IdP performs.
            </div>
          </div>
          <div className="field" style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "0.5rem" }}>
            <div>
              <label>Scopes (optional)</label>
              <input type="text" value={oauthScopes} onChange={(e) => setOauthScopes(e.target.value)} placeholder="compute.create" />
            </div>
            <div>
              <label>Audience form-param (optional)</label>
              <input type="text" value={oauthAudience} onChange={(e) => setOauthAudience(e.target.value)} placeholder="" />
            </div>
          </div>
        </>
      )}

      {error ? <p style={{ color: "crimson" }}>{error}</p> : null}

      <div style={{ display: "flex", gap: "0.5rem", marginTop: "0.75rem" }}>
        <button type="submit" className="primary" disabled={busy}>
          {busy ? "Saving…" : "Save credential"}
        </button>
        <button type="button" onClick={onCancel}>Cancel</button>
      </div>
    </form>
  );
}

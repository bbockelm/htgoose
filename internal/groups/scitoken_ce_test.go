// Isolated end-to-end test for the SciToken credential path: a
// Go-minted RS256 JWT goes from htgoose to a CE-shaped condor schedd
// via the standard WLCG presentation mechanism (BEARER_TOKEN_FILE),
// and the CE accepts the auth.
//
// Why isolated (not entangled with the factory pilot flow): the
// factory's grid-universe submission carries a *job attribute*
// SciTokensFile that the FACTORY's schedd uses when it later
// forwards the job to a remote CE — that's two-hop and obscures the
// piece we want to test. This test exercises just the
// "client → CE schedd" hop in isolation, like a real production
// schedd-to-CE handshake. Once this passes, the next step is wiring
// the factory's pilot to actually route through this path.
//
// Skips when condor binaries aren't on PATH (harness does that for
// us) or when the scitokens-cpp library isn't installed (we discover
// that empirically — the schedd logs an error and never advertises
// SCITOKENS).
package groups_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
	"time"

	htcondor "github.com/bbockelm/golang-htcondor"

	"github.com/bbockelm/htgoose/internal/scitoken"
)

func TestSciToken_CEAcceptsSubmission(t *testing.T) {
	if _, err := exec.LookPath("condor_submit"); err != nil {
		t.Skip("condor_submit not on PATH; skipping SciToken CE test")
	}

	cur, err := user.Current()
	if err != nil {
		t.Fatalf("user.Current: %v", err)
	}

	// scitokens-cpp REQUIRES the issuer URL to use HTTPS — plain HTTP
	// trips "Failed to deserialize scitoken: Issuer URL must be HTTPS"
	// well before any signature work. We serve the JWKS over TLS
	// using the same CA we issue the schedd's server cert from, so
	// the schedd's curl trusts our discovery endpoint by virtue of
	// the same `AUTH_SSL_CLIENT_CAFILE` it'll be configured with.
	//
	// We generate the TLS material FIRST (before the issuer server)
	// because the JWKS-server TLS cert needs the same CA. The CA +
	// server cert paths get reused by the harness config below.
	tlsDir := t.TempDir()
	tlsMat := newTestTLS(t, tlsDir)

	// 1. Stand up the issuer: RSA keypair + httptest server that
	// serves /.well-known/openid-configuration + /jwks over HTTPS.
	// condor's scitokens-cpp will OIDC-discover from the iss claim
	// on the first token presentation.
	iss, err := scitoken.NewIssuer("https://placeholder")
	if err != nil {
		t.Fatalf("NewIssuer: %v", err)
	}
	issSrv := httptest.NewUnstartedServer(iss.Handler())
	tlsCert, err := tls.LoadX509KeyPair(tlsMat.serverCert, tlsMat.serverKey)
	if err != nil {
		t.Fatalf("load TLS cert: %v", err)
	}
	issSrv.TLS = &tls.Config{Certificates: []tls.Certificate{tlsCert}}
	issSrv.StartTLS()
	defer issSrv.Close()
	iss.URL = issSrv.URL
	t.Logf("issuer URL: %s", iss.URL)

	// Sanity: discovery + JWKS endpoints respond before we hand the
	// URL to condor. Use a trust store that knows our CA so the
	// preflight matches what condor's scitokens-cpp will see.
	httpClient := newCATrustingHTTPClient(t, tlsMat.caCert)
	if resp, err := httpClient.Get(iss.URL + "/.well-known/openid-configuration"); err != nil {
		t.Fatalf("issuer discovery unreachable: %v", err)
	} else {
		_ = resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("issuer discovery returned %d", resp.StatusCode)
		}
	}

	// 2. CE-shaped harness: collector + schedd + negotiator with
	// SCITOKENS first in the auth method list. SCITOKENS_SERVER_AUDIENCE
	// must match our token's aud claim. ALLOW_WRITE=* keeps the
	// authz policy permissive so we don't have to wire a mapfile.
	//
	// AUTH_SSL_*_CERT/KEY/CAFILE point at the cert+CA we generated
	// above (also reused by the JWKS HTTPS server). condor's
	// SCITOKENS auth uses TLS as substrate; we need both sides to
	// trust the same CA so the SSL handshake succeeds before the
	// SciToken bytes are validated.
	//
	// SCITOKEN_CONFIG_TLS_CA_FILE points scitokens-cpp at our test CA
	// for its JWKS-fetch libcurl handle. The lib reads this env var
	// from a __attribute__((constructor)) at .so load time
	// (reference/scitokens-cpp/src/scitokens.cpp:37-102), so it MUST
	// be set before SetupCondorHarnessWithConfig — the harness
	// inherits os.Environ() when spawning the master, and the schedd
	// loads libSciTokens on first SCITOKENS handshake. Without this,
	// scitokens-cpp falls back to the system CA bundle and rejects
	// our self-signed JWKS endpoint with "SSL peer certificate ... not OK".
	// (Plain CURL_CA_BUNDLE doesn't work — scitokens-cpp calls
	// CURLOPT_CAINFO with its OWN configured path, which overrides
	// the libcurl-level env fallback.)
	t.Setenv("SCITOKEN_CONFIG_TLS_CA_FILE", tlsMat.caCert)

	// CERTIFICATE_MAPFILE maps the SCITOKENS authenticated identity
	// (`<issuer>,<subject>`) to a unix user. Without this, condor
	// logs "Failed to map SCITOKENS authenticated identity ... ,
	// failing authentication to give another authentication method
	// a go" and falls back to FS. Mapfile syntax (3 tokens):
	//   <method> <regex> <unix_user>
	// The default CERTIFICATE_MAPFILE_ASSUME_HASH_KEYS is false, so
	// the principal field is parsed as a bare regex (no `/.../`
	// wrappers — those would only work if assume-hash were on, see
	// MapFile.cpp:308-397 `ParseField` + authentication.cpp:613).
	// The regex matches any issuer + our token's subject so test
	// runs with a dynamic JWKS port still resolve.
	mapfilePath := filepath.Join(tlsDir, "condor.mapfile")
	mapfileBody := fmt.Sprintf("SCITOKENS .*,%s %s\n", cur.Username, cur.Username)
	if err := os.WriteFile(mapfilePath, []byte(mapfileBody), 0o644); err != nil {
		t.Fatalf("write mapfile: %v", err)
	}

	const audience = "test-ce"
	h := htcondor.SetupCondorHarnessWithConfig(t, fmt.Sprintf(`
DAEMON_LIST = MASTER, COLLECTOR, SCHEDD, NEGOTIATOR
SEC_DEFAULT_AUTHENTICATION_METHODS = SCITOKENS, IDTOKENS, FS, PASSWORD, CLAIMTOBE
SEC_CLIENT_AUTHENTICATION_METHODS = SCITOKENS, IDTOKENS, FS, PASSWORD, CLAIMTOBE
SCITOKENS_SERVER_AUDIENCE = %s
SCITOKENS_FILE_CACHE_REFRESH = 60
CERTIFICATE_MAPFILE = %s
ALLOW_READ = *
ALLOW_WRITE = *
ALLOW_ADVERTISE_MASTER = *
SCHEDD_DEBUG = D_FULLDEBUG D_SECURITY
COLLECTOR_DEBUG = D_FULLDEBUG D_SECURITY
AUTH_SSL_SERVER_CERTFILE = %s
AUTH_SSL_SERVER_KEYFILE = %s
AUTH_SSL_SERVER_CAFILE = %s
AUTH_SSL_CLIENT_CAFILE = %s
`, audience, mapfilePath, tlsMat.serverCert, tlsMat.serverKey, tlsMat.caCert, tlsMat.caCert))
	t.Setenv("CONDOR_CONFIG", h.GetConfigFile())
	htcondor.ReloadDefaultConfig()

	// Wait for the schedd to advertise itself to the collector. The
	// harness's master spawns daemons asynchronously; condor_submit
	// would otherwise see an empty collector and bail.
	col := htcondor.NewCollector(h.GetCollectorAddr())
	waitForSchedd := func() (string, string) {
		t.Helper()
		deadline := time.Now().Add(20 * time.Second)
		for time.Now().Before(deadline) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			ads, _ := col.QueryAds(ctx, "Schedd", "")
			cancel()
			if len(ads) > 0 {
				addr, _ := ads[0].EvaluateAttrString("MyAddress")
				name, _ := ads[0].EvaluateAttrString("Name")
				return name, addr
			}
			time.Sleep(500 * time.Millisecond)
		}
		return "", ""
	}
	scheddName, _ := waitForSchedd()
	if scheddName == "" {
		t.Fatal("harness schedd never advertised")
	}
	t.Logf("schedd: %s", scheddName)

	// 3. Mint the SciToken. `sub` becomes condor's
	// AuthenticatedIdentity prefix; `aud` MUST equal
	// SCITOKENS_SERVER_AUDIENCE; `scope` is required for
	// scitoken:2.0. Duration kept short — the test runs in seconds.
	// Scope drives condor's authz bounding (LIMIT_AUTHORIZATION).
	// The scitokens-cpp enforcer picks up `condor:/<level>` scopes
	// directly and inserts them into the bounding set; WLCG-style
	// `compute.read` only maps when SEC_SCITOKENS_ALLOW_FOREIGN_TOKEN_TYPES
	// is on (see condor_scitokens.cpp:374-422). condor always pushes
	// "DENY" first so an empty/missing-condor-scope token has NO
	// granted authz levels — which manifests as "limited authorization
	// which did not include this command".
	tokenStr, err := iss.Mint(scitoken.Claims{
		Subject:  cur.Username,
		Audience: []string{audience},
		Scope:    "condor:/READ condor:/WRITE",
		Duration: 10 * time.Minute,
	})
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	// Write it where condor will find it. WLCG order
	// (condor_utils/condor_scitokens.cpp:227-263):
	//   1. $BEARER_TOKEN          — token string in env (we don't use)
	//   2. $BEARER_TOKEN_FILE     — path in env  ← we use this
	//   3. $XDG_RUNTIME_DIR/bt_u<euid>
	//   4. /tmp/bt_u<euid>
	tokenDir := t.TempDir()
	tokenPath := filepath.Join(tokenDir, "scitoken.jwt")
	if err := os.WriteFile(tokenPath, []byte(tokenStr), 0o600); err != nil {
		t.Fatalf("write token: %v", err)
	}

	// 4. Build a minimal submit file. Vanilla universe — no need
	// to bother with grid-universe routing for this test. The job
	// itself doesn't matter; we only care that submission succeeds
	// and the resulting ad's AuthenticationMethod is SCITOKENS.
	submitFile := filepath.Join(tokenDir, "test.sub")
	logFile := filepath.Join(tokenDir, "test.log")
	submitBody := fmt.Sprintf(`
executable = /bin/true
universe   = vanilla
log        = %s
notification = NEVER
queue 1
`, logFile)
	if err := os.WriteFile(submitFile, []byte(submitBody), 0o644); err != nil {
		t.Fatalf("write submit: %v", err)
	}

	// Resolve the schedd's sinful address for condor_ping. Job ads
	// don't carry AuthenticationMethod (that's a connection
	// attribute), so we can't reuse the submit→query flow — we use
	// condor_ping which does a security handshake and reports the
	// negotiated method explicitly.
	var scheddAddr string
	{
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		ads, _ := col.QueryAds(ctx, "Schedd", "")
		cancel()
		if len(ads) > 0 {
			scheddAddr, _ = ads[0].EvaluateAttrString("MyAddress")
		}
	}
	if scheddAddr == "" {
		t.Fatal("could not resolve schedd MyAddress")
	}

	// 5. Run condor_ping with our SciToken. The READ authz-level is
	// the cheapest call that exercises a full SECMAN handshake;
	// `-verbose` prints the auth method that won. BEARER_TOKEN_FILE
	// is the WLCG-standard discovery path
	// (condor_utils/condor_scitokens.cpp:227-263).
	// _CONDOR_SEC_CLIENT_AUTHENTICATION_METHODS pins the order
	// per-process so this test doesn't get confused if the
	// system-wide /etc/condor configs change.
	pingCmd := exec.Command("condor_ping", "-addr", scheddAddr, "-verbose", "-debug", "READ")
	pingCmd.Env = append(os.Environ(),
		"CONDOR_CONFIG="+h.GetConfigFile(),
		"BEARER_TOKEN_FILE="+tokenPath,
		"_CONDOR_SEC_CLIENT_AUTHENTICATION_METHODS=SCITOKENS,FS",
	)
	pingOut, pingErr := pingCmd.CombinedOutput()
	t.Logf("condor_ping output:\n%s", pingOut)
	if pingErr != nil {
		t.Logf("condor_ping exited non-zero: %v (continuing to log walk for diagnostics)", pingErr)
	}
	// Don't bail here: the schedd-side logs (walked below) often
	// explain the failure (SSL substrate? scitokens-cpp not loaded?
	// JWKS verify failure?), so we always print them before
	// declaring the test failed.

	// 6. Parse + assert. Expected lines from condor_ping -verbose:
	//   "Authenticated using:         SCITOKENS"
	//   "Remote Mapping:              <sub>@<TRUST_DOMAIN>"
	// (Yes, "Authenticated using" — not "Authentication Method".
	// The latter is the attribute name on collector ads, but the
	// human-readable condor_ping label is different.)
	authMethod := extractPingField(string(pingOut), "Authenticated using:")
	authID := extractPingField(string(pingOut), "Remote Mapping:")
	t.Logf("ping: AuthMethod=%q  AuthID=%q", authMethod, authID)

	// Pull schedd + collector logs regardless of outcome — they
	// surface the underlying scitokens-cpp / SSL substrate errors
	// that aren't visible at the condor_ping level.
	logRoot := filepath.Dir(h.GetConfigFile())
	var scheddLog string
	_ = filepath.Walk(logRoot, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return nil
		}
		base := filepath.Base(path)
		if base != "ScheddLog" && base != "CollectorLog" {
			return nil
		}
		b, _ := os.ReadFile(path)
		if len(b) == 0 {
			return nil
		}
		if base == "ScheddLog" {
			scheddLog = string(b)
		}
		tail := b
		if len(tail) > 8000 {
			tail = tail[len(tail)-8000:]
		}
		rel, _ := filepath.Rel(logRoot, path)
		t.Logf("=== %s (last 8KB) ===\n%s", rel, tail)
		return nil
	})

	if authMethod != "SCITOKENS" {
		// If scitokens-cpp / libcurl misbehavior comes back, we'll
		// see one of these in the schedd log. Surfacing them lets
		// future regressions diagnose themselves without rerunning.
		if strings.Contains(scheddLog, "SSL peer certificate") {
			t.Errorf("SCITOKENS regressed at JWKS HTTPS verify — check SCITOKEN_CONFIG_TLS_CA_FILE env passthrough")
		} else if strings.Contains(scheddLog, "Issuer URL must be HTTPS") {
			t.Errorf("SCITOKENS regressed — JWKS server reverted to plaintext HTTP")
		} else if strings.Contains(scheddLog, "Failed to map SCITOKENS authenticated identity") {
			t.Errorf("SCITOKENS regressed at mapping — check CERTIFICATE_MAPFILE regex")
		} else if strings.Contains(scheddLog, "limited authorization which did not include this command") {
			t.Errorf("SCITOKENS regressed at authz bounding — check token scope (must contain condor:/READ etc.)")
		} else {
			t.Errorf("condor_ping reported AuthenticationMethod=%q, want SCITOKENS", authMethod)
		}
		return
	}
	if !strings.Contains(authID, cur.Username) {
		t.Errorf("AuthenticatedIdentity %q does not contain expected sub %q", authID, cur.Username)
	}

	// 7. Optional: confirm the submit also lands. Job ads won't
	// carry AuthenticationMethod, but the submission itself going
	// through proves auth-write authorization works end-to-end.
	subCmd := exec.Command("condor_submit", submitFile)
	subCmd.Env = pingCmd.Env
	subOut, subErr := subCmd.CombinedOutput()
	t.Logf("condor_submit output:\n%s", subOut)
	if subErr != nil {
		t.Errorf("condor_submit failed after SCITOKENS auth verified: %v", subErr)
	}
}

// extractPingField pulls the value after `label` from condor_ping's
// verbose output. Lines have the form "Field Name:      <value>".
func extractPingField(out, label string) string {
	for _, line := range strings.Split(out, "\n") {
		if idx := strings.Index(line, label); idx >= 0 {
			return strings.TrimSpace(line[idx+len(label):])
		}
	}
	return ""
}

// newCATrustingHTTPClient returns an *http.Client whose RootCAs pool
// contains only the test CA. We use it for the preflight to the JWKS
// server so the same trust assumptions condor's scitokens-cpp will
// make (cert chain back to AUTH_SSL_CLIENT_CAFILE) are validated up
// front — keeps SSL failures from masquerading as token failures.
func newCATrustingHTTPClient(t *testing.T, caCertPath string) *http.Client {
	t.Helper()
	caBytes, err := os.ReadFile(caCertPath)
	if err != nil {
		t.Fatalf("read CA: %v", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caBytes) {
		t.Fatalf("append CA to pool")
	}
	return &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool},
		},
	}
}

// testTLS holds the on-disk paths for a self-signed CA + a server
// cert signed by that CA. condor reads these via
// AUTH_SSL_SERVER_CERTFILE / AUTH_SSL_SERVER_KEYFILE (server side)
// and AUTH_SSL_CLIENT_CAFILE (client side) so the SSL handshake
// beneath SCITOKENS auth succeeds.
type testTLS struct {
	caCert     string // CA cert (PEM), trusted by both sides
	serverCert string // server cert (PEM), signed by CA
	serverKey  string // server private key (PEM)
}

// newTestTLS generates a self-signed CA + a server cert signed by
// that CA, with 127.0.0.1 + ::1 + localhost + the local hostname all
// in the server cert's SAN list. Files land in `dir` with mode 0600
// for the key, 0644 for the certs. Fails the test on any I/O or
// crypto error.
//
// We don't use Go's `crypto/tls` for any TLS server itself — condor
// reads these files directly. Goal here is just to put real
// certificates on disk that the system openssl + condor's SSL auth
// path will accept end-to-end.
func newTestTLS(t *testing.T, dir string) testTLS {
	t.Helper()
	// 1. CA keypair + self-signed cert.
	caKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("CA key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "htgoose-test-ca"},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("CA cert: %v", err)
	}

	// 2. Server keypair + cert signed by CA. SAN list covers
	// everything condor might use to address the schedd: the
	// sinful binds to 127.0.0.1, the harness's `alias=` field
	// resolves the local hostname, and ::1 is hygienic if condor
	// ever decides to dual-stack.
	srvKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("server key: %v", err)
	}
	hostname, _ := os.Hostname()
	dnsNames := []string{"localhost"}
	if hostname != "" {
		dnsNames = append(dnsNames, hostname)
	}
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-1 * time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
		DNSNames:     dnsNames,
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caTmpl, &srvKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("server cert: %v", err)
	}

	// 3. Write PEM files.
	write := func(path string, blockType string, der []byte, mode os.FileMode) {
		t.Helper()
		buf := pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der})
		if err := os.WriteFile(path, buf, mode); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
	}
	caCertPath := filepath.Join(dir, "ca.pem")
	srvCertPath := filepath.Join(dir, "server.pem")
	srvKeyPath := filepath.Join(dir, "server.key")
	write(caCertPath, "CERTIFICATE", caDER, 0o644)
	write(srvCertPath, "CERTIFICATE", srvDER, 0o644)
	write(srvKeyPath, "RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(srvKey), 0o600)

	return testTLS{caCert: caCertPath, serverCert: srvCertPath, serverKey: srvKeyPath}
}

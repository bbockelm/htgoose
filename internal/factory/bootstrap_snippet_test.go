package factory_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/bbockelm/htgoose/internal/factory"
)

func TestBootstrapSnippet_PlatformDetectionAndNoCredentials(t *testing.T) {
	srv, store, _, _ := newFactoryHarness(t)
	target := &factory.Target{Name: "ts",
		Mode: factory.TargetModeManual, Enabled: true}
	if err := store.CreateTarget(context.Background(), target); err != nil {
		t.Fatal(err)
	}

	resp, err := http.Post(
		srv.URL+"/api/v1/factory/targets/"+target.ID+"/bootstrap-snippet",
		"application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d; want 200", resp.StatusCode)
	}
	var out struct {
		Snippet string `json:"snippet"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}

	// Platform-detection markers — the server does the
	// uname→GOOS/GOARCH mapping (see normalizeRemote{OS,Arch}),
	// so the snippet only needs to splice $(uname -s) / $(uname -m)
	// into the query. No client-side sed/tr.
	for _, want := range []string{
		"$(uname -s)",
		"$(uname -m)",
		"?os=$(uname -s)&arch=$(uname -m)",
		"--target-id=" + target.ID,
	} {
		if !strings.Contains(out.Snippet, want) {
			t.Errorf("snippet missing %q; got:\n%s", want, out.Snippet)
		}
	}

	// Must run in a subshell so `set -e` doesn't apply to the
	// operator's interactive shell. Pasting a snippet that
	// terminates the operator's terminal on the first failed
	// command is unforgivable UX — guard against regressing this.
	if !strings.HasPrefix(strings.TrimSpace(out.Snippet), "(") ||
		!strings.HasSuffix(strings.TrimSpace(out.Snippet), ")") {
		t.Errorf("snippet must be wrapped in a `(...)` subshell so failures don't kill the operator's terminal:\n%s",
			out.Snippet)
	}
	if !strings.Contains(out.Snippet, "set -e") {
		t.Errorf("snippet should still `set -e` *inside* the subshell so a curl failure stops the chain; got:\n%s",
			out.Snippet)
	}
	// The earlier verbose form had a long sed pipeline; if it
	// creeps back in (e.g. a refactor "helpfully" adding it), this
	// catches it.
	for _, banned := range []string{
		"tr '[:upper:]'",
		"sed -e 's/x86_64",
	} {
		if strings.Contains(out.Snippet, banned) {
			t.Errorf("snippet is doing client-side normalisation again (%q); the server handles it:\n%s",
				banned, out.Snippet)
		}
	}

	// Critical security invariant: the snippet must NOT carry any
	// secret. Spot-check the known credential / token field names
	// we use elsewhere. If a future refactor accidentally plumbs
	// one of these into the snippet, this test fires.
	for _, banned := range []string{
		"--api-key=",
		"--bootstrap-token=",
		"api_key=",
		"bootstrap_token=",
		"--password=",
	} {
		if strings.Contains(out.Snippet, banned) {
			t.Errorf("snippet contains credential %q — must not appear in CLI args:\n%s",
				banned, out.Snippet)
		}
	}

}

func TestBootstrapSnippet_NotFound(t *testing.T) {
	srv, _, _, _ := newFactoryHarness(t)
	resp, err := http.Post(
		srv.URL+"/api/v1/factory/targets/does-not-exist/bootstrap-snippet",
		"application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("status=%d; want 404", resp.StatusCode)
	}
}

package factory_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"

	"github.com/bbockelm/htgoose/internal/factory"
)

func TestDownloadHandler_NoQuery_ServesNativeBinary(t *testing.T) {
	srv := httptest.NewServer(factory.DownloadHandler())
	defer srv.Close()

	resp, err := http.Get(srv.URL)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d; want 200", resp.StatusCode)
	}
	if resp.Header.Get("Content-Type") != "application/octet-stream" {
		t.Errorf("Content-Type=%q; want application/octet-stream",
			resp.Header.Get("Content-Type"))
	}
	body, _ := io.ReadAll(resp.Body)
	if len(body) == 0 {
		t.Errorf("body is empty")
	}
}

func TestDownloadHandler_NativePlatform_ServesNativeBinary(t *testing.T) {
	// Asking for the daemon's own (GOOS, GOARCH) must succeed even
	// in dev builds (no -tags embed_agent), via the shortcut to
	// serveLocalBinary. Without that shortcut, dev developers
	// would have to set the build tag to test the new snippet.
	srv := httptest.NewServer(factory.DownloadHandler())
	defer srv.Close()
	u := srv.URL + "?os=" + runtime.GOOS + "&arch=" + runtime.GOARCH
	resp, err := http.Get(u)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d; want 200 for native platform query", resp.StatusCode)
	}
}

func TestDownloadHandler_UnknownPlatform_Returns404(t *testing.T) {
	// In dev builds (no -tags embed_agent) any non-native platform
	// query falls through to BytesFor and returns ErrNotEmbedded
	// → 404 with a clear message. This is exactly what we want
	// the manual-mode snippet to surface.
	srv := httptest.NewServer(factory.DownloadHandler())
	defer srv.Close()
	resp, err := http.Get(srv.URL + "?os=plan9&arch=arm64")
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("status=%d; want 404 for missing platform", resp.StatusCode)
	}
	body, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(body), "plan9") ||
		!strings.Contains(string(body), "AGENT_TARGETS") {
		t.Errorf("404 body doesn't mention plan9 / AGENT_TARGETS: %q", string(body))
	}
}

func TestDownloadHandler_RejectsPathTraversalInPlatformQuery(t *testing.T) {
	srv := httptest.NewServer(factory.DownloadHandler())
	defer srv.Close()
	// All inputs survive normalizeRemoteOS / normalizeRemoteArch
	// unchanged (they only map a known set), so junk that wasn't
	// in the map flows into the post-normalise validator and
	// hits 400.
	for _, bad := range []string{
		"?os=../../etc&arch=passwd",
		"?os=linux&arch=../../../etc",
		"?os=linux&arch=amd64;rm",
		"?os=linux/etc&arch=amd64",
	} {
		resp, err := http.Get(srv.URL + bad)
		if err != nil {
			t.Errorf("GET %s: %v", bad, err)
			continue
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("query %q got status %d; want 400",
				bad, resp.StatusCode)
		}
	}
}

// TestDownloadHandler_NormalisesUnameInputs proves the
// snippet-friendly path: the operator's `?os=$(uname -s)&arch=$(uname -m)`
// arrives raw (e.g. "Linux" / "x86_64" or "aarch64") and the
// server maps it to the native GOOS/GOARCH form — same code path
// as the SSH-mode probe in bootstrap.go.
func TestDownloadHandler_NormalisesUnameInputs(t *testing.T) {
	// Pick uname-shaped inputs the normaliser maps back to whatever
	// runtime we happen to be on. If we can't, skip.
	unameOS := unameForGOOS(runtime.GOOS)
	unameArch := unameForGOARCH(runtime.GOARCH)
	if unameOS == "" || unameArch == "" {
		t.Skipf("no uname-shaped inputs known for %s/%s",
			runtime.GOOS, runtime.GOARCH)
	}

	srv := httptest.NewServer(factory.DownloadHandler())
	defer srv.Close()
	resp, err := http.Get(srv.URL + "?os=" + unameOS + "&arch=" + unameArch)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("?os=%s&arch=%s → status=%d; want 200 (server should normalise to native %s/%s)",
			unameOS, unameArch, resp.StatusCode,
			runtime.GOOS, runtime.GOARCH)
	}
}

// unameForGOOS returns a representative `uname -s` output that
// normalises to the given GOOS, or "" if we don't know one. We
// pick uppercase forms specifically so the test asserts the
// lower-casing path.
func unameForGOOS(goos string) string {
	switch goos {
	case "linux":
		return "Linux"
	case "darwin":
		return "Darwin"
	case "freebsd":
		return "FreeBSD"
	}
	return ""
}

// unameForGOARCH returns a representative `uname -m` output that
// normalises to the given GOARCH.
func unameForGOARCH(goarch string) string {
	switch goarch {
	case "amd64":
		return "x86_64"
	case "arm64":
		return "aarch64"
	case "386":
		return "i686"
	case "arm":
		return "armv7l"
	}
	return ""
}

func TestDownloadHandler_PartialPlatform_Returns400(t *testing.T) {
	srv := httptest.NewServer(factory.DownloadHandler())
	defer srv.Close()
	// One field set, the other empty: ambiguous, refuse rather
	// than guessing.
	resp, err := http.Get(srv.URL + "?os=linux")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status=%d; want 400 for partial platform query", resp.StatusCode)
	}
}

func TestManifestHandler_IncludesNative(t *testing.T) {
	srv := httptest.NewServer(factory.ManifestHandler())
	defer srv.Close()
	resp, err := http.Get(srv.URL)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	var m struct {
		Platforms []string `json:"platforms"`
		Native    string   `json:"native"`
		Embedded  bool     `json:"embedded"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&m); err != nil {
		t.Fatalf("decode: %v", err)
	}
	native := runtime.GOOS + "-" + runtime.GOARCH
	if m.Native != native {
		t.Errorf("native=%q; want %q", m.Native, native)
	}
	found := false
	for _, p := range m.Platforms {
		if p == native {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("Platforms missing the native pair %q; got %v",
			native, m.Platforms)
	}
}

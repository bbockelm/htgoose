package factory_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/rs/zerolog"

	"github.com/bbockelm/htgoose/internal/auth"
	"github.com/bbockelm/htgoose/internal/db"
	"github.com/bbockelm/htgoose/internal/factory"
)

// TestAgent_DirectLaunch_DeviceCodeFlow brings up an httptest server
// hosting just the factory routes, launches the real `htgoose
// remote-agent` binary via go run, and verifies it walks through the
// device-code activation flow: registers, prints a user code,
// /activate gives "pending", we approve, /activate returns the
// consumed API key, the agent then heartbeats and we see the client
// flip to online.
func TestAgent_DirectLaunch_DeviceCodeFlow(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go toolchain not available")
	}

	// 1. Set up a SQLite-backed factory, mount its routes, start httptest.
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "test.sqlite")
	sqlDB, err := db.Open(dbPath)
	if err != nil {
		t.Fatalf("db open: %v", err)
	}
	defer func() { _ = sqlDB.Close() }()
	if err := db.Migrate(context.Background(), sqlDB); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	kek, err := factory.NewKEK()
	if err != nil {
		t.Fatalf("new KEK: %v", err)
	}
	store := factory.NewStore(sqlDB, kek)

	// Foreign keys are on; seed the admin user so ApproveDeviceCode can
	// write approved_by without an FK violation.
	authStore := auth.NewStore(sqlDB)
	adminUser := &auth.User{ID: "test-admin", DisplayName: "Test admin"}
	if err := authStore.CreateUser(context.Background(), adminUser); err != nil {
		t.Fatalf("seed admin user: %v", err)
	}

	logger := zerolog.New(zerolog.NewTestWriter(t))
	fac := factory.New(store, "http://placeholder", logger)
	api := &factory.API{Factory: fac}

	root := chi.NewRouter()
	root.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx := auth.WithUser(r.Context(),
				adminUser, []string{auth.RoleAdmin})
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	})
	root.Mount("/api/v1/factory", api.Routes())

	srv := httptest.NewServer(root)
	defer srv.Close()
	fac.ExternalURL = srv.URL

	// 2. Build the htgoose binary (with embedded subcommand) into a temp file.
	binPath := filepath.Join(tmp, "htgoose-test")
	build := exec.Command("go", "build", "-o", binPath, "./cmd/htgoose")
	build.Dir = projectRoot(t)
	out, err := build.CombinedOutput()
	if err != nil {
		t.Fatalf("build htgoose: %v\n%s", err, string(out))
	}

	// 3. Launch the agent.
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binPath, "remote-agent",
		"--factory-url="+srv.URL)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("stdout pipe: %v", err)
	}
	cmd.Stderr = &testWriter{t: t}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start agent: %v", err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	}()

	// 4. Parse the user_code the agent prints. The agent emits
	//    "  User code:        XXXX-XXXX" — look for that line.
	userCode := waitForUserCode(t, stdout, 10*time.Second)
	t.Logf("agent emitted user code %q", userCode)

	// 5. Approve the device code as the admin.
	approved := false
	approvalDeadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(approvalDeadline) {
		req, _ := http.NewRequest(http.MethodPost,
			srv.URL+"/api/v1/factory/device-codes/"+userCode+"/approve",
			strings.NewReader(`{}`))
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err == nil {
			body := make([]byte, 1024)
			n, _ := resp.Body.Read(body)
			_ = resp.Body.Close()
			t.Logf("approve status=%d body=%s", resp.StatusCode, string(body[:n]))
			if resp.StatusCode == http.StatusNoContent {
				approved = true
				break
			}
		} else {
			t.Logf("approve error: %v", err)
		}
		time.Sleep(200 * time.Millisecond)
	}
	if !approved {
		t.Fatalf("approval never returned 204")
	}

	// 6. Wait for the client to flip to online (status set by heartbeat).
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		clients, err := store.ListClients(context.Background())
		if err == nil && len(clients) > 0 {
			c := clients[0]
			if c.Status == factory.ClientStatusOnline {
				t.Logf("client online: id=%s host=%s os=%s/%s",
					c.ID, c.RemoteHost, c.RemoteOS, c.RemoteArch)
				return
			}
		}
		time.Sleep(250 * time.Millisecond)
	}
	t.Fatalf("client never reached online status within deadline")
}

// ---- helpers -------------------------------------------------------------

func projectRoot(t *testing.T) string {
	t.Helper()
	cwd, _ := os.Getwd()
	for d := cwd; d != "/"; d = filepath.Dir(d) {
		if _, err := os.Stat(filepath.Join(d, "go.mod")); err == nil {
			return d
		}
	}
	t.Fatalf("project root not found from %s", cwd)
	return ""
}

func waitForUserCode(t *testing.T, r interface {
	Read(p []byte) (int, error)
}, timeout time.Duration) string {
	t.Helper()
	buf := make([]byte, 0, 4096)
	read := make([]byte, 256)
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		n, _ := r.Read(read)
		if n > 0 {
			buf = append(buf, read[:n]...)
			if code := extractUserCode(string(buf)); code != "" {
				return code
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("never saw user code in agent output:\n%s", string(buf))
	return ""
}

// testWriter routes child-process stderr/stdout into the testing log so
// it shows up alongside the test output when -v is set.
type testWriter struct{ t *testing.T }

func (w *testWriter) Write(p []byte) (int, error) {
	w.t.Logf("agent: %s", strings.TrimRight(string(p), "\n"))
	return len(p), nil
}

func extractUserCode(s string) string {
	const tag = "User code:"
	idx := strings.Index(s, tag)
	if idx < 0 {
		return ""
	}
	rest := s[idx+len(tag):]
	rest = strings.TrimLeft(rest, " \t")
	// User codes are FORMAT: XXXX-XXXX (8 letters + dash from randUserCode).
	if len(rest) < 9 {
		return ""
	}
	code := rest[:9]
	if code[4] != '-' {
		return ""
	}
	return code
}


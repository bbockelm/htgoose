// Package httpserver hosts htgoose's HTTP surface: the JSON API, the
// auth (dev-login + OIDC) routes, the embedded Next.js SPA, the
// Prometheus query API forwarded from the embedded TSDB, and a
// /metrics handler for self-scraping.
package httpserver

import (
	"context"
	"net"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/rs/zerolog"

	"github.com/bbockelm/htgoose/internal/auth"
	"github.com/bbockelm/htgoose/internal/factory"
	"github.com/bbockelm/htgoose/internal/httpserver/api"
	"github.com/bbockelm/htgoose/internal/httpserver/webui"
)

// Config bundles everything the server needs at construction time.
type Config struct {
	Logger zerolog.Logger

	AuthStore *auth.Store
	API       *api.API
	Factory   *factory.API
	// CondorTarballPath is the local filesystem path the factory
	// should serve at /dl/condor. Empty disables the endpoint.
	CondorTarballPath string
	// CustomizationBundlePath is the local filesystem path of the
	// optional customization bundle served at /dl/customization.
	// Empty disables the endpoint; glideins then skip the
	// customization step.
	CustomizationBundlePath string
	// CustomizationBundleStore is the operator-uploaded bundle
	// library. When non-nil and a row is marked active,
	// /dl/customization serves that row's bytes; when nil or
	// inactive, the handler falls back to CustomizationBundlePath.
	CustomizationBundleStore *factory.CustomizationBundleStore
	// TarballDownload is the public /dl/condor-tarballs handler.
	// Built by the daemon from a tarballs.API; nil disables the
	// per-platform tarball-catalog download path (workers fall back
	// to the legacy /dl/condor served from CondorTarballPath).
	TarballDownload http.Handler
	DevLogin  *auth.DevLogin
	OIDC      *auth.OIDC

	// PromQueryAPI is the embedded-Prometheus query API. nil means
	// the embedded TSDB is disabled; we still serve /metrics for
	// external scrapes via PromRegistry.
	PromQueryAPI http.Handler
	PromRegistry *prometheus.Registry

	SessionTTL time.Duration
}

// Server is htgoose's HTTP server. Build via New, then call Serve
// with whatever listener the daemon resolved (shared_port adopted fd,
// TLS bind, or plain TCP).
type Server struct {
	cfg    Config
	mux    chi.Router
	logger zerolog.Logger
	http   *http.Server
}

func New(cfg Config) *Server {
	if cfg.SessionTTL == 0 {
		cfg.SessionTTL = auth.DefaultSessionTTL
	}
	s := &Server{cfg: cfg, logger: cfg.Logger}
	s.mux = s.routes()
	s.http = &http.Server{
		Handler:           s.mux,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
	return s
}

// Handler exposes the chi mux for tests.
func (s *Server) Handler() http.Handler { return s.mux }

// Serve runs the HTTP server against the given listener. Blocks until
// the listener closes; the caller composes shutdown via Shutdown.
func (s *Server) Serve(ln net.Listener) error {
	if err := s.http.Serve(ln); err != nil && err != http.ErrServerClosed {
		return err
	}
	return nil
}

// ServeTLS runs HTTPS with the given cert/key files.
func (s *Server) ServeTLS(addr, certFile, keyFile string) error {
	s.http.Addr = addr
	if err := s.http.ListenAndServeTLS(certFile, keyFile); err != nil && err != http.ErrServerClosed {
		return err
	}
	return nil
}

// Shutdown drains in-flight requests for up to the context deadline.
func (s *Server) Shutdown(ctx context.Context) error {
	return s.http.Shutdown(ctx)
}

func (s *Server) routes() chi.Router {
	r := chi.NewRouter()

	r.Use(middleware.RequestID)
	r.Use(zerologMiddleware(s.logger))
	r.Use(middleware.Recoverer)
	r.Use(middleware.Compress(5))
	r.Use(s.cfg.AuthStore.Middleware)

	// Auth endpoints: dev-login is always wired (returns 404 when no
	// active token exists); OIDC endpoints respond 503 when SSO isn't
	// configured.
	r.Route("/api/v1/auth", func(r chi.Router) {
		if s.cfg.DevLogin != nil {
			r.Get("/dev-login", s.cfg.DevLogin.Handler(s.cfg.SessionTTL))
		}
		r.Get("/login", s.cfg.OIDC.LoginHandler())
		r.Get("/callback", s.cfg.OIDC.CallbackHandler(s.cfg.SessionTTL))
		r.Get("/logout", auth.LogoutHandler(s.cfg.AuthStore))
	})

	// JSON API.
	r.Mount("/api/v1", s.cfg.API.Routes())

	// Factory subsystem: targets, remote clients, device codes,
	// agent register/heartbeat. Mounted under /api/v1/factory.
	if s.cfg.Factory != nil {
		r.Mount("/api/v1/factory", s.cfg.Factory.Routes())
		// /dl/htgoose serves the running binary for the bootstrap
		// snippet; with ?os=&arch= it serves a cross-compiled agent
		// from agentbin so manual-mode bootstrap can fetch the
		// matching binary regardless of where the daemon runs.
		r.Method(http.MethodGet, "/dl/htgoose", factory.DownloadHandler())
		// /dl/htgoose/manifest is the UI-discoverable listing of
		// supported os/arch tuples plus the daemon's native pair.
		r.Method(http.MethodGet, "/dl/htgoose/manifest",
			factory.ManifestHandler())
		// /dl/condor serves the HTCondor release tarball glideins use
		// via --tarball=. Handler 404s when no path is configured.
		r.Method(http.MethodGet, "/dl/condor",
			factory.CondorTarballHandler(s.cfg.CondorTarballPath))
		// /dl/customization serves the optional customization
		// bundle. The store's active row wins when set; otherwise
		// the legacy single-path config knob takes over; otherwise
		// 404 and glideins skip the customization step.
		r.Method(http.MethodGet, "/dl/customization",
			factory.CustomizationBundleHandlerStore(
				s.cfg.CustomizationBundleStore,
				s.cfg.CustomizationBundlePath))
		// /dl/condor-tarballs/{sha} serves bytes from the
		// per-platform tarball catalog. nil → catalog disabled;
		// the daemon's run.Group never built one (operator hasn't
		// configured HTGOOSE_FACTORY_TARBALL_DIR).
		if s.cfg.TarballDownload != nil {
			r.Mount("/dl/condor-tarballs", s.cfg.TarballDownload)
		}
	}

	// /metrics for external scrapers (the embedded TSDB self-scrape
	// also uses this endpoint).
	if s.cfg.PromRegistry != nil {
		r.Method(http.MethodGet, "/metrics",
			promhttp.HandlerFor(s.cfg.PromRegistry, promhttp.HandlerOpts{Registry: s.cfg.PromRegistry}))
	} else {
		r.Method(http.MethodGet, "/metrics", promhttp.Handler())
	}

	// Embedded-TSDB query API, mounted under /api/v1/prom/. The
	// pelican pattern: forward everything under the prefix to the
	// Prometheus api_v1 router. nil when the TSDB is disabled.
	if s.cfg.PromQueryAPI != nil {
		r.Mount("/api/v1/prom", s.cfg.PromQueryAPI)
	}

	// SPA: serves the embedded Next.js export at /. Must be last so
	// API routes take precedence — chi resolves /api/* before /.
	r.Handle("/*", webui.NewSPAHandler())

	return r
}

// zerologMiddleware logs HTTP requests via zerolog. Replaces chi's
// default middleware.Logger which writes to log.Default.
func zerologMiddleware(logger zerolog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			ww := middleware.NewWrapResponseWriter(w, r.ProtoMajor)
			next.ServeHTTP(ww, r)
			logger.Debug().
				Str("method", r.Method).
				Str("path", r.URL.Path).
				Int("status", ww.Status()).
				Int("bytes", ww.BytesWritten()).
				Dur("duration", time.Since(start)).
				Str("request_id", middleware.GetReqID(r.Context())).
				Msg("http")
		})
	}
}

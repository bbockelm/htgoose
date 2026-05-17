// Command htgoose is the daemon entry point. It runs under
// condor_master in production (adopting an inherited shared_port fd
// and answering DC_CHILDALIVE / DC_SET_READY) or stand-alone with a
// plain TCP bind. The -demo flag toggles the swamp-style one-time
// admin login URL on stderr at startup.
package main

import (
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/oklog/run"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/rs/zerolog"

	"github.com/bbockelm/htgoose/internal/auth"
	"github.com/bbockelm/htgoose/internal/daemon"
	"github.com/bbockelm/htgoose/internal/db"
	"github.com/bbockelm/htgoose/internal/factory"
	"github.com/bbockelm/htgoose/internal/factory/archive"
	"github.com/bbockelm/htgoose/internal/factory/tarballs"
	"github.com/bbockelm/htgoose/internal/groups"
	"github.com/bbockelm/htgoose/internal/htcondorcfg"
	"github.com/bbockelm/htgoose/internal/httpserver"
	"github.com/bbockelm/htgoose/internal/httpserver/api"
	"github.com/bbockelm/htgoose/internal/llm"
	"github.com/bbockelm/htgoose/internal/pressure"
	"github.com/bbockelm/htgoose/internal/prom"
	"github.com/bbockelm/htgoose/internal/settings"
	"github.com/bbockelm/htgoose/version"
)

var (
	flagVersion   = flag.Bool("version", false, "Print version and exit")
	flagDemo      = flag.Bool("demo", false, "Demo mode: print a single-use admin login URL on stderr at startup")
	flagLocalName = flag.String("local-name", "", "HTCondor subsystem local name (passed by condor_master)")
	flagListen    = flag.String("listen", "", "Listen address (overrides HTGOOSE_LISTEN_ADDR config knob)")
	flagDBPath    = flag.String("db", "", "SQLite database path (overrides HTGOOSE_DB_PATH config knob)")
)

func main() {
	// Subcommand dispatch must run before flag.Parse so the subcommand's
	// own flag set can claim its arguments.
	if len(os.Args) >= 2 {
		switch os.Args[1] {
		case "remote-agent":
			os.Exit(runRemoteAgent(os.Args[2:]))
		case "condor-tarball":
			os.Exit(runCondorTarball(os.Args[2:]))
		}
	}

	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: %s [flags]\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "       %s remote-agent --factory-url=URL [flags]\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "       %s condor-tarball [-o PATH]                  (pack local condor → tar.gz)\n\n", os.Args[0])
		fmt.Fprintln(os.Stderr, "htgoose is a Go-native glidein workload-management daemon for HTCondor.")
		fmt.Fprintln(os.Stderr, "All operator-facing configuration lives in HTCondor config under the")
		fmt.Fprintln(os.Stderr, "HTGOOSE.* namespace. See the README for the full knob list.")
		fmt.Fprintln(os.Stderr, "")
		fmt.Fprintln(os.Stderr, "Flags:")
		flag.PrintDefaults()
	}
	flag.Parse()

	if *flagVersion {
		fmt.Printf("htgoose %s (commit %s)\n", version.Version, version.Commit)
		return
	}

	logger := newLogger()

	if err := runDaemon(logger); err != nil {
		logger.Fatal().Err(err).Msg("htgoose exited with error")
	}
}

func newLogger() zerolog.Logger {
	zerolog.TimeFieldFormat = zerolog.TimeFormatUnixMs
	lvl := zerolog.InfoLevel
	if v := os.Getenv("HTGOOSE_LOG_LEVEL"); v != "" {
		if parsed, err := zerolog.ParseLevel(strings.ToLower(v)); err == nil {
			lvl = parsed
		}
	}
	return zerolog.New(os.Stderr).Level(lvl).With().Timestamp().Logger()
}

func runDaemon(logger zerolog.Logger) error {
	rootCtx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cfg, err := htcondorcfg.Load(*flagLocalName)
	if err != nil {
		return fmt.Errorf("load HTCondor config: %w", err)
	}

	dbPath := *flagDBPath
	if dbPath == "" {
		dbPath = cfg.String(filepath.Join(cfg.LocalDir(), htcondorcfg.DefaultDBFilename), htcondorcfg.KeyDBPath)
	}
	logger.Info().Str("path", dbPath).Msg("opening database")
	sqlDB, err := db.Open(dbPath)
	if err != nil {
		return err
	}
	defer func() { _ = sqlDB.Close() }()
	if err := db.Migrate(rootCtx, sqlDB); err != nil {
		return err
	}

	authStore := auth.NewStore(sqlDB)
	// Migration 0013 added an immutable username column to users.
	// Pre-existing user rows came up with empty usernames; backfill
	// them once at startup so subsequent code can assume every user
	// has one. Idempotent — re-running is a no-op once everyone has
	// a username.
	if err := authStore.BackfillUsernames(rootCtx); err != nil {
		logger.Warn().Err(err).Msg("backfill usernames")
	}
	groupStore := groups.NewStore(sqlDB)
	settingsStore := settings.NewStore(sqlDB)

	secret := cfg.String("", htcondorcfg.KeySessionSecret)
	if secret == "" {
		if *flagDemo {
			var b [32]byte
			if _, err := rand.Read(b[:]); err != nil {
				return fmt.Errorf("session secret rand: %w", err)
			}
			secret = string(b[:])
			logger.Warn().Msg("demo mode: minted ephemeral session secret (set HTGOOSE_SESSION_SECRET for stable sessions)")
		} else {
			return errors.New("HTGOOSE_SESSION_SECRET is required outside demo mode")
		}
	}

	oidcCfg := auth.OIDCConfig{
		Issuer:        cfg.String(htcondorcfg.DefaultOIDCIssuer, htcondorcfg.KeyOIDCIssuer),
		ClientID:      cfg.String("", htcondorcfg.KeyOIDCClientID),
		ClientSecret:  cfg.String("", htcondorcfg.KeyOIDCClientSecret),
		RedirectURL:   cfg.String("", htcondorcfg.KeyOIDCRedirectURL),
		Scopes:        strings.Fields(cfg.String(htcondorcfg.DefaultOIDCScopes, htcondorcfg.KeyOIDCScopes)),
		SessionSecret: []byte(secret),
	}
	oidcInit, oidcErr := auth.NewOIDC(rootCtx, oidcCfg, authStore, logger)
	if oidcErr != nil {
		logger.Warn().Err(oidcErr).Msg("OIDC init failed; SSO routes will return 503")
	}

	var devLogin *auth.DevLogin
	if *flagDemo {
		devLogin = auth.NewDevLogin(authStore, logger)
	}

	reg := prometheus.NewRegistry()
	reg.MustRegister(prometheus.NewGoCollector())
	reg.MustRegister(prometheus.NewProcessCollector(prometheus.ProcessCollectorOpts{}))

	listenAddr := *flagListen
	if listenAddr == "" {
		listenAddr = cfg.String(htcondorcfg.DefaultListenAddr, htcondorcfg.KeyListenAddr)
	}
	externalURL := cfg.String(buildExternalURL(listenAddr), htcondorcfg.KeyExternalURL)

	matcher := groups.NewMatcher(
		cfg.String("", htcondorcfg.KeyScheddTokenFile),
		settingsStore,
		logger.With().Str("component", "matcher").Logger(),
	)

	// Credential-storage seal — best-effort. We pick a writable
	// directory the same way pickKEKPath does for the factory KEK
	// because golang-htcondor's config loader still defers to a
	// system-wide /etc/condor/condor_config when it's present,
	// which usually points LOCAL_DIR at /var/lib/condor (unwritable
	// for non-root). That makes `make demo` fail without this
	// fallback chain.
	credKEKPath := pickCredKEKPath(cfg, logger)
	credSeal, err := groups.LoadAESGCMSeal(credKEKPath, true)
	if err != nil {
		logger.Warn().Err(err).Str("path", credKEKPath).Msg("credential KEK unavailable; SciToken APIs disabled")
	} else {
		logger.Info().Str("path", credKEKPath).Msg("credential KEK loaded")
	}
	credStore := groups.NewCredentialStore(sqlDB, credSeal)
	// EntryBindingStore shares the credential KEK — the
	// site-pool IDTOKEN it persists is the same kind of secret
	// (cleartext JWT bytes) the credentials table holds, so it
	// reuses the same envelope. When the KEK is unavailable the
	// store is nil and the HTTP API returns 503 for binding ops.
	var entryBindings *groups.EntryBindingStore
	if credSeal != nil {
		entryBindings = groups.NewEntryBindingStore(sqlDB, credSeal)
	}

	// LLM chat assistant. The engine is constructed unconditionally so
	// the /api/v1/chat/info endpoint returns a stable {enabled:false}
	// when the key file is missing; the UI uses that to hide the panel.
	llmEngine := llm.New(llm.Options{
		APIKeyFile:       cfg.String("", htcondorcfg.KeyLLMAPIKeyFile),
		InstructionsFile: cfg.String("", htcondorcfg.KeyLLMInstructionsFile),
		APIURL:           cfg.String(htcondorcfg.DefaultLLMAPIURL, htcondorcfg.KeyLLMAPIURL),
		Model:            cfg.String(htcondorcfg.DefaultLLMModel, htcondorcfg.KeyLLMModel),
		Logger:           logger.With().Str("component", "llm").Logger(),
	})

	userPoolStore := groups.NewUserPoolStore(sqlDB, credSeal, settingsStore)

	apiHandler := &api.API{
		Groups:      groupStore,
		Matcher:     matcher,
		Auth:        authStore,
		Settings:    settingsStore,
		Credentials: credStore,
		UserPool:    userPoolStore,
		Bindings:    entryBindings,
		LLM:         llmEngine,
		Logger:      logger,
		Version:     version.Version,
	}

	// Factory: targets + remote clients + device-code activation. The
	// KEK file is auto-minted on first start; if KEK loading fails we
	// disable credential storage (still allows manual-mode targets that
	// don't need stored credentials).
	var factoryAPI *factory.API
	var factoryAdminHandler http.Handler
	var factoryStore *factory.Store
	var bundleStore *factory.CustomizationBundleStore
	var archiveCleaner *archive.Cleaner
	var glideinWatcher *factory.GlideinWatcher
	if cfg.Bool(true, htcondorcfg.KeyFactoryEnabled) {
		kekPath := pickKEKPath(cfg, logger)
		kek, err := factory.LoadKEK(kekPath, true)
		if err != nil {
			logger.Warn().Err(err).Str("path", kekPath).Msg("factory KEK unavailable; credential storage disabled")
		}
		factoryStore = factory.NewStore(sqlDB, kek)
		fac := factory.New(factoryStore, externalURL, logger.With().Str("component", "factory").Logger())
		fac.SSHAgentSocket = cfg.String("", htcondorcfg.KeyFactorySSHAgentSocket)
		// PostTaskHook routes per-kind result-processing: minting
		// glidein_lifecycle rows after submit_glidein, marking them
		// archived after archive_glidein_logs.
		glideinHook := &factory.GlideinResultHook{
			Store:  factoryStore,
			Logger: logger.With().Str("component", "factory.hook").Logger(),
		}
		fac.PostTaskHook = glideinHook.Handle

		// GlideinWatcher polls the site schedd for each glidein we
		// submitted; when terminal, enqueues archive_glidein_logs.
		glideinWatcher = &factory.GlideinWatcher{
			Store:         factoryStore,
			Logger:        logger.With().Str("component", "factory.watcher").Logger(),
			Interval:      30 * time.Second,
			AbandonAfter:  24 * time.Hour,
			QueryDeadline: 15 * time.Second,
		}
		tarballPath := cfg.String("", htcondorcfg.KeyFactoryCondorTarball)
		customizationPath := cfg.String("", htcondorcfg.KeyFactoryCustomizationBundle)

		// Per-platform tarball catalog. Bytes live under
		// HTGOOSE_FACTORY_TARBALL_DIR (default <LOCAL_DIR>/condor-tarballs);
		// metadata lives in the main SQLite db. Disabled cleanly when
		// the storage dir can't be created (operator runs as a user
		// without write access to LOCAL_DIR) — the legacy
		// HTGOOSE_FACTORY_CONDOR_TARBALL keeps working.
		var tarballCatalog *tarballs.API
		tarballDir := cfg.String(
			filepath.Join(cfg.LocalDir(), "condor-tarballs"),
			htcondorcfg.KeyFactoryTarballDir)
		if tarballStorage, terr := tarballs.NewStorage(tarballDir); terr != nil {
			logger.Warn().Err(terr).Str("dir", tarballDir).
				Msg("tarball catalog disabled (storage init failed); legacy single-tarball still works")
		} else {
			tarballStore := tarballs.NewStore(sqlDB)
			tarballCatalog = &tarballs.API{
				Store:    tarballStore,
				Storage:  tarballStorage,
				Ingester: &tarballs.Ingester{Storage: tarballStorage, Store: tarballStore},
				ExternalURL: externalURL,
			}
			logger.Info().Str("dir", tarballDir).Msg("per-platform tarball catalog enabled")
		}

		// Operator-uploaded customization-bundle library. The store
		// is the source of truth when any row is marked active; when
		// none is, the resolver/handler/info fall back to the legacy
		// HTGOOSE_FACTORY_CUSTOMIZATION_BUNDLE path. Storage failures
		// here are non-fatal — the bundle library is optional, the
		// legacy single-path knob keeps working.
		var bundleAPI *factory.BundleAPI
		bundlesDir := cfg.String(
			filepath.Join(cfg.LocalDir(), "customization-bundles"),
			htcondorcfg.KeyFactoryBundlesDir)
		if bundleStorage, berr := tarballs.NewStorage(bundlesDir); berr != nil {
			logger.Warn().Err(berr).Str("dir", bundlesDir).
				Msg("customization bundle library disabled (storage init failed)")
		} else {
			bundleStore = factory.NewCustomizationBundleStore(sqlDB, bundleStorage)
			bundleAPI = &factory.BundleAPI{Store: bundleStore}
			logger.Info().Str("dir", bundlesDir).Msg("customization bundle library enabled")
		}

		factoryAPI = &factory.API{
			Factory:                     fac,
			CondorTarballInfo:           factory.CondorTarballInfoHandler(tarballPath, externalURL),
			CustomizationBundleInfo:     factory.CustomizationBundleInfoHandlerStore(bundleStore, customizationPath, externalURL),
			CustomizationBundles:        bundleAPI,
			CustomizationBundleDefaults: factory.CustomizationBundleResolverStore(bundleStore, customizationPath, externalURL),
			TarballCatalog:              tarballCatalog,
			// Legacy single-tarball default — the same shim as
			// the customization-bundle resolver, just scoped to
			// the condor tarball. Returns ("","",nil) when no
			// path is configured, so submit_glidein only errors
			// when ALL three sources (explicit override, catalog,
			// legacy) miss.
			LegacyCondorTarballDefaults: factory.CondorTarballResolver(tarballPath, externalURL),
			// Mint a per-glidein IDTOKEN on demand from the
			// frontend-wide user-pool config. Standard scope set
			// for a glidein's startd-side use (READ + WRITE +
			// ADVERTISE_STARTD); 12h validity matches the default
			// in MintIDToken. The factory's submit_glidein
			// handler invokes this when the request body lacks
			// user_pool credentials, which is the production path.
			UserPoolMinter: func(ctx context.Context, entryName string,
			) (string, string, string, error) {
				return userPoolStore.MintGlideinToken(ctx, entryName,
					12*time.Hour,
					[]string{"READ", "WRITE", "ADVERTISE_STARTD"})
			},
		}

		// Glidein-log archive subsystem. Disabled when the master KEK
		// isn't available (we don't fall back to plaintext — encrypted
		// at rest is the whole point) or the storage dir isn't
		// configurable. Both are recoverable: an operator who points
		// HTGOOSE_FACTORY_ARCHIVE_DIR at a writable location and
		// restarts gets archiving without a code change.
		if kek != nil {
			archiveDir := cfg.String(filepath.Join(cfg.LocalDir(), "archive"),
				htcondorcfg.KeyFactoryArchiveDir)
			if err := os.MkdirAll(archiveDir, 0o700); err != nil {
				logger.Warn().Err(err).Str("dir", archiveDir).
					Msg("archive: mkdir failed; glidein log archive disabled")
			} else if logsKEK, derr := kek.Derive(archive.LogsKEKLabel); derr != nil {
				logger.Warn().Err(derr).Msg("archive: derive logs KEK failed")
			} else if storage, serr := archive.NewFilesystemStorage(archiveDir); serr != nil {
				logger.Warn().Err(serr).Msg("archive: filesystem storage init failed")
			} else if svc, nerr := archive.NewService(
				logsKEK, archive.NewStore(sqlDB), storage,
				int(cfg.Int64(int64(archive.DefaultRetentionDays),
					htcondorcfg.KeyFactoryArchiveRetentionDays)),
				logger.With().Str("component", "archive").Logger(),
			); nerr != nil {
				logger.Warn().Err(nerr).Msg("archive: service init failed")
			} else {
				archiveAPI := &archive.API{
					Service: svc,
					AuthFn: func(r *http.Request) (string, error) {
						key := factory.BearerFromRequest(r)
						client, err := fac.VerifyAPIKey(r.Context(), key)
						if err != nil {
							return "", err
						}
						return client.ID, nil
					},
					AdminMiddleware: factory.RequireAdmin,
				}
				factoryAPI.Archive = archiveAPI.Routes()
				cleanInterval := cfg.Duration(time.Hour,
					htcondorcfg.KeyFactoryArchiveCleanInterval)
				archiveCleaner = archive.NewCleaner(svc, cleanInterval)
				logger.Info().Str("dir", archiveDir).
					Int("retention_days", int(svc.Retention/(24*time.Hour))).
					Dur("clean_interval", cleanInterval).
					Msg("glidein log archive enabled")
			}
		}

		factoryAdminHandler = factoryAPI.Routes()
		// AgentHandler is the same factory router but mounted at
		// /api/v1/factory so the agent's URLs match the external
		// HTTP server's. Without this prefix the agent's POST to
		// /api/v1/factory/clients/register would 404.
		agentMux := chi.NewRouter()
		agentMux.Mount("/api/v1/factory", factoryAPI.Routes())
		fac.AgentHandler = agentMux

		// Startup sweep: htgoose has lost the heartbeat-tracking
		// state on restart; SSH-mode agents lose their reverse
		// tunnel with us; manual-mode agents will heartbeat back to
		// online within one interval if they're still alive.
		if n, err := factoryStore.MarkAllOnlineOffline(rootCtx, "htgoose restart"); err != nil {
			logger.Warn().Err(err).Msg("factory startup sweep failed")
		} else if n > 0 {
			logger.Info().Int("clients", n).Msg("marked online clients offline at startup")
		}
	}

	tsdbDir := cfg.String(filepath.Join(cfg.LocalDir(), htcondorcfg.DefaultTSDBSubdir), htcondorcfg.KeyTSDBDir)
	retention := cfg.Duration(15*24*time.Hour, htcondorcfg.KeyTSDBRetention)
	maxBytes := cfg.Int64(0, htcondorcfg.KeyTSDBMaxBytes)
	promEnabled := cfg.Bool(true, htcondorcfg.KeyMetricsEnabled)

	var promServer *prom.Server
	var promHandler http.Handler
	if promEnabled {
		ps, err := prom.New(rootCtx, prom.Options{
			StoragePath:        tsdbDir,
			Retention:          retention,
			MaxBytes:           maxBytes,
			SelfScrapeURL:      strings.TrimRight(externalURL, "/") + "/metrics",
			SelfScrapeInterval: 15 * time.Second,
			Logger:             logger.With().Str("component", "prom").Logger(),
			Registerer:         reg,
		})
		if err != nil {
			logger.Warn().Err(err).Msg("embedded Prometheus disabled (init failed)")
		} else {
			promServer = ps
			promHandler = ps.Handler()
		}
	}

	var tarballDownloadHandler http.Handler
	if factoryAPI != nil && factoryAPI.TarballCatalog != nil {
		tarballDownloadHandler = factoryAPI.TarballCatalog.DownloadHandler()
	}
	server := httpserver.New(httpserver.Config{
		Logger:       logger.With().Str("component", "http").Logger(),
		AuthStore:    authStore,
		API:          apiHandler,
		Factory:           factoryAPI,
		CondorTarballPath:        cfg.String("", htcondorcfg.KeyFactoryCondorTarball),
		CustomizationBundlePath:  cfg.String("", htcondorcfg.KeyFactoryCustomizationBundle),
		CustomizationBundleStore: bundleStore,
		TarballDownload:         tarballDownloadHandler,
		DevLogin:     devLogin,
		OIDC:         oidcInit,
		PromQueryAPI: promHandler,
		PromRegistry: reg,
		SessionTTL:   auth.DefaultSessionTTL,
	})

	hooks, err := daemon.New(logger)
	if err != nil {
		return err
	}
	defer hooks.Stop()

	ln, useTLS, certFile, keyFile, err := pickListener(cfg, logger)
	if err != nil {
		return err
	}

	var g run.Group

	g.Add(func() error {
		logger.Info().Str("addr", listenAddr).Bool("tls", useTLS).Str("external_url", externalURL).Msg("htgoose http server starting")
		switch {
		case ln != nil:
			return server.Serve(ln)
		case useTLS:
			return server.ServeTLS(listenAddr, certFile, keyFile)
		default:
			ln2, err := net.Listen("tcp", listenAddr)
			if err != nil {
				return err
			}
			return server.Serve(ln2)
		}
	}, func(error) {
		shutdownCtx, c := context.WithTimeout(context.Background(), 10*time.Second)
		defer c()
		_ = server.Shutdown(shutdownCtx)
	})

	if promServer != nil {
		g.Add(func() error {
			return promServer.Start(rootCtx)
		}, func(error) {
			_ = promServer.Stop(5 * time.Second)
		})
	}

	// htgoose admin UDS: the same factory routes (+ groups/whoami),
	// authenticated by SO_PEERCRED-style peer-UID check. The path is
	// picked by pickUDSPath; if no writable location can be found the
	// UDS is skipped (it's an admin convenience, not a hard
	// requirement).
	if factoryAdminHandler != nil {
		udsPath := pickUDSPath(cfg, logger)
		if udsPath != "" {
			udsCtx, udsCancel := context.WithCancel(rootCtx)
			g.Add(func() error {
				logger.Info().Str("path", udsPath).Msg("starting htgoose admin UDS")
				err := factory.ServeUDS(udsCtx, factory.UDSConfig{
					Path:    udsPath,
					Handler: factoryAdminHandler,
				})
				if err != nil {
					logger.Warn().Err(err).Msg("htgoose admin UDS exited (non-fatal)")
				}
				// run.Group tears the whole daemon down as soon as any
				// actor returns. The UDS is optional — block here until
				// shutdown is requested so a bind failure or
				// not-supported-OS doesn't kill the rest of htgoose.
				<-udsCtx.Done()
				return nil
			}, func(error) {
				udsCancel()
				_ = os.Remove(udsPath)
			})
		} else {
			logger.Info().Msg("htgoose admin UDS disabled (no writable directory)")
		}
	}

	// Liveness sweeper: any 'online' client whose last_seen is older
	// than the staleness threshold is flipped to 'offline'. The agent
	// heartbeats every 15s; we sweep every 30s and call a client
	// stale after 60s of silence — generous enough to ride out one
	// missed heartbeat without flapping.
	if factoryStore != nil {
		sweepCtx, sweepCancel := context.WithCancel(rootCtx)
		g.Add(func() error {
			t := time.NewTicker(30 * time.Second)
			defer t.Stop()
			for {
				select {
				case <-sweepCtx.Done():
					return nil
				case <-t.C:
					n, err := factoryStore.SweepStaleClients(sweepCtx, 60*time.Second)
					if err != nil {
						logger.Warn().Err(err).Msg("factory liveness sweep failed")
						continue
					}
					if n > 0 {
						logger.Info().Int("clients", n).Msg("marked stale clients offline")
					}
				}
			}
		}, func(error) {
			sweepCancel()
		})
	}

	// Archive retention cleaner: deletes glidein_log_archives rows
	// and their backing blobs once expires_at is in the past.
	if archiveCleaner != nil {
		cleanCtx, cleanCancel := context.WithCancel(rootCtx)
		g.Add(func() error {
			return archiveCleaner.Run(cleanCtx)
		}, func(error) {
			cleanCancel()
		})
	}

	// Glidein watcher: polls site schedds for the glideins we
	// submitted, and on terminal state enqueues an
	// archive_glidein_logs task against the same agent that ran the
	// submit.
	if glideinWatcher != nil {
		watcherCtx, watcherCancel := context.WithCancel(rootCtx)
		g.Add(func() error {
			return glideinWatcher.Run(watcherCtx)
		}, func(error) {
			watcherCancel()
		})
	}

	// Tarball upstream scraper: periodically polls the configured
	// HTCSS-style listing for new condor release tarballs and
	// ingests them into the catalog. Disabled cleanly when the
	// catalog wasn't initialized or no listing URL is set (the
	// scraper logs once and parks on ctx.Done).
	if factoryAPI != nil && factoryAPI.TarballCatalog != nil {
		upstreamURL := cfg.String("", htcondorcfg.KeyFactoryTarballUpstreamURL)
		upstreamInterval := cfg.Duration(6*time.Hour, htcondorcfg.KeyFactoryTarballUpstreamInterval)
		scraper := tarballs.NewUpstream(tarballs.UpstreamConfig{
			ListingURL: upstreamURL,
			Interval:   upstreamInterval,
		}, factoryAPI.TarballCatalog.Ingester,
			logger.With().Str("component", "tarballs.upstream").Logger())
		scraperCtx, scraperCancel := context.WithCancel(rootCtx)
		g.Add(func() error {
			return scraper.Run(scraperCtx)
		}, func(error) {
			scraperCancel()
		})
	}

	// Control loop: per-Group pressure → dispatch. Gated OFF by
	// default because two upstream pieces aren't production-shaped
	// yet:
	//
	//   1. EntryBinding persistence — StaticBindings here is empty;
	//      operators need a way to declare per-Entry site-pool
	//      target+token+collector before any dispatch can happen.
	//   2. GroupUserPool resolution — StaticUserPools is empty for
	//      the same reason. Wiring a real resolver requires deciding
	//      mint-cadence (per-tick vs per-glidein) for IDTOKENS that
	//      ride the agent task payload.
	//
	// With both wired empty, the loop just logs warnings and skips
	// every group. Turning HTGOOSE_CONTROL_LOOP_ENABLED on against
	// empty resolvers is harmless (no dispatches, no side effects)
	// but operationally useless — meant for developer end-to-end
	// testing once binding persistence lands.
	//
	// The metadata cache + glideclient dispatcher pieces ARE
	// production-shaped (Phase 5), so when binding persistence
	// arrives the only changes needed here are: swap StaticBindings
	// for the real resolver, swap StaticUserPools likewise.
	if cfg.Bool(false, htcondorcfg.KeyControlLoopEnabled) {
		ctrlLogger := logger.With().Str("component", "control-loop").Logger()

		metadataCache := groups.NewFactoryMetadataCache(
			ctrlLogger.With().Str("subcomponent", "factory-metadata").Logger())
		metadataCache.Discover = groups.DiscoverEntries

		glideClientResolvers := &groups.GlideClientResolvers{
			Credentials:   credStore,
			Metadata:      metadataCache,
			FrontendName:  settingsStore.FrontendName(rootCtx),
			CollectorHost: settingsStore.TargetPool(rootCtx),
			Logger:        ctrlLogger.With().Str("subcomponent", "glideclient-resolvers").Logger(),
		}
		glideClientDispatcher := &groups.GlideClientDispatcher{}
		glideClientResolvers.Apply(glideClientDispatcher)

		// Built-in factory dispatcher with per-glidein user-pool
		// mint. The minter closure invokes UserPoolStore once per
		// Dispatch call with the dispatching entry's name as the
		// JWT subject. Per-glidein cadence is the design choice
		// for the agent path (the GlideinWMS path uses per-entry
		// SciToken mint in GlideClientDispatcher.MintSciToken).
		userPoolMinter := func(ctx context.Context, entryName string,
		) (token, collector, trustDomain string, err error) {
			return userPoolStore.MintGlideinToken(ctx, entryName,
				12*time.Hour,
				[]string{"READ", "WRITE", "ADVERTISE_STARTD"})
		}

		var agentDispatcher groups.Dispatcher
		if factoryStore != nil {
			agentDispatcher = groups.NewFactoryTaskDispatcher(factoryStore).
				WithMinter(userPoolMinter)
		}

		// Production resolvers (Phase 7):
		//   - Bindings: backed by the entry_bindings table.
		//     Returns ErrNoBinding for entries the operator hasn't
		//     configured yet, which the loop maps to a warn+skip.
		//   - UserPools: config-only (collector + trust_domain).
		//     Mint is deferred to FactoryTaskDispatcher per-glidein.
		var bindingsResolver groups.BindingResolver
		if entryBindings != nil {
			bindingsResolver = entryBindings
		} else {
			// KEK missing → no DB-backed bindings. Loop still
			// runs but skips every entry with a clear log.
			bindingsResolver = &groups.StaticBindings{M: map[string]groups.EntryBinding{}}
			ctrlLogger.Warn().Msg("control loop: credential KEK missing; entry bindings disabled (loop will skip every entry)")
		}
		userPoolsResolver := &groups.StoreBackedUserPools{
			UserPool: userPoolStore,
			Logger:   ctrlLogger.With().Str("subcomponent", "userpool-resolver").Logger(),
		}

		loop := &groups.ControlLoop{
			Store:           groups.StoreAdapter{S: groupStore},
			Matcher:         matcher,
			Controller:      pressure.NewController(),
			Dispatcher:      agentDispatcher, // fallback for kind=agent factories
			Dispatchers:     map[groups.FactoryKind]groups.Dispatcher{
				groups.FactoryKindAgent:      agentDispatcher,
				groups.FactoryKindGlideinWMS: glideClientDispatcher,
			},
			Bindings:        bindingsResolver,
			UserPools:       userPoolsResolver,
			FactoryMetadata: metadataCache,
			Options: groups.ControlLoopOptions{
				Interval: cfg.Duration(30*time.Second, htcondorcfg.KeyControlLoopInterval),
				Limits: pressure.Limits{
					MaxRunningGlideinsPerEntry: 1000,
					MaxIdleGlideinsPerEntry:    100,
					RampUpAttenuation:          2,
				},
				GroupConcurrency:         2,
				EntryDispatchConcurrency: 4,
				LogEachAsk:               false,
			},
			Logger: ctrlLogger,
		}

		// Operator trip wires. Empty frontend_name only matters
		// for the glideinwms routing path (it's the FrontendName
		// stamped on every glideclient ad); the agent path
		// doesn't read it.
		if frontendName := glideClientResolvers.FrontendName; frontendName == "" {
			ctrlLogger.Warn().Msg("control loop enabled but frontend_name setting empty; glideinwms-routed entries will fail at advertise time")
		}

		ctrlCtx, ctrlCancel := context.WithCancel(rootCtx)
		g.Add(func() error {
			ctrlLogger.Info().Dur("interval", loop.Options.Interval).
				Msg("control loop starting")
			return loop.Run(ctrlCtx)
		}, func(error) {
			ctrlCancel()
		})
	} else {
		logger.Info().Msg("control loop disabled (HTGOOSE_CONTROL_LOOP_ENABLED=false)")
	}

	g.Add(func() error {
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
		select {
		case sig := <-sigCh:
			logger.Info().Str("signal", sig.String()).Msg("shutdown")
			return nil
		case <-rootCtx.Done():
			return nil
		}
	}, func(error) {
		cancel()
	})

	if daemon.UnderMaster() {
		go func() {
			time.Sleep(200 * time.Millisecond)
			hooks.SignalReady(rootCtx, "htgoose", version.Version)
			hooks.StartKeepAlive(rootCtx)
		}()
	}

	if devLogin != nil {
		if err := devLogin.GenerateAndPrint(rootCtx, externalURL); err != nil {
			logger.Warn().Err(err).Msg("dev login init")
		}
	}

	return g.Run()
}

// pickListener decides which network listener to use:
//
//  1. Inherited shared_port fd (when condor_master started us).
//  2. TLS bind, when cert+key are configured.
//  3. Plain TCP bind (the caller wraps net.Listen).
//
// shared_port adopted listeners always serve plain HTTP — the
// condor_shared_port frontend terminates TLS.
func pickListener(cfg *htcondorcfg.Config, logger zerolog.Logger) (net.Listener, bool, string, string, error) {
	if daemon.UnderMaster() {
		ln, err := daemon.AdoptSharedPort(logger)
		if err != nil {
			return nil, false, "", "", err
		}
		if ln != nil {
			return ln, false, "", "", nil
		}
	}
	certFile := cfg.String("", htcondorcfg.KeyTLSCert)
	keyFile := cfg.String("", htcondorcfg.KeyTLSKey)
	if certFile != "" && keyFile != "" {
		return nil, true, certFile, keyFile, nil
	}
	return nil, false, "", "", nil
}

// pickCredKEKPath chooses where to put the glidein-credentials KEK
// file. Mirrors pickKEKPath (factory KEK) so both KEKs follow the
// same writable-fallback order, but keeps a distinct filename and
// honors a distinct config knob.
//
// Why we need a fallback rather than just trusting LOCAL_DIR: the
// golang-htcondor config loader reads `_CONDOR_*` env vars first and
// THEN parses /etc/condor/condor_config, so on hosts with HTCondor
// installed (including this devcontainer) the system config wins and
// LOCAL_DIR ends up at /var/lib/condor (unwritable for non-root).
// `make demo` therefore needs the same writable-fallback the user
// established for the factory KEK; deferring to cfg.LocalDir() alone
// silently disables credential storage.
func pickCredKEKPath(cfg *htcondorcfg.Config, logger zerolog.Logger) string {
	if v, ok := cfg.Inner().Get(htcondorcfg.KeyCredKEKFile); ok && v != "" {
		return v
	}
	type cand struct {
		dir, name string
	}
	candidates := []cand{
		{cfg.LocalDir(), htcondorcfg.DefaultCredKEKFilename},
	}
	if v := os.Getenv("XDG_DATA_HOME"); v != "" {
		candidates = append(candidates, cand{filepath.Join(v, "htgoose"), htcondorcfg.DefaultCredKEKFilename})
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		candidates = append(candidates, cand{filepath.Join(home, ".local", "share", "htgoose"), htcondorcfg.DefaultCredKEKFilename})
	}
	candidates = append(candidates, cand{"/tmp", fmt.Sprintf("htgoose-cred-%d.kek", os.Geteuid())})
	for _, c := range candidates {
		if c.dir == "" {
			continue
		}
		if err := os.MkdirAll(c.dir, 0o700); err != nil {
			logger.Debug().Err(err).Str("dir", c.dir).Msg("cred KEK candidate mkdir failed")
			continue
		}
		if writableDir(c.dir) {
			return filepath.Join(c.dir, c.name)
		}
		logger.Debug().Str("dir", c.dir).Msg("cred KEK candidate not writable")
	}
	return filepath.Join(cfg.LocalDir(), htcondorcfg.DefaultCredKEKFilename)
}

// pickKEKPath chooses where to put the factory's KEK file.
//
// Order:
//  1. An explicit HTGOOSE_FACTORY_KEK_FILE knob — used verbatim.
//  2. The first writable directory among $LOCAL_DIR, $XDG_DATA_HOME,
//     $HOME/.local/share/htgoose, and /tmp. The filename is
//     htgoose-<euid>.kek under /tmp to avoid collisions; everywhere
//     else it's the plain htgoose.kek default.
//
// Always returns a path; if every candidate is unwritable LoadKEK will
// fall back to a useful error and credential storage will be disabled.
func pickKEKPath(cfg *htcondorcfg.Config, logger zerolog.Logger) string {
	if v, ok := cfg.Inner().Get(htcondorcfg.KeyFactoryKEKFile); ok && v != "" {
		return v
	}
	type cand struct {
		dir, name string
	}
	candidates := []cand{
		{cfg.LocalDir(), htcondorcfg.DefaultFactoryKEKFilename},
	}
	if v := os.Getenv("XDG_DATA_HOME"); v != "" {
		candidates = append(candidates, cand{filepath.Join(v, "htgoose"), htcondorcfg.DefaultFactoryKEKFilename})
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		candidates = append(candidates, cand{filepath.Join(home, ".local", "share", "htgoose"), htcondorcfg.DefaultFactoryKEKFilename})
	}
	candidates = append(candidates, cand{"/tmp", fmt.Sprintf("htgoose-%d.kek", os.Geteuid())})
	for _, c := range candidates {
		if c.dir == "" {
			continue
		}
		if err := os.MkdirAll(c.dir, 0o700); err != nil {
			logger.Debug().Err(err).Str("dir", c.dir).Msg("KEK candidate mkdir failed")
			continue
		}
		if writableDir(c.dir) {
			return filepath.Join(c.dir, c.name)
		}
		logger.Debug().Str("dir", c.dir).Msg("KEK candidate not writable")
	}
	// Last resort: return the static default; LoadKEK will surface the
	// error and the daemon continues without credential storage.
	return filepath.Join(cfg.LocalDir(), htcondorcfg.DefaultFactoryKEKFilename)
}

// pickUDSPath chooses where to bind the htgoose admin UDS.
//
// Order:
//  1. An explicit config knob (HTGOOSE_FACTORY_UDS_PATH) — empty means
//     "skip the UDS entirely".
//  2. The first writable directory among $XDG_RUNTIME_DIR, $LOCAL_DIR,
//     and /tmp. The socket filename is htgoose-admin-<euid>.sock so
//     two htgoose instances on one host (e.g. demo + prod) don't
//     collide in /tmp.
//
// Returns "" when no writable directory is found; the caller skips
// the UDS rather than crashing the daemon.
func pickUDSPath(cfg *htcondorcfg.Config, logger zerolog.Logger) string {
	if v, ok := cfg.Inner().Get(htcondorcfg.KeyFactoryUDSPath); ok {
		// Explicit "" disables the UDS; non-empty wins.
		return v
	}
	euid := os.Geteuid()
	candidates := []string{}
	if rt := os.Getenv("XDG_RUNTIME_DIR"); rt != "" {
		candidates = append(candidates, rt)
	}
	candidates = append(candidates, cfg.LocalDir(), "/tmp")
	for _, dir := range candidates {
		if writableDir(dir) {
			return filepath.Join(dir, fmt.Sprintf("htgoose-admin-%d.sock", euid))
		}
		logger.Debug().Str("dir", dir).Msg("UDS candidate not writable")
	}
	return ""
}

// writableDir is true when we can create a file inside path. We use
// os.MkdirTemp because it both creates and unlinks atomically.
func writableDir(path string) bool {
	if path == "" {
		return false
	}
	probe, err := os.CreateTemp(path, ".htgoose-uds-probe-*")
	if err != nil {
		return false
	}
	_ = probe.Close()
	_ = os.Remove(probe.Name())
	return true
}

func buildExternalURL(listen string) string {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return htcondorcfg.DefaultExternalURL
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "localhost"
	}
	return fmt.Sprintf("http://%s:%s", host, port)
}

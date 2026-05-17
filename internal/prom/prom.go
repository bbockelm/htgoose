// Package prom embeds a Prometheus TSDB + scrape manager + query API
// inside the htgoose binary, mirroring the pelican pattern. The
// daemon keeps a local copy of its own metrics so the web UI can chart
// PromQL queries without an external Prometheus.
//
// Layout: one scrape job ("htgoose") that scrapes the daemon's own
// /metrics endpoint, one TSDB at the configured directory, the
// standard Prometheus /api/v1/* query API mounted under
// /api/v1/prom/ by the parent HTTP server.
package prom

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-kit/log"
	"github.com/go-kit/log/level"
	"github.com/oklog/run"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/common/config"
	"github.com/prometheus/common/model"
	promconfig "github.com/prometheus/prometheus/config"
	"github.com/prometheus/prometheus/discovery"
	"github.com/prometheus/prometheus/discovery/targetgroup"
	"github.com/prometheus/prometheus/model/labels"
	"github.com/prometheus/prometheus/promql"
	"github.com/prometheus/prometheus/rules"
	"github.com/prometheus/prometheus/scrape"
	"github.com/prometheus/prometheus/storage"
	"github.com/prometheus/prometheus/tsdb"
	"github.com/prometheus/prometheus/tsdb/wlog"
	"github.com/prometheus/common/route"
	api_v1 "github.com/prometheus/prometheus/web/api/v1"
	"github.com/rs/zerolog"
	gregexp "github.com/grafana/regexp"
)

// Options configures the embedded Prometheus stack.
type Options struct {
	StoragePath        string        // TSDB directory (must be writable)
	Retention          time.Duration // 0 = no time cap
	MaxBytes           int64         // 0 = unlimited
	SelfScrapeURL      string        // absolute URL of our own /metrics
	SelfScrapeInterval time.Duration // default 15s
	Logger             zerolog.Logger
	Registerer         prometheus.Registerer // shared with the daemon's app metrics
}

// Server bundles TSDB + scrape stack + query-API handler. Start runs
// the background goroutines via oklog/run.Group. Handler() is mountable
// before Start returns; queries will simply return no data until the
// first scrape completes.
type Server struct {
	opts      Options
	db        *tsdb.DB
	storage   storage.Storage
	scrapeMgr *scrape.Manager
	discMgr   *discovery.Manager
	handler   http.Handler

	cancel context.CancelFunc
	doneCh chan struct{}
}

// New opens the TSDB and prepares the scrape stack. Call Start to
// kick off the goroutines. The returned Handler can be mounted before
// Start runs.
func New(ctx context.Context, opts Options) (*Server, error) {
	if opts.StoragePath == "" {
		return nil, errors.New("prom: StoragePath is required")
	}
	if opts.SelfScrapeURL == "" {
		return nil, errors.New("prom: SelfScrapeURL is required")
	}
	if opts.SelfScrapeInterval == 0 {
		opts.SelfScrapeInterval = 15 * time.Second
	}
	if opts.Registerer == nil {
		opts.Registerer = prometheus.DefaultRegisterer
	}
	kitLog := newKitLogger(opts.Logger)

	tsdbOpts := tsdb.DefaultOptions()
	tsdbOpts.RetentionDuration = int64(opts.Retention / time.Millisecond)
	tsdbOpts.MaxBytes = opts.MaxBytes
	tsdbOpts.WALCompression = wlog.CompressionSnappy

	db, err := tsdb.Open(opts.StoragePath, kitLog, opts.Registerer, tsdbOpts, tsdb.NewDBStats())
	if err != nil {
		return nil, fmt.Errorf("prom: open tsdb at %s: %w", opts.StoragePath, err)
	}
	fanout := storage.NewFanout(kitLog, db)

	queryEng := promql.NewEngine(promql.EngineOpts{
		Logger:             kitLog,
		Reg:                opts.Registerer,
		MaxSamples:         50_000_000,
		Timeout:            2 * time.Minute,
		LookbackDelta:      5 * time.Minute,
		EnableAtModifier:   true,
		NoStepSubqueryIntervalFn: func(int64) int64 {
			return durationMilliseconds(time.Minute)
		},
	})

	scrapeMgr := scrape.NewManager(&scrape.Options{}, kitLog, fanout)
	discMgr := discovery.NewManager(ctx, kitLog)
	if discMgr == nil {
		_ = db.Close()
		return nil, errors.New("prom: discovery manager init failed")
	}

	promCfg := buildConfig(opts.SelfScrapeURL, opts.SelfScrapeInterval)
	if err := scrapeMgr.ApplyConfig(promCfg); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("prom: apply scrape config: %w", err)
	}
	sdConfigs := map[string]discovery.Configs{}
	for _, sc := range promCfg.ScrapeConfigs {
		sdConfigs[sc.JobName] = sc.ServiceDiscoveryConfigs
	}
	if err := discMgr.ApplyConfig(sdConfigs); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("prom: apply discovery config: %w", err)
	}

	corsAll := gregexp.MustCompile(".*")
	apiV1 := api_v1.NewAPI(
		queryEng,
		fanout,
		fanout,
		nil, // exemplar queryable
		func(context.Context) api_v1.ScrapePoolsRetriever { return scrapeMgr },
		func(context.Context) api_v1.TargetRetriever { return scrapeMgr },
		func(context.Context) api_v1.AlertmanagerRetriever { return noopAlertmanagers{} },
		func() promconfig.Config { return *promCfg },
		map[string]string{},
		api_v1.GlobalURLOptions{},
		func(h http.HandlerFunc) http.HandlerFunc { return h },
		tsdbAdminStub{db: db},
		opts.StoragePath,
		false, // enableAdmin
		kitLog,
		func(context.Context) api_v1.RulesRetriever { return noopRules{} },
		1_000_000,
		10,
		1_048_576,
		false, // isAgent
		corsAll,
		func() (api_v1.RuntimeInfo, error) {
			return api_v1.RuntimeInfo{
				StartTime:        time.Now(),
				StorageRetention: opts.Retention.String(),
			}, nil
		},
		&api_v1.PrometheusVersion{Version: "embedded-htgoose"},
		opts.Registerer.(prometheus.Gatherer),
		opts.Registerer,
		nil,   // statsRenderer
		false, // rwEnabled
		false, // otlpEnabled
	)

	router := route.New()
	apiV1.Register(router)

	return &Server{
		opts:      opts,
		db:        db,
		storage:   fanout,
		scrapeMgr: scrapeMgr,
		discMgr:   discMgr,
		handler:   router,
		doneCh:    make(chan struct{}),
	}, nil
}

// Handler returns the /api/v1/* router. Mount on the parent HTTP
// server under any prefix (the daemon uses /api/v1/prom/).
func (s *Server) Handler() http.Handler { return s.handler }

// Start runs the discovery + scrape goroutines until ctx is done or
// Stop is called.
func (s *Server) Start(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	s.cancel = cancel
	defer close(s.doneCh)

	var g run.Group
	g.Add(func() error {
		s.opts.Logger.Info().Msg("prom: discovery manager starting")
		return s.discMgr.Run()
	}, func(error) { cancel() })
	g.Add(func() error {
		s.opts.Logger.Info().Msg("prom: scrape manager starting")
		return s.scrapeMgr.Run(s.discMgr.SyncCh())
	}, func(error) { s.scrapeMgr.Stop() })
	g.Add(func() error {
		<-ctx.Done()
		return ctx.Err()
	}, func(error) {})

	err := g.Run()
	if dbErr := s.db.Close(); dbErr != nil {
		s.opts.Logger.Warn().Err(dbErr).Msg("prom: tsdb close")
	}
	if errors.Is(err, context.Canceled) {
		return nil
	}
	return err
}

// Stop signals the run loop to terminate and waits up to timeout for
// it to drain. Safe to call before Start.
func (s *Server) Stop(timeout time.Duration) error {
	if s.cancel != nil {
		s.cancel()
	}
	select {
	case <-s.doneCh:
		return nil
	case <-time.After(timeout):
		return errors.New("prom: stop timeout")
	}
}

// buildConfig returns a minimal Prometheus config with one self-scrape job.
func buildConfig(selfURL string, interval time.Duration) *promconfig.Config {
	cfg := promconfig.DefaultConfig
	cfg.GlobalConfig.ScrapeInterval = model.Duration(interval)
	cfg.GlobalConfig.ScrapeTimeout = model.Duration(interval - time.Second)
	if cfg.GlobalConfig.ScrapeTimeout <= 0 {
		cfg.GlobalConfig.ScrapeTimeout = model.Duration(10 * time.Second)
	}

	addr := selfURL
	scheme := "http"
	for _, p := range []string{"https://", "http://"} {
		if strings.HasPrefix(selfURL, p) {
			scheme = strings.TrimSuffix(p, "://")
			addr = strings.TrimPrefix(selfURL, p)
			break
		}
	}
	metricsPath := "/metrics"
	if i := strings.Index(addr, "/"); i >= 0 {
		metricsPath = addr[i:]
		addr = addr[:i]
	}

	sc := promconfig.DefaultScrapeConfig
	sc.JobName = "htgoose"
	sc.Scheme = scheme
	sc.MetricsPath = metricsPath
	sc.HTTPClientConfig = config.HTTPClientConfig{
		TLSConfig: config.TLSConfig{InsecureSkipVerify: true},
	}
	sc.ServiceDiscoveryConfigs = discovery.Configs{
		discovery.StaticConfig{
			&targetgroup.Group{
				Targets: []model.LabelSet{{model.AddressLabel: model.LabelValue(addr)}},
				Labels:  model.LabelSet{"job": "htgoose"},
			},
		},
	}
	cfg.ScrapeConfigs = []*promconfig.ScrapeConfig{&sc}
	return &cfg
}

// newKitLogger adapts our zerolog into go-kit's log.Logger interface
// so we can pass it into Prometheus internals.
func newKitLogger(z zerolog.Logger) log.Logger {
	return log.LoggerFunc(func(kv ...interface{}) error {
		evt := z.Debug()
		// Treat key/value pairs literally; only "level=error/warn/info"
		// affects severity.
		lvl := "info"
		for i := 0; i+1 < len(kv); i += 2 {
			k, _ := kv[i].(string)
			if strings.ToLower(k) == "level" {
				if s, ok := kv[i+1].(level.Value); ok {
					lvl = s.String()
				} else if s, ok := kv[i+1].(string); ok {
					lvl = s
				}
			}
		}
		switch lvl {
		case "error":
			evt = z.Error()
		case "warn", "warning":
			evt = z.Warn()
		case "info":
			evt = z.Info()
		}
		for i := 0; i+1 < len(kv); i += 2 {
			k, _ := kv[i].(string)
			evt = evt.Interface(k, kv[i+1])
		}
		evt.Msg("prometheus")
		return nil
	})
}

func durationMilliseconds(d time.Duration) int64 {
	return int64(d / (time.Millisecond / time.Nanosecond))
}

// tsdbAdminStub satisfies api_v1.TSDBAdminStats. Admin operations
// (CleanTombstones / Snapshot / Delete) are refused because we don't
// enable the admin endpoints; Stats and WALReplayStatus are real.
type tsdbAdminStub struct {
	db *tsdb.DB
}

func (s tsdbAdminStub) CleanTombstones() error                                   { return errAdmin }
func (s tsdbAdminStub) Delete(context.Context, int64, int64, ...*labels.Matcher) error { return errAdmin }
func (s tsdbAdminStub) Snapshot(string, bool) error                              { return errAdmin }
func (s tsdbAdminStub) Stats(name string, limit int) (*tsdb.Stats, error) {
	return s.db.Head().Stats(name, limit), nil
}
func (s tsdbAdminStub) WALReplayStatus() (tsdb.WALReplayStatus, error) {
	return tsdb.WALReplayStatus{}, nil
}

var errAdmin = errors.New("admin endpoints disabled")

type noopAlertmanagers struct{}

func (noopAlertmanagers) Alertmanagers() []*url.URL        { return nil }
func (noopAlertmanagers) DroppedAlertmanagers() []*url.URL { return nil }

type noopRules struct{}

func (noopRules) RuleGroups() []*rules.Group           { return nil }
func (noopRules) AlertingRules() []*rules.AlertingRule { return nil }

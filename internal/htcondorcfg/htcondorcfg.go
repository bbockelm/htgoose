// Package htcondorcfg is a thin wrapper over golang-htcondor's config
// package that loads HTCondor parameters with the HTGOOSE subsystem set
// and exposes typed accessors for the knobs htgoose actually reads.
//
// All operator-facing configuration for htgoose lives in HTCondor's
// config tree under the HTGOOSE.<KEY> namespace (with <LOCALNAME>.<KEY>
// and bare <KEY> as fall-backs, in that order — see config.NewWithOptions).
package htcondorcfg

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	htccfg "github.com/bbockelm/golang-htcondor/config"
)

const Subsystem = "HTGOOSE"

// Knob names — kept in one place so the docs and the code agree.
const (
	KeyDBPath           = "HTGOOSE_DB_PATH"
	KeyListenAddr       = "HTGOOSE_LISTEN_ADDR"
	KeyExternalURL      = "HTGOOSE_EXTERNAL_URL"
	KeyTLSCert          = "HTGOOSE_TLS_CERT"
	KeyTLSKey           = "HTGOOSE_TLS_KEY"
	KeySessionSecret    = "HTGOOSE_SESSION_SECRET"
	KeyOIDCIssuer       = "HTGOOSE_OIDC_ISSUER"
	KeyOIDCClientID     = "HTGOOSE_OIDC_CLIENT_ID"
	KeyOIDCClientSecret = "HTGOOSE_OIDC_CLIENT_SECRET"
	KeyOIDCRedirectURL  = "HTGOOSE_OIDC_REDIRECT_URL"
	KeyOIDCScopes       = "HTGOOSE_OIDC_SCOPES"
	KeyCollectorHost    = "COLLECTOR_HOST"

	// KeyScheddTokenFile is the path to a file holding a single
	// HTCondor IDTOKEN that htgoose offers when querying any schedd
	// listed in a group. Empty = rely on HTCondor's normal config
	// (SEC_TOKEN_DIRECTORY etc.) and ambient credentials.
	KeyScheddTokenFile = "HTGOOSE_SCHEDD_TOKEN_FILE"
	KeyTSDBDir          = "HTGOOSE_TSDB_DIR"
	KeyTSDBRetention    = "HTGOOSE_TSDB_RETENTION"
	KeyTSDBMaxBytes     = "HTGOOSE_TSDB_MAX_BYTES"
	KeyMetricsEnabled   = "HTGOOSE_METRICS_ENABLED"
	KeyLocalDir         = "LOCAL_DIR"

	// Control-loop knobs.
	//
	// KeyControlLoopEnabled toggles the per-Group pressure → dispatch
	// loop. Default OFF — production deployments must first wire
	// EntryBinding / GroupUserPool persistence; until then the loop
	// has no work to do. With this on, htgoose periodically calls
	// matcher.Discover for each enabled group, computes per-entry
	// glidein asks, and routes them to FactoryTaskDispatcher (kind
	// "agent") or GlideClientDispatcher (kind "glideinwms"). Refresh
	// of FactoryMetadataCache rides on the same tick.
	KeyControlLoopEnabled = "HTGOOSE_CONTROL_LOOP_ENABLED"
	// KeyControlLoopInterval is the cycle interval. Defaults to 30s
	// (matches the settings.PressureRefreshSeconds default).
	KeyControlLoopInterval = "HTGOOSE_CONTROL_LOOP_INTERVAL"

	// Factory knobs.
	//
	// KeyFactoryEnabled toggles the factory subsystem (and the targets
	// / clients API + UI) on or off. Defaults to enabled.
	KeyFactoryEnabled = "HTGOOSE_FACTORY_ENABLED"
	// KeyFactoryKEKFile is the path to the key-encryption-key file
	// that envelope-encrypts factory_target_credentials. The file is
	// auto-minted on first start when missing (chmod 0600). Defaults
	// to <LOCAL_DIR>/htgoose.kek.
	KeyFactoryKEKFile = "HTGOOSE_FACTORY_KEK_FILE"
	// KeyFactoryUDSPath is the filesystem path for the local
	// administrative UDS. Empty disables it. Defaults to
	// <LOCAL_DIR>/htgoose-admin.sock.
	KeyFactoryUDSPath = "HTGOOSE_FACTORY_UDS_PATH"
	// KeyFactorySSHAgentSocket is the absolute path of an SSH agent
	// socket the factory should use when dialing ssh-mode targets.
	// Useful for gpg-agent acting as an ssh-agent (Yubikey) or any
	// agent whose socket isn't on SSH_AUTH_SOCK in the daemon's
	// environment. Empty falls back to SSH_AUTH_SOCK.
	KeyFactorySSHAgentSocket = "HTGOOSE_FACTORY_SSH_AGENT_SOCK"
	// KeyFactoryCondorTarball is the local filesystem path of the
	// HTCondor release tarball the factory serves at /dl/condor.
	// Glideins dial that URL via --tarball=… when their workers have
	// HTTPS egress to htgoose (the most common case). Empty disables
	// the endpoint; operators then either pre-position the tarball
	// or use HTCondor transfer_input_files.
	//
	// Layered with the per-platform tarball catalog (see
	// KeyFactoryTarballDir): when both are configured the catalog
	// wins for any glidein whose request body carries a Platform;
	// the legacy single tarball is the fall-through.
	KeyFactoryCondorTarball = "HTGOOSE_FACTORY_CONDOR_TARBALL"
	// KeyFactoryTarballDir is the on-disk content-addressed cache
	// the per-platform tarball catalog stores bytes under. Default
	// is <LOCAL_DIR>/condor-tarballs. The catalog metadata itself
	// lives in the main htgoose SQLite db; this directory only
	// holds bytes. Empty preserves the default.
	KeyFactoryTarballDir = "HTGOOSE_FACTORY_TARBALL_DIR"
	// KeyFactoryTarballUpstreamURL points at a directory-listing
	// URL the periodic scraper polls for new HTCSS-named tarballs.
	// Empty disables the scraper entirely; admins then upload via
	// the /condor-tarballs POST endpoints. The HTCSS download site
	// at research.cs.wisc.edu/htcondor/tarball/ is the canonical
	// source once it's back online; this knob keeps htgoose
	// insulated from the URL changing.
	KeyFactoryTarballUpstreamURL = "HTGOOSE_FACTORY_TARBALL_UPSTREAM_URL"
	// KeyFactoryTarballUpstreamInterval is how often the scraper
	// re-polls the upstream listing. Default 6h.
	KeyFactoryTarballUpstreamInterval = "HTGOOSE_FACTORY_TARBALL_UPSTREAM_INTERVAL"
	// KeyFactoryCustomizationBundle is the local filesystem path of
	// a customization tarball the factory serves at
	// /dl/customization. The bundle is a gzipped tar that the
	// glidein unpacks alongside its condor install — supported
	// entries are `condor_config` (appended), `validate.sh` (run
	// at startup), and `files/` (made available). Empty disables
	// the endpoint; glideins then skip the customization step.
	KeyFactoryCustomizationBundle = "HTGOOSE_FACTORY_CUSTOMIZATION_BUNDLE"
	// KeyFactoryBundlesDir is the on-disk root for the operator-
	// uploaded customization-bundle library (content-addressed: one
	// file per sha256, shared across rows that hash the same).
	// Defaults to <LOCAL_DIR>/customization-bundles. The legacy
	// HTGOOSE_FACTORY_CUSTOMIZATION_BUNDLE singleton remains as the
	// fallback when no library row is marked active.
	KeyFactoryBundlesDir = "HTGOOSE_FACTORY_BUNDLES_DIR"
	// KeyFactoryArchiveDir is the local filesystem directory where
	// per-glidein encrypted log tarballs are stored. The factory
	// auto-creates the directory if absent (mode 0700). Defaults to
	// <LOCAL_DIR>/archive. Set to "s3://bucket/prefix" once the S3
	// backend lands; today only a filesystem path is supported.
	KeyFactoryArchiveDir = "HTGOOSE_FACTORY_ARCHIVE_DIR"
	// KeyFactoryArchiveRetentionDays caps how long an archive sits
	// on disk before the retention cleaner removes it. Default 90
	// days mirrors the design spec; zero or negative falls back to
	// the default.
	KeyFactoryArchiveRetentionDays = "HTGOOSE_FACTORY_ARCHIVE_RETENTION_DAYS"
	// KeyFactoryArchiveCleanInterval is how often the retention
	// cleaner wakes up. Default 1 hour; smaller values are fine for
	// low-volume sites and don't cost much.
	KeyFactoryArchiveCleanInterval = "HTGOOSE_FACTORY_ARCHIVE_CLEAN_INTERVAL"

	// LLM assistant — gated entirely on KeyLLMAPIKeyFile being set to
	// the path of a readable file. When unset the chat endpoint
	// reports {enabled: false} and the UI hides the assistant panel.
	KeyLLMAPIKeyFile      = "HTGOOSE_LLM_API_KEY_FILE"
	KeyLLMAPIURL          = "HTGOOSE_LLM_API_URL"
	KeyLLMModel           = "HTGOOSE_LLM_MODEL"
	KeyLLMInstructionsFile = "HTGOOSE_LLM_INSTRUCTIONS_FILE"

	// KeyCredKEKFile points at the 32-byte key used to envelope-encrypt
	// glidein_credentials secret payloads (pasted SciTokens, signing
	// private keys, OAuth2 client secrets + refresh tokens). Defaults
	// to <LOCAL_DIR>/htgoose-cred.kek. Auto-minted on first start when
	// the file is missing.
	KeyCredKEKFile = "HTGOOSE_CRED_KEK_FILE"
)

// Defaults applied when the corresponding param is missing.
const (
	DefaultListenAddr     = ":9637"
	DefaultExternalURL    = "https://localhost:9637"
	DefaultOIDCIssuer     = "https://cilogon.org"
	DefaultOIDCScopes     = "openid profile email org.cilogon.userinfo"
	DefaultTSDBRetention  = "15d"
	DefaultTSDBMaxBytes   = "0" // 0 = unlimited
	DefaultDBFilename     = "htgoose.sqlite"
	DefaultTSDBSubdir     = "htgoose-tsdb"
	DefaultLocalDirGuess  = "/var/lib/condor"

	// Factory defaults: file names placed inside LOCAL_DIR.
	DefaultFactoryKEKFilename = "htgoose.kek"
	DefaultFactoryUDSFilename = "htgoose-admin.sock"

	// LLM defaults — Anthropic public API + the current default
	// sonnet model. The model is overridable via KeyLLMModel.
	DefaultLLMAPIURL = "https://api.anthropic.com/v1/messages"
	DefaultLLMModel  = "claude-sonnet-4-6"

	// Default file name for the glidein-credentials KEK inside
	// LOCAL_DIR. The factory-targets KEK is at htgoose.kek; we keep
	// the two encryption realms separate to make key-rotation less
	// scary (you can rotate one without re-encrypting the other).
	DefaultCredKEKFilename = "htgoose-cred.kek"
)

// Config wraps the parsed HTCondor config with typed accessors.
type Config struct {
	inner     *htccfg.Config
	localName string
}

// Load parses HTCondor config from CONDOR_CONFIG with the HTGOOSE
// subsystem and the given local name. localName may be empty.
func Load(localName string) (*Config, error) {
	c, err := htccfg.NewWithOptions(htccfg.ConfigOptions{
		Subsystem: Subsystem,
		LocalName: localName,
	})
	if err != nil {
		return nil, fmt.Errorf("htcondorcfg: load: %w", err)
	}
	return &Config{inner: c, localName: localName}, nil
}

// Inner returns the underlying *config.Config for callers (e.g. the
// security layer in golang-htcondor) that take it directly.
func (c *Config) Inner() *htccfg.Config { return c.inner }

// LocalName returns the -local-name passed at startup, "" when bare.
func (c *Config) LocalName() string { return c.localName }

// String returns the first non-empty value among the listed keys, or
// the supplied default. Keys are tried in order.
func (c *Config) String(def string, keys ...string) string {
	for _, k := range keys {
		if v, ok := c.inner.Get(k); ok && v != "" {
			return v
		}
	}
	return def
}

// Bool reads a yes/no/true/false/1/0 parameter; default on absence/parse error.
func (c *Config) Bool(def bool, key string) bool {
	v, ok := c.inner.Get(key)
	if !ok || v == "" {
		return def
	}
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	}
	return def
}

// Int64 reads an integer parameter; returns def on absence/parse error.
func (c *Config) Int64(def int64, key string) int64 {
	v, ok := c.inner.Get(key)
	if !ok || v == "" {
		return def
	}
	n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
	if err != nil {
		return def
	}
	return n
}

// Duration parses a Go duration string (e.g. "15d" is *not* native to
// time.ParseDuration — we treat "d" as 24h for convenience because
// HTCondor configs commonly use it).
func (c *Config) Duration(def time.Duration, key string) time.Duration {
	v, ok := c.inner.Get(key)
	if !ok || v == "" {
		return def
	}
	v = strings.TrimSpace(v)
	if strings.HasSuffix(v, "d") {
		base := strings.TrimSuffix(v, "d")
		if days, err := strconv.ParseFloat(base, 64); err == nil {
			return time.Duration(days * float64(24*time.Hour))
		}
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return def
	}
	return d
}

// LocalDir returns LOCAL_DIR, falling back to DefaultLocalDirGuess.
func (c *Config) LocalDir() string {
	return c.String(DefaultLocalDirGuess, KeyLocalDir)
}

package tarballs

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/rs/zerolog"
)

// UpstreamConfig is what the periodic scraper needs to find tarballs
// at research.cs.wisc.edu (or any HTCSS-style mirror). Disabled
// when ListingURL is empty; the operator opts in via
// HTGOOSE_FACTORY_TARBALL_UPSTREAM_URL.
//
// We avoid baking the upstream URL into the code — the
// research.cs.wisc.edu/htcondor/tarball/ download site is currently
// down at the time of writing and there's no guarantee the
// production URL won't move when it returns. Operator-supplied URL
// keeps htgoose insulated from that.
type UpstreamConfig struct {
	// ListingURL is the directory-listing URL the scraper polls.
	// Expected to return an HTML page with <a href=…> links to
	// .tar.gz files following the HTCSS naming convention. Empty
	// disables the scraper entirely.
	ListingURL string

	// Interval is how often to re-poll the listing. Zero → 6h
	// (downloads change rarely; a scraping spree would waste
	// bandwidth on a stable catalog).
	Interval time.Duration

	// HTTPClient is reused for listing + per-tarball fetches. nil
	// → http.DefaultClient.
	HTTPClient *http.Client
}

// Upstream runs the periodic scraper. Construct via NewUpstream;
// Start launches the goroutine; Stop blocks until the next loop
// iteration unwinds. Safe to call Start once, then Stop once.
type Upstream struct {
	cfg      UpstreamConfig
	ingester *Ingester
	logger   zerolog.Logger
}

// NewUpstream is a thin constructor — the actual fetch loop is in
// Run, which the daemon's run.Group manages. Callers that want
// fire-and-forget can wrap the call in their own goroutine.
func NewUpstream(cfg UpstreamConfig, g *Ingester, logger zerolog.Logger) *Upstream {
	return &Upstream{cfg: cfg, ingester: g, logger: logger}
}

// Run blocks until ctx is cancelled, periodically polling the
// upstream listing and ingesting any new tarballs into the catalog.
// Returns ctx.Err() on shutdown — never returns a non-context
// error, so daemon supervision groups treat it as "ran to
// completion."
//
// Behaviour when the upstream is unreachable: log + sleep + retry on
// the next tick. The factory keeps serving whatever's already in
// the catalog — a flaky upstream never breaks the existing fleet.
//
// **Today this is a no-op stub.** The HTCSS download site is down
// and we don't want to ship a scraper that pretends to work; the
// loop logs once that the upstream is configured but the scrape is
// intentionally disabled, then sleeps. Once the upstream is healthy
// again, fill in scrapeListing's TODO and the loop will start
// pulling tarballs.
func (u *Upstream) Run(ctx context.Context) error {
	if u.cfg.ListingURL == "" {
		u.logger.Info().Msg("tarballs.upstream: no listing URL configured; scraper disabled")
		<-ctx.Done()
		return ctx.Err()
	}
	interval := u.cfg.Interval
	if interval <= 0 {
		interval = 6 * time.Hour
	}
	u.logger.Info().
		Str("listing_url", u.cfg.ListingURL).
		Dur("interval", interval).
		Msg("tarballs.upstream: scraper started")

	// First tick after a small delay so a flapping startup doesn't
	// hammer the upstream every restart.
	timer := time.NewTimer(30 * time.Second)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			if err := u.scrapeOnce(ctx); err != nil {
				u.logger.Warn().Err(err).Msg("tarballs.upstream: scrape failed")
			}
			timer.Reset(interval)
		}
	}
}

// scrapeOnce is the per-tick entry point. Today it returns
// ErrUpstreamScrapingDisabled so we can wire the loop end-to-end
// without pretending to fetch from a dead site. When the upstream
// is back, replace this body with the real scrape: list the dir,
// diff against the catalog, IngestFromURL for each new tarball.
//
// Splitting it out from Run makes future per-tick logic (rate
// limiting, partial-listing tolerance) easier to add without
// touching the loop scaffolding.
func (u *Upstream) scrapeOnce(ctx context.Context) error {
	links, err := fetchListing(ctx, u.cfg.HTTPClient, u.cfg.ListingURL)
	if err != nil {
		return err
	}
	if len(links) == 0 {
		return errors.New("tarballs.upstream: listing returned no .tar.gz links")
	}
	added := 0
	for _, link := range links {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		base := path.Base(link)
		spec, ok := ParseHTCSSFilename(base)
		if !ok {
			continue
		}
		// Skip if the catalog already has a row pointing at this
		// exact filename (cheap pre-check; the real dedup happens
		// via the sha256 UNIQUE constraint, which would also
		// short-circuit the download).
		if _, err := u.ingester.Store.GetBySHA256(ctx, base); err == nil {
			continue
		}
		spec.SourceLabel = link
		spec.AddedBy = "upstream-scraper"
		if _, err := u.ingester.IngestFromURL(ctx, link, spec); err != nil {
			u.logger.Warn().Err(err).Str("url", link).Msg("tarballs.upstream: ingest failed")
			continue
		}
		added++
	}
	if added > 0 {
		u.logger.Info().Int("count", added).Msg("tarballs.upstream: ingested new tarballs")
	}
	return nil
}

// linkRE matches href values pointing at HTCSS-shaped tarball
// filenames in a directory-listing HTML page. Tolerates href quoting
// styles and ignores anchors / queries.
var linkRE = regexp.MustCompile(`(?i)href=["']?(condor-[\d.]+-[a-z0-9_]+_[A-Za-z]+\d+(?:\.\d+)?(?:-[a-z]+)?\.tar\.gz)["']?`)

// fetchListing pulls listingURL and extracts absolute URLs to every
// HTCSS-shaped tarball it links to. Tolerant of relative hrefs.
//
// Real-world directory listings come in three flavors: Apache
// mod_autoindex (the canonical HTCSS server), nginx autoindex, and
// HTML pages with explicit <a> tags. The regex above handles all
// three because they all emit href="filename" — we don't care
// what's around the href.
func fetchListing(ctx context.Context, client *http.Client, listingURL string) ([]string, error) {
	if client == nil {
		client = http.DefaultClient
	}
	base, err := url.Parse(listingURL)
	if err != nil {
		return nil, fmt.Errorf("parse listing URL: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, listingURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch listing: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("listing HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, fmt.Errorf("read listing body: %w", err)
	}
	matches := linkRE.FindAllStringSubmatch(string(body), -1)
	seen := map[string]bool{}
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		ref, err := url.Parse(m[1])
		if err != nil {
			continue
		}
		abs := base.ResolveReference(ref).String()
		// Reject hrefs that escape the listing's path — we never
		// want the scraper following a link back to "/" or to a
		// sibling site.
		if !strings.HasPrefix(abs, listingPrefix(base)) {
			continue
		}
		if seen[abs] {
			continue
		}
		seen[abs] = true
		out = append(out, abs)
	}
	return out, nil
}

// listingPrefix returns the directory prefix of base — used to
// reject hrefs that climb out of the listing. Trailing-slash
// normalisation matters: "https://x/condor/tarball" vs
// "https://x/condor/tarball/" have different ResolveReference
// behaviour, so we always treat the listing as a directory.
func listingPrefix(base *url.URL) string {
	s := base.String()
	if !strings.HasSuffix(s, "/") {
		s += "/"
	}
	return s
}

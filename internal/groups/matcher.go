package groups

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/PelicanPlatform/classad/classad"
	"github.com/bbockelm/cedar/commands"
	htcondor "github.com/bbockelm/golang-htcondor"
	"github.com/rs/zerolog"

	"github.com/bbockelm/htgoose/internal/schedrl"
	"github.com/bbockelm/htgoose/internal/settings"
)

// DefaultCollectorPort is the well-known HTCondor collector TCP port.
// When the operator types a bare hostname into target_pool, this is
// what we tack on so cedar's dial doesn't fail with "missing port in
// address".
const DefaultCollectorPort = "9618"

// normalizePoolAddress accepts whatever the operator typed into the
// target_pool setting and returns a form cedar can dial. Three cases:
//
//   - Sinful string ("<host:port?addrs=…>") — leave untouched.
//   - "host:port" or "[ipv6]:port"           — leave untouched.
//   - Bare hostname / IP                     — append :9618.
//
// We do this on every dial rather than at write-time so the value the
// Settings page shows the operator is the exact thing they typed.
func normalizePoolAddress(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return s
	}
	if strings.HasPrefix(s, "<") {
		return s
	}
	if _, _, err := net.SplitHostPort(s); err == nil {
		return s
	}
	return net.JoinHostPort(s, DefaultCollectorPort)
}

// Matcher pairs the group store with the runtime knobs that the
// pressure-discovery path needs: an IDTOKEN for schedd auth and the
// settings store (the target-pool collector address lives there).
// Construct one at daemon startup and hand it to API handlers.
type Matcher struct {
	// ScheddTokenFile is an optional path to a file holding a single
	// HTCondor IDTOKEN string. The file is re-read on every Discover
	// call so an operator rotating the token via "echo … > path" is
	// picked up without a daemon restart. Empty disables the override
	// (we then rely on HTCondor's ambient config for auth).
	ScheddTokenFile string

	// Settings supplies the target_pool collector host that
	// resolveSchedds queries. Required.
	Settings *settings.Store

	Logger zerolog.Logger

	mu          sync.Mutex
	cachedToken string
	cachedAt    time.Time
}

// NewMatcher constructs a Matcher.
func NewMatcher(tokenFile string, store *settings.Store, logger zerolog.Logger) *Matcher {
	return &Matcher{ScheddTokenFile: tokenFile, Settings: store, Logger: logger}
}

// ErrNoTargetPool surfaces "the operator hasn't configured anything
// for us to query yet" so the UI can render a clear warning.
var ErrNoTargetPool = errors.New("target_pool not set; configure it on Settings → target_pool")

// ResolveSchedds queries the configured target-pool collector for
// Schedd ads and returns the subset the group's selection mode
// allows. Caller is responsible for distinguishing "no target pool"
// (returns ErrNoTargetPool) from "collector unreachable" (other err).
func (m *Matcher) ResolveSchedds(ctx context.Context, g *Group) ([]Schedd, error) {
	if m.Settings == nil {
		return nil, errors.New("matcher: settings store not wired")
	}
	pool, _, err := m.Settings.Get(ctx, settings.KeyTargetPool)
	if err != nil {
		return nil, fmt.Errorf("matcher: load target_pool: %w", err)
	}
	if strings.TrimSpace(pool) == "" {
		return nil, ErrNoTargetPool
	}
	dialAddr := normalizePoolAddress(pool)

	mode := g.ScheddMode
	if mode == "" {
		mode = ScheddModeAll
	}

	constraint := ""
	if mode == ScheddModeExpression {
		constraint = strings.TrimSpace(g.ScheddExpression)
	}

	col := htcondor.NewCollector(dialAddr)
	ads, err := col.QueryAds(ctx, "Schedd", constraint)
	if err != nil {
		return nil, fmt.Errorf("matcher: query %s for Schedd ads: %w", dialAddr, err)
	}

	var fromCollector []Schedd
	for _, ad := range ads {
		name, _ := ad.EvaluateAttrString("Name")
		addr, _ := ad.EvaluateAttrString("MyAddress")
		if name == "" {
			continue
		}
		fromCollector = append(fromCollector, Schedd{Name: name, Address: addr})
	}

	switch mode {
	case ScheddModeAll, ScheddModeExpression:
		return fromCollector, nil
	case ScheddModeManual:
		want := map[string]bool{}
		for _, n := range g.ScheddNames {
			n = strings.TrimSpace(n)
			if n != "" {
				want[n] = true
			}
		}
		seen := map[string]bool{}
		var filtered []Schedd
		for _, sc := range fromCollector {
			if want[sc.Name] {
				filtered = append(filtered, sc)
				seen[sc.Name] = true
			}
		}
		// Names the operator listed that the collector doesn't
		// currently advertise still get attempted; the schedd may
		// be transiently down. Address is empty so cedar will fall
		// back to a collector lookup at connect time (which will
		// fail again, surfaced as a per-schedd error in the report).
		for _, n := range g.ScheddNames {
			n = strings.TrimSpace(n)
			if n == "" || seen[n] {
				continue
			}
			filtered = append(filtered, Schedd{Name: n})
		}
		return filtered, nil
	default:
		return fromCollector, nil
	}
}

// ContextWithAuth returns ctx augmented with a SecurityConfig built
// from the matcher's IDTOKEN (when configured) and the supplied peer
// address. When no token is configured, ctx is returned unchanged and
// the schedd query will fall back to HTCondor's ambient auth.
func (m *Matcher) ContextWithAuth(ctx context.Context, peerAddr string) (context.Context, error) {
	tok, err := m.token()
	if err != nil {
		return ctx, err
	}
	if tok == "" {
		return ctx, nil
	}
	sc, err := htcondor.NewClientSecurityConfig(ctx, tok, peerAddr, commands.QUERY_JOB_ADS, "CLIENT", nil)
	if err != nil {
		return ctx, fmt.Errorf("groups: build security config: %w", err)
	}
	return htcondor.WithSecurityConfig(ctx, sc), nil
}

// token returns the current schedd IDTOKEN string, re-reading the file
// at most once every 5 seconds to avoid hammering the FS on bursty
// discover calls. An empty path disables auth (token = "").
func (m *Matcher) token() (string, error) {
	if m.ScheddTokenFile == "" {
		return "", nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if time.Since(m.cachedAt) < 5*time.Second && m.cachedToken != "" {
		return m.cachedToken, nil
	}
	b, err := os.ReadFile(m.ScheddTokenFile)
	if err != nil {
		return "", fmt.Errorf("groups: read schedd token %s: %w", m.ScheddTokenFile, err)
	}
	t := strings.TrimSpace(string(b))
	if t == "" {
		return "", fmt.Errorf("groups: schedd token file %s is empty", m.ScheddTokenFile)
	}
	m.cachedToken = t
	m.cachedAt = time.Now()
	return t, nil
}

// Preview runs the same discovery flow as Discover but takes a
// fully-formed Group value (schedds + factories + entries inline)
// rather than reading from the DB. It exists so the UI can show
// live "X jobs match", "Y entries match" feedback while the user
// is still building a group — i.e. before the group is saved.
//
// Preview does not persist anything and is otherwise identical in
// behaviour to Discover. Intentional duplication of the body is one
// indirection cheaper than refactoring; if the two diverge we'll
// split a private "discoverInline" helper.
func (m *Matcher) Preview(ctx context.Context, draft *Group) (*PressureReport, error) {
	return m.Discover(ctx, draft)
}

// Discover runs the frontend computation for a group: queries each
// linked schedd for jobs matching the group's constraint, then matches
// each job against each linked factory entry.
func (m *Matcher) Discover(ctx context.Context, g *Group) (*PressureReport, error) {
	report := &PressureReport{
		GroupID:        g.ID,
		GroupName:      g.Name,
		GeneratedAt:    time.Now().UTC(),
		JobsByCPUs:     map[int]int{},
		JobsByMemoryGB: map[int]int{},
	}

	// Resolve which schedds to query against the configured target
	// pool. Surface "no target pool" prominently so the UI can render
	// a single clear warning instead of N per-schedd auth failures.
	schedds, err := m.ResolveSchedds(ctx, g)
	if err != nil {
		if errors.Is(err, ErrNoTargetPool) {
			report.ScheddErrors = append(report.ScheddErrors, err.Error())
			return report, nil
		}
		report.ScheddErrors = append(report.ScheddErrors,
			fmt.Sprintf("collector: %v", err))
		return report, nil
	}
	g.ResolvedSchedds = schedds
	report.ResolvedSchedds = schedds

	// Query each schedd in parallel and pipe results through
	// schedrl so concurrent groups + the agent's submit_glideins all
	// share one per-schedd budget. The matcher used to run schedds
	// serially per group; for any pool with >1 schedd or any
	// frontend serving >1 group, parallel + gated is strictly
	// better — concurrent fan-out is bounded by the schedd's own
	// QueryConcurrency in schedrl, not by the matcher's "for loop".
	type scheddResult struct {
		name string
		ads  []*classad.ClassAd
		err  error
	}
	results := make([]scheddResult, len(schedds))
	var wg sync.WaitGroup
	for i, sc := range schedds {
		i, sc := i, sc
		wg.Add(1)
		go func() {
			defer wg.Done()
			schedd := htcondor.NewSchedd(sc.Name, sc.Address)
			queryCtx, err := m.ContextWithAuth(ctx, sc.Address)
			if err != nil {
				results[i] = scheddResult{name: sc.Name,
					err: fmt.Errorf("auth: %w", err)}
				return
			}
			gate := schedrl.Default().For(sc.Address)
			ads, err := gate.Query(queryCtx, schedd,
				g.JobConstraint, jobProjection)
			if err != nil {
				results[i] = scheddResult{name: sc.Name, err: err}
				return
			}
			results[i] = scheddResult{name: sc.Name, ads: ads}
		}()
	}
	wg.Wait()

	var allJobs []*classad.ClassAd
	scheddNameByIndex := []string{}
	for _, r := range results {
		if r.err != nil {
			m.Logger.Warn().Err(r.err).Str("schedd", r.name).
				Msg("schedd query failed")
			report.ScheddErrors = append(report.ScheddErrors,
				fmt.Sprintf("%s: %v", r.name, r.err))
			continue
		}
		for _, ad := range r.ads {
			ad.InsertAttrString("HTGooseScheddName", r.name)
			allJobs = append(allJobs, ad)
			scheddNameByIndex = append(scheddNameByIndex, r.name)
		}
	}
	report.JobsTotal = len(allJobs)

	for i, ad := range allJobs {
		js := projectJob(ad, scheddNameByIndex[i])
		report.Jobs = append(report.Jobs, js)
		report.JobsByCPUs[js.RequestCPUs]++
		gb := (js.RequestMem + 1023) / 1024
		if gb < 1 {
			gb = 1
		}
		report.JobsByMemoryGB[gb]++
	}

	for _, f := range g.Factories {
		for _, e := range f.Entries {
			if !e.Enabled {
				continue
			}
			em := EntryMatch{
				FactoryID:   f.ID,
				FactoryName: f.Name,
				EntryID:     e.ID,
				EntryName:   e.Name,
				Site:        e.Site,
				CPUs:        e.CPUs,
				MemoryMB:    e.MemoryMB,
			}
			machineAd := synthMachineAd(e)
			for _, jobAd := range allJobs {
				if jobCouldRun(jobAd, machineAd, e) {
					em.Matches++
				}
			}
			report.Entries = append(report.Entries, em)
		}
	}

	for _, jobAd := range allJobs {
		any := false
		for _, f := range g.Factories {
			for _, e := range f.Entries {
				if !e.Enabled {
					continue
				}
				if jobCouldRun(jobAd, synthMachineAd(e), e) {
					any = true
					break
				}
			}
			if any {
				break
			}
		}
		if !any {
			report.UnmatchedJobs++
		}
	}

	return report, nil
}

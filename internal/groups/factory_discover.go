package groups

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/PelicanPlatform/classad/classad"
	htcondor "github.com/bbockelm/golang-htcondor"
)

// LiveEntry is the projection of a glidefactory classad surfaced to
// the UI. Attributes are taken from the standard GlideinWMS factory
// advertisement; verified against gfactory-1.osg-htc.org. Anything
// the UI doesn't have a typed slot for goes in RawAttrs so power
// users can inspect it on the entry-detail panel.
type LiveEntry struct {
	Name         string `json:"name"`          // full Name attribute, e.g. "IceCube_DE_KIT_…@gfactory_instance@Tiger-Prod"
	EntryName    string `json:"entry_name"`    // EntryName, the human-readable entry id
	FactoryName  string `json:"factory_name"`  // FactoryName, the factory daemon publishing this entry
	GlideinName  string `json:"glidein_name"`  // GlideinName, usually "gfactory_instance"
	Site         string `json:"site,omitempty"`
	ResourceName string `json:"resource_name,omitempty"`
	Country      string `json:"country,omitempty"`
	CPUs         int    `json:"cpus,omitempty"`
	MaxMemoryMB  int    `json:"max_memory_mb,omitempty"`
	MaxWalltime  int    `json:"max_walltime_seconds,omitempty"`
	GridType     string `json:"grid_type,omitempty"`
	Gatekeeper   string `json:"gatekeeper,omitempty"`
	SupportedVOs string `json:"supported_vos,omitempty"`
	AuthMethod   string `json:"auth_method,omitempty"`
	TrustDomain  string `json:"trust_domain,omitempty"`
	InDowntime   bool   `json:"in_downtime"`

	// PubKeyID / PubKeyType / PubKeyValue carry the factory's
	// per-instance pubkey used to encrypt glideclient-ad params.
	// PubKeyValue is the wire form (PEM with `\n` escaped as
	// `\\n`); helpers in factory_metadata.go decode it before
	// parsing. Empty when the factory pre-dates the public-key
	// rotation feature (very old daemons) — those entries can't
	// be targeted by GlideClientDispatcher and the cache logs a
	// warning.
	PubKeyID    string `json:"pub_key_id,omitempty"`
	PubKeyType  string `json:"pub_key_type,omitempty"`
	PubKeyValue string `json:"-"` // never surfaced to JSON; consumers should fetch via FactoryMetadataCache

	// RawAttrs holds every other attribute from the source ad so the
	// detail panel can render the long-tail (monitor counters,
	// frontend-specific knobs, version strings, etc.). String-valued
	// only — non-string attributes are printed via Value.String().
	RawAttrs map[string]string `json:"raw_attrs,omitempty"`
}

// DiscoveryResult bundles the entry list with the parameters that
// produced it so the UI can render "queried <host> at <time>" headers
// and tests can pin down which collector got hit.
type DiscoveryResult struct {
	CollectorHost string      `json:"collector_host"`
	QueriedAt     time.Time   `json:"queried_at"`
	Latency       string      `json:"latency"`
	Entries       []LiveEntry `json:"entries"`
	AuthMethods   []string    `json:"auth_methods"`
}

// DiscoverEntries queries `collectorHost` for glidefactory ads. The
// host may be a bare hostname, host:port, or full sinful — we pass
// it through normalizePoolAddress so "gfactory-1.osg-htc.org" alone
// just works.
//
// Returns a DiscoveryResult sorted by EntryName (deterministic order
// for the UI to render and snapshot tests to pin). Errors are returned
// verbatim; the API layer is responsible for shaping them.
func DiscoverEntries(ctx context.Context, collectorHost string) (*DiscoveryResult, error) {
	addr := normalizePoolAddress(collectorHost)
	if addr == "" {
		return nil, fmt.Errorf("DiscoverEntries: empty collector host")
	}
	col := htcondor.NewCollector(addr)

	started := time.Now()
	// Pass "glidefactory" as the adType — the binding routes that
	// through QUERY_GENERIC_ADS with TargetType=glidefactory, which
	// is what the collector matches against for non-standard ad
	// types. "Any" silently returns zero rows.
	ads, err := col.QueryAds(ctx, "glidefactory", "")
	if err != nil {
		return nil, fmt.Errorf("query %s for glidefactory ads: %w", addr, err)
	}
	elapsed := time.Since(started)

	result := &DiscoveryResult{
		CollectorHost: addr,
		QueriedAt:     started.UTC(),
		Latency:       elapsed.Round(time.Millisecond).String(),
		Entries:       make([]LiveEntry, 0, len(ads)),
	}
	authSet := map[string]struct{}{}
	for _, ad := range ads {
		e := projectGlideFactoryAd(ad)
		result.Entries = append(result.Entries, e)
		if e.AuthMethod != "" {
			for _, m := range strings.FieldsFunc(e.AuthMethod, func(r rune) bool {
				return r == ',' || r == ' '
			}) {
				m = strings.TrimSpace(m)
				if m != "" {
					authSet[m] = struct{}{}
				}
			}
		}
	}
	for m := range authSet {
		result.AuthMethods = append(result.AuthMethods, m)
	}
	sort.Strings(result.AuthMethods)
	sort.Slice(result.Entries, func(i, j int) bool {
		return result.Entries[i].EntryName < result.Entries[j].EntryName
	})
	return result, nil
}

// projectGlideFactoryAd pulls the typed fields and stashes the rest
// in RawAttrs. Lookups that fail (or return UNDEFINED) leave the
// typed slot at its zero value — entries from older factory daemons
// can be missing attributes the newer schema added.
func projectGlideFactoryAd(ad *classad.ClassAd) LiveEntry {
	e := LiveEntry{RawAttrs: map[string]string{}}

	e.Name, _ = ad.EvaluateAttrString("Name")
	e.EntryName, _ = ad.EvaluateAttrString("EntryName")
	e.FactoryName, _ = ad.EvaluateAttrString("FactoryName")
	e.GlideinName, _ = ad.EvaluateAttrString("GlideinName")
	e.Site, _ = ad.EvaluateAttrString("GLIDEIN_Site")
	e.ResourceName, _ = ad.EvaluateAttrString("GLIDEIN_ResourceName")
	e.Country, _ = ad.EvaluateAttrString("GLIDEIN_Country")
	e.GridType, _ = ad.EvaluateAttrString("GLIDEIN_GridType")
	e.Gatekeeper, _ = ad.EvaluateAttrString("GLIDEIN_Gatekeeper")
	e.SupportedVOs, _ = ad.EvaluateAttrString("GLIDEIN_Supported_VOs")
	e.AuthMethod, _ = ad.EvaluateAttrString("GLIDEIN_SupportedAuthenticationMethod")
	e.TrustDomain, _ = ad.EvaluateAttrString("GLIDEIN_TrustDomain")
	e.PubKeyID, _ = ad.EvaluateAttrString("PubKeyID")
	e.PubKeyType, _ = ad.EvaluateAttrString("PubKeyType")
	e.PubKeyValue, _ = ad.EvaluateAttrString("PubKeyValue")

	// CPUs / MaxMem advertise as strings in the wild (e.g. "1" or
	// "auto"), so we try int first and tolerate failure.
	if v, ok := ad.EvaluateAttrInt("GLIDEIN_CPUS"); ok {
		e.CPUs = int(v)
	} else if s, ok := ad.EvaluateAttrString("GLIDEIN_CPUS"); ok {
		if n, err := parseInt(s); err == nil {
			e.CPUs = n
		}
	}
	if v, ok := ad.EvaluateAttrInt("GLIDEIN_MaxMemMBs"); ok {
		e.MaxMemoryMB = int(v)
	}
	if v, ok := ad.EvaluateAttrInt("GLIDEIN_Max_Walltime"); ok {
		e.MaxWalltime = int(v)
	}
	if v, ok := ad.EvaluateAttrBool("GLIDEIN_In_Downtime"); ok {
		e.InDowntime = v
	}

	// Long tail. Skip the typed attributes (already extracted) and
	// the obvious noise. RawAttrs values are strings to keep JSON
	// flat for the UI.
	skip := map[string]bool{
		"Name": true, "EntryName": true, "FactoryName": true, "GlideinName": true,
		"GLIDEIN_Site": true, "GLIDEIN_ResourceName": true, "GLIDEIN_Country": true,
		"GLIDEIN_CPUS": true, "GLIDEIN_MaxMemMBs": true, "GLIDEIN_Max_Walltime": true,
		"GLIDEIN_GridType": true, "GLIDEIN_Gatekeeper": true,
		"GLIDEIN_Supported_VOs": true, "GLIDEIN_SupportedAuthenticationMethod": true,
		"GLIDEIN_TrustDomain": true, "GLIDEIN_In_Downtime": true,
		"PubKeyID": true, "PubKeyType": true, "PubKeyValue": true,
		"MyType": true, "TargetType": true, "CurrentTime": true, "DaemonStartTime": true,
	}
	for _, name := range ad.GetAttributes() {
		if skip[name] {
			continue
		}
		expr, ok := ad.Lookup(name)
		if !ok {
			continue
		}
		v := expr.String()
		// Trim the surrounding quotes classad string literals carry.
		if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
			v = v[1 : len(v)-1]
		}
		e.RawAttrs[name] = v
	}
	return e
}

func parseInt(s string) (int, error) {
	s = strings.TrimSpace(s)
	n := 0
	if s == "" {
		return 0, fmt.Errorf("empty")
	}
	neg := false
	i := 0
	if s[0] == '-' {
		neg = true
		i = 1
	}
	for ; i < len(s); i++ {
		c := s[i]
		if c < '0' || c > '9' {
			return 0, fmt.Errorf("not int: %q", s)
		}
		n = n*10 + int(c-'0')
	}
	if neg {
		n = -n
	}
	return n, nil
}

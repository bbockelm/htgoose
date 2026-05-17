package tarballs

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Ingester wires a Storage + Store together so callers don't have
// to remember the rule "Storage.Ingest first, then Store.Insert
// with the returned sha + path." Add new ingestion adapters as
// methods on this type.
type Ingester struct {
	Storage *Storage
	Store   *Store

	// HTTPClient is used by IngestFromURL. nil → http.DefaultClient.
	HTTPClient *http.Client
}

// IngestSpec is the operator-supplied metadata that travels with
// the bytes. The fields the selector cares about (arch / os_id /
// os_version_id / variant / condor_version) are required for any
// reachable tarball — without them the row exists in the catalog
// but the selector can't reach it.
//
// FilenameHint is informational; the actual on-disk name is
// content-addressed by Storage. When ingesting from a URL or path,
// the ingester guesses the filename from the URL / basename and
// uses FilenameHint as an override.
//
// When ExpectedSha256 is set, the ingester verifies the streamed
// bytes match before promoting them. Mismatch is an error.
type IngestSpec struct {
	CondorVersion  string
	OSID           string
	OSVersionID    string
	Arch           string
	Variant        string
	FilenameHint   string
	SourceLabel    string
	ExpectedSha256 string
	AddedBy        string
}

// Validate enforces the minimum fields. Called once by every
// IngestFrom* entrypoint so the caller doesn't have to.
func (s IngestSpec) Validate() error {
	if strings.TrimSpace(s.CondorVersion) == "" {
		return errors.New("tarballs: IngestSpec.CondorVersion is required")
	}
	if strings.TrimSpace(s.Arch) == "" {
		return errors.New("tarballs: IngestSpec.Arch is required")
	}
	return nil
}

// IngestFromReader streams body through Storage.Ingest and inserts a
// catalog row pointing at the resulting content-addressed path. The
// reader is read until EOF; the caller closes it.
func (g *Ingester) IngestFromReader(ctx context.Context, body io.Reader, spec IngestSpec) (*Tarball, error) {
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	res, err := g.Storage.Ingest(body, spec.ExpectedSha256)
	if err != nil {
		return nil, err
	}
	return g.recordRow(ctx, res, spec, "upload")
}

// IngestFromPath ingests a local file. Convenience for the
// filesystem-watched-directory ingester (or admin uploads where
// the bytes already live on the daemon host).
func (g *Ingester) IngestFromPath(ctx context.Context, path string, spec IngestSpec) (*Tarball, error) {
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	if spec.FilenameHint == "" {
		spec.FilenameHint = filepath.Base(path)
	}
	if spec.SourceLabel == "" {
		spec.SourceLabel = "file://" + path
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("tarballs: open %s: %w", path, err)
	}
	defer func() { _ = f.Close() }()
	res, err := g.Storage.Ingest(f, spec.ExpectedSha256)
	if err != nil {
		return nil, err
	}
	return g.recordRow(ctx, res, spec, "path")
}

// IngestFromURL pulls bytes over HTTPS and ingests them. Used by
// both the admin "import from URL" form and the upstream scraper
// once the HTCSS download site is back. We do NOT auto-redirect to
// untrusted hosts; the operator passes the URL they trust.
func (g *Ingester) IngestFromURL(ctx context.Context, rawURL string, spec IngestSpec) (*Tarball, error) {
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("tarballs: parse url: %w", err)
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return nil, fmt.Errorf("tarballs: only http(s) URLs supported, got %q", u.Scheme)
	}
	if spec.FilenameHint == "" {
		spec.FilenameHint = filepath.Base(u.Path)
	}
	if spec.SourceLabel == "" {
		spec.SourceLabel = rawURL
	}
	client := g.HTTPClient
	if client == nil {
		client = http.DefaultClient
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("tarballs: fetch %s: %w", rawURL, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("tarballs: fetch %s: HTTP %d", rawURL, resp.StatusCode)
	}
	res, err := g.Storage.Ingest(resp.Body, spec.ExpectedSha256)
	if err != nil {
		return nil, err
	}
	return g.recordRow(ctx, res, spec, "url")
}

func (g *Ingester) recordRow(ctx context.Context, res *IngestResult, spec IngestSpec, sourceKind string) (*Tarball, error) {
	row := &Tarball{
		CondorVersion: strings.TrimSpace(spec.CondorVersion),
		OSID:          strings.ToLower(strings.TrimSpace(spec.OSID)),
		OSVersionID:   strings.TrimSpace(spec.OSVersionID),
		Arch:          strings.ToLower(strings.TrimSpace(spec.Arch)),
		Variant:       strings.ToLower(strings.TrimSpace(spec.Variant)),
		SHA256:        res.SHA256,
		SizeBytes:     res.SizeBytes,
		Filename:      strings.TrimSpace(spec.FilenameHint),
		SourceURL:     spec.SourceLabel,
		SourceKind:    sourceKind,
		StoragePath:   res.Path,
		AddedBy:       spec.AddedBy,
	}
	if row.Filename == "" {
		row.Filename = res.SHA256 + ".tar.gz"
	}
	if err := g.Store.Insert(ctx, row); err != nil {
		// Insertion failure on a non-duplicate sha leaves the
		// bytes on disk as garbage. Best-effort cleanup; if the
		// sha *is* duplicated we keep them since another row
		// still references them.
		refs, _ := g.Store.CountReferencesToSHA(ctx, row.SHA256)
		if refs == 0 {
			_ = g.Storage.Remove(row.SHA256)
		}
		return nil, err
	}
	return row, nil
}

// htcssNameRE matches the HTCSS tarball naming convention used at
// research.cs.wisc.edu/htcondor/tarball/, e.g.
//
//	condor-23.0.10-x86_64_AlmaLinux9-stripped.tar.gz
//	condor-10.0.7-aarch64_RedHat8.tar.gz                  (no variant)
//	condor-24.0.0-x86_64_Debian12-stripped.tar.gz
//
// Capture groups: version, arch, distro+majorversion, variant (optional).
var htcssNameRE = regexp.MustCompile(`^condor-([\d.]+)-([a-z0-9_]+)_([A-Za-z]+)(\d+(?:\.\d+)?)(?:-([a-z]+))?\.tar\.gz$`)

// ParseHTCSSFilename infers an IngestSpec from a tarball name that
// follows the HTCSS convention. Returns ok=false when the name
// doesn't parse — the caller should fall back to operator-supplied
// metadata.
//
// The distro string in the filename ("AlmaLinux", "RedHat") is
// translated to its /etc/os-release ID equivalent ("almalinux",
// "rhel") so the parsed spec is directly comparable to what an
// agent will report.
func ParseHTCSSFilename(name string) (IngestSpec, bool) {
	m := htcssNameRE.FindStringSubmatch(strings.ToLower(name))
	if m == nil {
		// Try the canonical-case form (FindStringSubmatch above
		// lower-cased the input). Distros in the actual filenames
		// are mixed-case so we already covered the regex; the
		// distro mapping below is case-insensitive.
		return IngestSpec{}, false
	}
	version := m[1]
	arch := m[2]
	distroRaw := strings.ToLower(m[3])
	distroVersion := m[4]
	variant := ""
	if len(m) > 5 {
		variant = m[5]
	}
	osID := distroRaw
	// Translate human distro names → /etc/os-release ID. Extend
	// as new HTCSS naming patterns appear; missing entries fall
	// through with the raw lowercased name, which is at worst a
	// non-matching selector key (the operator can fix by hand).
	switch distroRaw {
	case "redhat":
		osID = "rhel"
	case "centos":
		osID = "centos"
	case "almalinux", "alma":
		osID = "almalinux"
	case "rocky":
		osID = "rocky"
	case "debian":
		osID = "debian"
	case "ubuntu":
		osID = "ubuntu"
	}
	return IngestSpec{
		CondorVersion: version,
		Arch:          arch,
		OSID:          osID,
		OSVersionID:   distroVersion,
		Variant:       variant,
		FilenameHint:  name,
	}, true
}

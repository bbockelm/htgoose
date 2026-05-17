package archive_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/bbockelm/htgoose/internal/factory/archive"
)

// uploadTarGz packs a tiny tar.gz with one file and uploads it
// through the API. Returns the resulting Archive.
func uploadTarGz(t *testing.T, url string, meta archive.Metadata,
	filename, content string,
) *archive.Archive {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	_ = tw.WriteHeader(&tar.Header{
		Name: filename,
		Mode: 0o644,
		Size: int64(len(content)),
	})
	_, _ = tw.Write([]byte(content))
	_ = tw.Close()
	_ = gz.Close()
	return upload(t, url, meta, buf.Bytes())
}

func TestSearch_FindsMatchingLines(t *testing.T) {
	url, _, _ := newTestAPI(t)
	uploadTarGz(t, url, archive.Metadata{
		GroupID: "g", EntryID: "e1", ResourceName: "p1",
	}, "1.0.log",
		"first line\n"+
			"hello world\n"+
			"third line\n")
	uploadTarGz(t, url, archive.Metadata{
		GroupID: "g", EntryID: "e2", ResourceName: "p2",
	}, "1.0.log",
		"nothing to see here\n")

	resp, err := http.Get(url + "/glidein-logs/search?group_id=g&q=hello")
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		got, _ := io.ReadAll(resp.Body)
		t.Fatalf("status=%d body=%s", resp.StatusCode, got)
	}
	var res archive.SearchResult
	_ = json.NewDecoder(resp.Body).Decode(&res)
	if len(res.Hits) != 1 {
		t.Fatalf("hits=%d; want 1 (%+v)", len(res.Hits), res.Hits)
	}
	h := res.Hits[0]
	if h.LineNumber != 2 || !strings.Contains(h.Line, "hello world") {
		t.Errorf("hit lookup wrong: %+v", h)
	}
	if res.ArchivesMatching != 1 || res.ArchivesScanned != 2 {
		t.Errorf("counters: scanned=%d matching=%d (want 2/1)",
			res.ArchivesScanned, res.ArchivesMatching)
	}
}

func TestSearch_RequiresQuery(t *testing.T) {
	url, _, _ := newTestAPI(t)
	resp, _ := http.Get(url + "/glidein-logs/search?group_id=g")
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status=%d; want 400", resp.StatusCode)
	}
}

func TestSearch_CaseInsensitive(t *testing.T) {
	url, _, _ := newTestAPI(t)
	uploadTarGz(t, url, archive.Metadata{
		GroupID: "g", EntryID: "e", ResourceName: "p",
	}, "1.0.log", "MixedCaseQuery\n")

	resp, _ := http.Get(url + "/glidein-logs/search?group_id=g&q=mixedcase&ci=1")
	defer func() { _ = resp.Body.Close() }()
	var res archive.SearchResult
	_ = json.NewDecoder(resp.Body).Decode(&res)
	if len(res.Hits) != 1 {
		t.Errorf("ci=1 should find lowercase query against mixed-case text; got %d hits", len(res.Hits))
	}
}

func TestBundle_StreamsTar(t *testing.T) {
	url, _, _ := newTestAPI(t)
	a := uploadTarGz(t, url, archive.Metadata{
		GroupID: "g", EntryID: "e", ResourceName: "glideinA",
	}, "1.0.log", "data-A\n")
	b := uploadTarGz(t, url, archive.Metadata{
		GroupID: "g", EntryID: "e", ResourceName: "glideinB",
	}, "1.0.log", "data-B\n")

	resp, err := http.Get(url + "/glidein-logs/bundle?group_id=g")
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/x-tar" {
		t.Errorf("Content-Type=%q; want application/x-tar", ct)
	}
	if cd := resp.Header.Get("Content-Disposition"); !strings.Contains(cd, "group-g") {
		t.Errorf("Content-Disposition missing scope: %q", cd)
	}

	// Walk the outer tar and count entries.
	tr := tar.NewReader(resp.Body)
	var seen []string
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("tar.Next: %v", err)
		}
		seen = append(seen, hdr.Name)
		// Each inner entry must itself be a valid gzipped tar
		// containing 1.0.log.
		gz, gErr := gzip.NewReader(tr)
		if gErr != nil {
			t.Errorf("inner gzip for %s: %v", hdr.Name, gErr)
			continue
		}
		innerTar := tar.NewReader(gz)
		innerSeen := 0
		for {
			ihdr, ierr := innerTar.Next()
			if ierr == io.EOF {
				break
			}
			if ierr != nil {
				t.Errorf("inner tar for %s: %v", hdr.Name, ierr)
				break
			}
			if ihdr.Name != "1.0.log" {
				t.Errorf("inner file name=%q; want 1.0.log", ihdr.Name)
			}
			innerSeen++
		}
		_ = gz.Close()
		if innerSeen != 1 {
			t.Errorf("inner tar for %s had %d entries; want 1", hdr.Name, innerSeen)
		}
	}
	if len(seen) != 2 {
		t.Errorf("bundle entries=%d; want 2 (got %v); a=%s b=%s",
			len(seen), seen, a.ID, b.ID)
	}
}

func TestBundle_RequiresScope(t *testing.T) {
	url, _, _ := newTestAPI(t)
	resp, _ := http.Get(url + "/glidein-logs/bundle")
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status=%d; want 400", resp.StatusCode)
	}
}

func TestBundle_IDsList(t *testing.T) {
	url, _, _ := newTestAPI(t)
	a := uploadTarGz(t, url, archive.Metadata{ResourceName: "a"},
		"a.log", "alpha\n")
	b := uploadTarGz(t, url, archive.Metadata{ResourceName: "b"},
		"b.log", "beta\n")
	// Also upload one we don't want to see.
	uploadTarGz(t, url, archive.Metadata{ResourceName: "c"},
		"c.log", "ignore\n")

	resp, err := http.Get(url + "/glidein-logs/bundle?ids=" + a.ID + "," + b.ID)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d", resp.StatusCode)
	}
	tr := tar.NewReader(resp.Body)
	n := 0
	for {
		_, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		// Skip body — we just count.
		_, _ = io.Copy(io.Discard, tr)
		n++
	}
	if n != 2 {
		t.Errorf("bundle entries=%d; want 2 (filtered to two ids)", n)
	}
}

func TestSearch_DirectCall_AcrossArchives(t *testing.T) {
	svc, _ := newTestService(t)
	ctx := context.Background()

	// Two archives, only one with the needle.
	mkBlob := func(line string) []byte {
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gz)
		_ = tw.WriteHeader(&tar.Header{Name: "log",
			Mode: 0o644, Size: int64(len(line))})
		_, _ = tw.Write([]byte(line))
		_ = tw.Close()
		_ = gz.Close()
		return buf.Bytes()
	}
	a, _ := svc.Store(ctx, archive.Metadata{ResourceName: "match"},
		bytes.NewReader(mkBlob("foo bar\nNEEDLE\nbaz\n")))
	b, _ := svc.Store(ctx, archive.Metadata{ResourceName: "miss"},
		bytes.NewReader(mkBlob("nothing\n")))

	res, err := svc.SearchAcrossArchives(ctx,
		[]string{a.ID, b.ID}, "NEEDLE", false)
	if err != nil {
		t.Fatalf("SearchAcrossArchives: %v", err)
	}
	if len(res.Hits) != 1 || res.Hits[0].ArchiveID != a.ID {
		t.Errorf("expected 1 hit on archive a; got %+v", res)
	}
}

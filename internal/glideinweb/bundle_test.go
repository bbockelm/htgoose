package glideinweb_test

import (
	"crypto/sha1"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bbockelm/htgoose/internal/glideinweb"
)

// TestNewMinimal_ValidatesLikeGlideinStartup replays the exact
// validation chain glidein_startup.sh:1958-2030 runs:
//
//  1. The signature file's contents hash to DescriptSign (the value
//     we'd put in WebDescriptSign / the glidein's -clientsign arg).
//  2. The signature file contains a sha1sum line for the descript
//     file that matches the descript's actual hash.
//  3. The descript contains "^signature " pointing at the signature
//     file's filename.
//  4. The descript contains "^preentry_file_list ", "^file_list ",
//     "^aftergroup_file_list " — each pointing at a file that exists
//     and whose hash matches the signature file.
//
// This is the smoke test for "did we produce a real bundle the
// glidein would accept?" — if it breaks, glidein_startup.sh will exit
// with one of those grep+sha1sum failures.
func TestNewMinimal_ValidatesLikeGlideinStartup(t *testing.T) {
	b := glideinweb.NewMinimal("abcDEF")

	descript, ok := b.Files[b.DescriptName()]
	if !ok {
		t.Fatalf("bundle missing %s", b.DescriptName())
	}
	signature, ok := b.Files[b.SignatureName()]
	if !ok {
		t.Fatalf("bundle missing %s", b.SignatureName())
	}

	// 1. DescriptSign matches sha1 of the signature file.
	sigHash := sha1.Sum(signature)
	if got, want := b.DescriptSign(), hex.EncodeToString(sigHash[:]); got != want {
		t.Errorf("DescriptSign=%s want sha1(signature)=%s", got, want)
	}

	// 2. signature file has a line per signed file with the right
	// hash. Parse "sha1sum -c"-style lines.
	sigLines := map[string]string{}
	for _, line := range strings.Split(string(signature), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// "<40-hex>  <filename>" — exactly 2 spaces between.
		idx := strings.Index(line, "  ")
		if idx != 40 {
			t.Errorf("signature line not in `<sha1>  <filename>` form: %q (idx=%d)", line, idx)
			continue
		}
		sigLines[line[idx+2:]] = line[:idx]
	}
	for _, fn := range []string{
		b.DescriptName(),
		"preentry_file_list." + b.ID + ".lst",
		"aftergroup_preentry_file_list." + b.ID + ".lst",
		"file_list." + b.ID + ".lst",
		"aftergroup_file_list." + b.ID + ".lst",
	} {
		body, present := b.Files[fn]
		if !present {
			t.Errorf("bundle missing signed file %s", fn)
			continue
		}
		actual := sha1.Sum(body)
		want, ok := sigLines[fn]
		if !ok {
			t.Errorf("signature file missing line for %s", fn)
			continue
		}
		if got := hex.EncodeToString(actual[:]); got != want {
			t.Errorf("signature for %s: file sha1=%s, signature line says %s", fn, got, want)
		}
	}

	// 3. Description must reference the signature file (this is what
	// glidein_startup.sh greps for at line 1984). The grep pattern
	// is `^signature ` — literal space after the key, NOT tab — so
	// "key\tvalue" silently fails. The full separator is " \t".
	descriptStr := string(descript)
	for _, key := range []string{"signature", "preentry_file_list", "aftergroup_preentry_file_list", "file_list", "aftergroup_file_list"} {
		if !strings.Contains(descriptStr, "\n"+key+" \t") {
			t.Errorf("description missing required key %q with space+tab separator (descript=%q)", key, descriptStr)
		}
	}
	if !strings.Contains(descriptStr, "signature \t"+b.SignatureName()+"\n") {
		t.Errorf("description does not point at %s", b.SignatureName())
	}
}

// TestNewMinimal_WriteToAndShellVerify writes the bundle to a tmpdir
// and runs the exact `sha1sum -c` command glidein_startup.sh runs.
// If the system's sha1sum disagrees with us, the glidein will reject
// the bundle. Skips when sha1sum isn't on PATH (e.g. minimal CI).
func TestNewMinimal_WriteToAndShellVerify(t *testing.T) {
	if _, err := exec.LookPath("sha1sum"); err != nil {
		t.Skip("sha1sum not on PATH")
	}
	dir := t.TempDir()
	b := glideinweb.NewMinimal("test01")
	if err := b.WriteTo(dir); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	// `sha1sum -c signature.<id>.sha1` from inside the bundle dir.
	// glidein_startup.sh's check_file_signature greps for a single
	// filename line and runs sha1sum -c on just that line, but the
	// full-file check verifies every signed file at once.
	cmd := exec.Command("sha1sum", "-c", b.SignatureName())
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("sha1sum -c rejected bundle: %v\noutput:\n%s", err, out)
	}
	if !strings.Contains(string(out), ": OK") {
		t.Fatalf("sha1sum -c output unexpected:\n%s", out)
	}

	// Also exercise the "bootstrap" check: the glidein does this
	// before trusting signature.sha1.
	bootstrap := b.DescriptSign() + "  " + b.SignatureName() + "\n"
	bootstrapFile := filepath.Join(dir, "bootstrap.sha1")
	if err := os.WriteFile(bootstrapFile, []byte(bootstrap), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd = exec.Command("sha1sum", "-c", "bootstrap.sha1")
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("bootstrap signature check failed: %v\noutput:\n%s", err, out)
	}
}

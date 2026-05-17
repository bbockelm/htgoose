// Package glideinweb produces and serves the HTTP-fetched stage area
// that a glideinwms-protocol glidein (glidein_startup.sh) downloads
// from the frontend's web server.
//
// A "bundle" is one self-consistent, immutable set of files served at
// one URL prefix. Every filename has the bundle's 6-char id embedded
// just before the extension (mirroring glideinwms's TIMESTR — see
// `creation/lib/cWConsts.insert_timestr`). That id is what makes
// bundles cache-bustable and lets multiple generations coexist: a
// glidein that started downloading from id=A1b2c3 can always finish
// against that id even after we publish a newer one.
//
// What glidein_startup.sh actually expects (verified against
// `creation/web_base/glidein_startup.sh:1958-2095`):
//
//  1. Fetch description.<id>.cfg from <client_repository_url>.
//  2. Grep "^signature " — extract the signature filename.
//  3. Fetch signature.<id>.sha1.
//  4. Verify it: `echo "<expected-hash>  signature.<id>.sha1" |
//     sha1sum -c`. The expected hash is the value the factory put in
//     the glidein's -clientsign CLI arg, which the frontend put in the
//     glideclient ad's WebDescriptSign attribute. So WebDescriptSign
//     is the sha1 of the *signature file's contents*, NOT of the
//     description.
//  5. Re-check description.<id>.cfg against signature.<id>.sha1.
//  6. Iterate over preentry_file_list, file_list (and several
//     aftergroup_* variants — those are optional). Each list is
//     fetched and its filename signed.
//
// Missing any of preentry_file_list / file_list (for the "client"
// half) or their group equivalents (for "client_group") makes the
// glidein exit with "No 'X' in description file." Empty lists are OK —
// the script's fetch loop just sees zero non-comment entries.
//
// Hence NewMinimal returns a bundle with three list files
// (preentry_file_list, file_list, aftergroup_file_list — all empty
// content) plus the description and signature. That's the smallest
// shape glidein_startup.sh will accept.
package glideinweb

import (
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Bundle is one immutable, hash-signed stage published at a single
// URL prefix. Files is keyed by the on-disk / on-URL filename (e.g.
// "description.A1b2c3.cfg"); contents are the literal bytes that
// will be served and signed.
type Bundle struct {
	ID    string
	Files map[string][]byte
}

// NewMinimal builds the smallest bundle that satisfies
// glidein_startup.sh's validation loop. id is the 6-char timestr-
// style identifier embedded in every filename; callers can use
// NewTimeID() or supply their own.
//
// The bundle contains:
//
//	description.<id>.cfg
//	signature.<id>.sha1
//	preentry_file_list.<id>.lst             (empty: header only)
//	aftergroup_preentry_file_list.<id>.lst  (empty: header only)
//	file_list.<id>.lst                      (empty: header only)
//	aftergroup_file_list.<id>.lst           (empty: header only)
//
// Why all four list files: glidein_startup.sh iterates the file
// types "client preentry_file_list", "client aftergroup_preentry_file_list",
// "client file_list", "client aftergroup_file_list" (see
// `creation/web_base/glidein_startup.sh:2063`). Each list it can't
// `grep "^<list_id> "` out of the description triggers
// `glidein_exit 1`. The `aftergroup_*` lists are optional ONLY when
// client_repository_group_url is empty; once -clientwebgroup is set
// (which it must be, since the factory always emits one), they're
// required.
//
// A single bundle covers both the "client" (main frontend) and
// "client_group" (frontend group) halves — the group only iterates
// preentry_file_list and file_list, but carrying the extras costs
// nothing and lets one shape serve both URL prefixes.
func NewMinimal(id string) *Bundle {
	if id == "" {
		id = "default"
	}
	b := &Bundle{ID: id, Files: map[string][]byte{}}

	preentryListName := "preentry_file_list." + id + ".lst"
	aftergroupPreentryListName := "aftergroup_preentry_file_list." + id + ".lst"
	fileListName := "file_list." + id + ".lst"
	aftergroupListName := "aftergroup_file_list." + id + ".lst"
	signatureName := "signature." + id + ".sha1"
	descriptName := "description." + id + ".cfg"

	emptyList := func(name string) []byte {
		return []byte("# File: " + name + "\n#\n# Outfile\tInFile\tCache/exec\tPeriod\tPrefix\tCondition\tConfigOut\n")
	}
	b.Files[preentryListName] = emptyList(preentryListName)
	b.Files[aftergroupPreentryListName] = emptyList(aftergroupPreentryListName)
	b.Files[fileListName] = emptyList(fileListName)
	b.Files[aftergroupListName] = emptyList(aftergroupListName)

	// description.cfg lines are formatted "<key> \t<value>" —
	// SPACE then TAB then value, matching glideinwms's own
	// cWDictFile.ReprDictFile output. glidein_startup.sh does
	// `grep "^signature " <descript>` (with a literal space) to
	// locate the signature line, then `cut -s -f 2-` (tab-delim) to
	// extract the value, so both separators are load-bearing —
	// "key\tvalue" silently fails the grep with "No signature in
	// description file."
	descript := "# File: " + descriptName + "\n#\n" +
		"signature \t" + signatureName + "\n" +
		"preentry_file_list \t" + preentryListName + "\n" +
		"aftergroup_preentry_file_list \t" + aftergroupPreentryListName + "\n" +
		"file_list \t" + fileListName + "\n" +
		"aftergroup_file_list \t" + aftergroupListName + "\n"
	b.Files[descriptName] = []byte(descript)

	// signature.sha1 is GNU sha1sum format: "<40-hex>  <filename>"
	// (two spaces). The glidein runs `sha1sum -c` on lines extracted
	// from this file, so byte-exact format matters.
	signed := []string{descriptName, preentryListName, aftergroupPreentryListName, fileListName, aftergroupListName}
	sort.Strings(signed)
	var sigBody strings.Builder
	sigBody.WriteString("# File: " + signatureName + "\n#\n")
	for _, fn := range signed {
		sum := sha1.Sum(b.Files[fn])
		sigBody.WriteString(hex.EncodeToString(sum[:]))
		sigBody.WriteString("  ")
		sigBody.WriteString(fn)
		sigBody.WriteString("\n")
	}
	b.Files[signatureName] = []byte(sigBody.String())

	return b
}

// DescriptName returns the on-URL filename of the description file —
// the value the caller should put in the glideclient ad's
// WebDescriptFile (or WebGroupDescriptFile) attribute.
func (b *Bundle) DescriptName() string {
	return "description." + b.ID + ".cfg"
}

// SignatureName returns the on-URL filename of the signature file.
func (b *Bundle) SignatureName() string {
	return "signature." + b.ID + ".sha1"
}

// DescriptSign returns the sha1 (hex) of the *signature file's
// contents*. This is the value the caller should put in the
// glideclient ad's WebDescriptSign (or WebGroupDescriptSign)
// attribute — NOT the sha1 of the description.cfg itself. The glidein
// uses this hash to bootstrap trust in the signature file before
// using it to verify everything else.
func (b *Bundle) DescriptSign() string {
	sig, ok := b.Files[b.SignatureName()]
	if !ok {
		return ""
	}
	sum := sha1.Sum(sig)
	return hex.EncodeToString(sum[:])
}

// WriteTo writes every file in the bundle to dir, creating the
// directory if needed. Existing files are overwritten.
func (b *Bundle) WriteTo(dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("glideinweb: mkdir %s: %w", dir, err)
	}
	for name, body := range b.Files {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, body, 0o644); err != nil {
			return fmt.Errorf("glideinweb: write %s: %w", path, err)
		}
	}
	return nil
}

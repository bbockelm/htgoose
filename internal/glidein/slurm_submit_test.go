package glidein_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bbockelm/htgoose/internal/glidein"
)

func TestBuildSLURMSubmit_HappyPath(t *testing.T) {
	wd := t.TempDir()
	agent := filepath.Join(wd, "htgoose-remote-agent")
	if err := os.WriteFile(agent, []byte("#!fake\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	art, err := glidein.BuildSLURMSubmit(glidein.SLURMSubmitOptions{
		Shape: glidein.ShapeJSON{
			CollectorHost: "cm.example.org:9618",
			Site:          "TestSite",
			ResourceName:  "test-glidein-1",
			NumCPUs:       4,
			MemoryMB:      8192,
		},
		AgentBinaryPath:     agent,
		Token:               "header.payload.signature",
		CondorTarball:       "https://htgoose.example.org/dl/condor",
		CondorTarballSha256: "abc123",
		WorkingDir:          filepath.Join(wd, "staging"),
		JobName:             "glidein-test",
		Partition:           "debug",
		Account:             "htgoose",
		WCKey:               "agent-token-42",
		CPUsPerTask:         4,
		MemoryMB:            8192,
		WalltimeSeconds:     3600,
		Comment:             "htgoose-glidein",
	})
	if err != nil {
		t.Fatalf("BuildSLURMSubmit: %v", err)
	}

	script, err := os.ReadFile(art.SBatchScript)
	if err != nil {
		t.Fatalf("read script: %v", err)
	}
	got := string(script)

	for _, want := range []string{
		"#!/bin/sh",
		"#SBATCH --job-name=glidein-test",
		"#SBATCH --wckey=agent-token-42",
		"#SBATCH --partition=debug",
		"#SBATCH --account=htgoose",
		"#SBATCH --cpus-per-task=4",
		"#SBATCH --mem=8192M",
		"#SBATCH --time=01:00:00",
		"#SBATCH --comment=htgoose-glidein",
		"exec '" + agent + "' glidein --config=shape.json",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("script missing %q\n--- got ---\n%s", want, got)
		}
	}

	// Shape carries the URL through verbatim, with the SHA bound.
	var sh glidein.ShapeJSON
	body, _ := os.ReadFile(art.ShapeFile)
	if err := json.Unmarshal(body, &sh); err != nil {
		t.Fatalf("parse shape: %v", err)
	}
	if sh.CondorTarball != "https://htgoose.example.org/dl/condor" {
		t.Errorf("shape.CondorTarball = %q", sh.CondorTarball)
	}
	if sh.CondorTarballSha256 != "abc123" {
		t.Errorf("shape.CondorTarballSha256 = %q", sh.CondorTarballSha256)
	}
	if sh.Token != "" {
		t.Errorf("shape.Token should be empty (shipped via file); got %q", sh.Token)
	}
	if sh.TokenFile != "token" {
		t.Errorf("shape.TokenFile = %q; want 'token'", sh.TokenFile)
	}

	// Token file exists with mode 0600.
	st, err := os.Stat(art.TokenFile)
	if err != nil {
		t.Fatalf("stat token: %v", err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Errorf("token mode = %o; want 0600", st.Mode().Perm())
	}
}

func TestBuildSLURMSubmit_RequiresWorkingDir(t *testing.T) {
	_, err := glidein.BuildSLURMSubmit(glidein.SLURMSubmitOptions{
		AgentBinaryPath: "/bin/true",
		Token:           "tok",
		CondorTarball:   "https://x",
	})
	if err == nil {
		t.Errorf("expected error for missing WorkingDir")
	}
}

func TestBuildSLURMSubmit_RequiresTarball(t *testing.T) {
	wd := t.TempDir()
	_, err := glidein.BuildSLURMSubmit(glidein.SLURMSubmitOptions{
		Shape:           glidein.ShapeJSON{},
		AgentBinaryPath: "/bin/true",
		Token:           "tok",
		WorkingDir:      wd,
	})
	if err == nil {
		t.Errorf("expected error for missing CondorTarball")
	}
}

func TestBuildSLURMSubmit_ExtraSBatch(t *testing.T) {
	wd := t.TempDir()
	art, err := glidein.BuildSLURMSubmit(glidein.SLURMSubmitOptions{
		AgentBinaryPath: "/bin/true",
		Token:           "tok",
		CondorTarball:   "https://x",
		WorkingDir:      wd,
		ExtraSBatch: []string{
			"--qos=normal",
			"#SBATCH --constraint=haswell", // already prefixed
			"",                              // ignored
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	script, _ := os.ReadFile(art.SBatchScript)
	got := string(script)
	if !strings.Contains(got, "#SBATCH --qos=normal") {
		t.Errorf("ExtraSBatch line not prefixed: %s", got)
	}
	if !strings.Contains(got, "#SBATCH --constraint=haswell") {
		t.Errorf("prefixed ExtraSBatch line missing: %s", got)
	}
}

func TestBuildSLURMSubmit_PathWithSpacesIsQuoted(t *testing.T) {
	wd := filepath.Join(t.TempDir(), "dir with spaces")
	if err := os.MkdirAll(wd, 0o700); err != nil {
		t.Fatal(err)
	}
	agent := filepath.Join(wd, "agent bin")
	if err := os.WriteFile(agent, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	art, err := glidein.BuildSLURMSubmit(glidein.SLURMSubmitOptions{
		AgentBinaryPath: agent,
		Token:           "tok",
		CondorTarball:   "https://x",
		WorkingDir:      wd,
	})
	if err != nil {
		t.Fatal(err)
	}
	script, _ := os.ReadFile(art.SBatchScript)
	got := string(script)
	// We require the script to single-quote the path; the path
	// itself appears inside the quotes.
	wantExec := "exec '" + agent + "' glidein --config=shape.json"
	if !strings.Contains(got, wantExec) {
		t.Errorf("path with spaces not properly quoted; want %q in:\n%s",
			wantExec, got)
	}
}

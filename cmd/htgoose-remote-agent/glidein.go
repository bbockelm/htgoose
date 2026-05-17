package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/bbockelm/htgoose/internal/glidein"
)

// runGlidein is the entry point for `htgoose-remote-agent glidein`.
// Options come from a small flag set + the standard pyglidein env
// vars (CONDOR_HOST, TOKEN, NUM_CPUS, MEMORY, GLIDEIN_Site, …) — see
// internal/glidein.FromEnv. CLI flags override env when both are set.
func runGlidein(args []string) int {
	fs := flag.NewFlagSet("htgoose-remote-agent glidein", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	// --config wins over env when set; CLI flags below win over --config.
	// Three transport mechanisms layered together so each batch
	// system can pick whichever it can plumb in: shared-fs path
	// (--config), HTCondor transfer_input_files (config.json in
	// $_CONDOR_SCRATCH_DIR + --config=$_CONDOR_SCRATCH_DIR/config.json),
	// SLURM job env (CONDOR_HOST / TOKEN / NUM_CPUS / …), or argv.
	configPath := fs.String("config", "",
		"Path to a JSON shape config (see internal/glidein.ShapeJSON). "+
			"Merged on top of env vars; flags below override both.")

	collector := fs.String("collector", "", "CONDOR_HOST collector address; overrides $CONDOR_HOST")
	tokenFile := fs.String("token-file", "", "Path to IDTOKEN file; overrides $TOKEN_FILE")
	site := fs.String("site", "", "GLIDEIN_Site label; overrides $GLIDEIN_Site")
	resource := fs.String("resource-name", "", "GLIDEIN_ResourceName label; overrides $GLIDEIN_ResourceName")
	cpus := fs.Int("cpus", 0, "NUM_CPUS; overrides $NUM_CPUS")
	memoryMB := fs.Int("memory-mb", 0, "MEMORY (MB); overrides $MEMORY")
	gpus := fs.Int("gpus", 0, "NUM_GPUS; overrides $NUM_GPUS")
	acceptHours := fs.Int("accept-for-hours", 0, "ACCEPT_JOBS_FOR_HOURS; overrides $ACCEPT_JOBS_FOR_HOURS")
	idleMinutes := fs.Int("idle-minutes", 0, "STARTD_NOCLAIM_SHUTDOWN minutes; overrides $ACCEPT_IDLE_MINUTES")
	localDir := fs.String("local-dir", "", "Parent for the glidein's LOCAL_DIR; overrides $LOCAL_DIR")
	tarball := fs.String("tarball", "", "HTCondor release tarball (path or http(s) URL); overrides $CONDOR_TARBALL")
	tarballSha := fs.String("tarball-sha256", "",
		"Expected SHA-256 (hex) of the tarball; glidein aborts on mismatch. "+
			"Overrides $CONDOR_TARBALL_SHA256. Highly recommended in production — "+
			"defends against MITM-tampered downloads and replaced caches.")
	cacheDir := fs.String("cache-dir", "", "Tarball cache root; overrides $CONDOR_CACHE_DIR")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	var opt glidein.Options
	if *configPath != "" {
		o, err := glidein.LoadOptions(*configPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, "glidein:", err)
			return 2
		}
		opt = o
	} else {
		opt = glidein.FromEnv(os.Getenv)
	}
	if *collector != "" {
		opt.CollectorHost = *collector
	}
	if *tokenFile != "" {
		opt.TokenFile = *tokenFile
		opt.Token = ""
	}
	if *site != "" {
		opt.Site = *site
	}
	if *resource != "" {
		opt.ResourceName = *resource
	}
	if *cpus > 0 {
		opt.NumCPUs = *cpus
	}
	if *memoryMB > 0 {
		opt.MemoryMB = *memoryMB
	}
	if *gpus > 0 {
		opt.NumGPUs = *gpus
	}
	if *acceptHours > 0 {
		opt.AcceptJobsForHours = *acceptHours
	}
	if *idleMinutes > 0 {
		opt.AcceptIdleMinutes = *idleMinutes
	}
	if *localDir != "" {
		opt.LocalDir = *localDir
	}
	if *tarball != "" {
		opt.CondorTarball = *tarball
	}
	if *tarballSha != "" {
		opt.ExpectedTarballSha256 = *tarballSha
	}
	if *cacheDir != "" {
		opt.CondorCacheDir = *cacheDir
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigCh
		cancel()
	}()

	res, err := glidein.Run(ctx, opt)
	if res != nil {
		fmt.Fprintf(os.Stderr, "glidein: LOCAL_DIR=%s exit=%d\n", res.LocalDir, res.ExitCode)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "glidein:", err)
		return 1
	}
	return 0
}

// Command htgoose-remote-agent is the small binary that runs on a
// target's login node and calls back to an htgoose factory. It is
// cross-compiled per (GOOS, GOARCH) and embedded into htgoose; the
// factory transfers the right one over SSH at dial time. Kept
// separate from htgoose proper so the embedded payload doesn't drag
// in the full daemon's dependency graph.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/bbockelm/htgoose/internal/factory/agent"
	"github.com/bbockelm/htgoose/version"
)

func main() {
	// Subcommand dispatch. `glidein` mode boots a condor glidein
	// against the CONDOR_HOST / TOKEN env vars the batch system
	// already passes in (pyglidein / osgvo-glidein convention).
	if len(os.Args) >= 2 && os.Args[1] == "glidein" {
		os.Exit(runGlidein(os.Args[2:]))
	}

	// Accept (and ignore) a leading `remote-agent` arg. The full
	// `htgoose` daemon binary parses `htgoose remote-agent …` as a
	// subcommand; this standalone binary doesn't need the prefix.
	// The bootstrap snippet, however, can't know which of the two
	// binaries `/dl/htgoose` actually served (same-arch shortcut vs
	// agentbin payload), so it always invokes with the prefix.
	// Stripping it here lets one snippet work against both binary
	// types — equivalent to a no-op subcommand alias.
	if len(os.Args) >= 2 && os.Args[1] == "remote-agent" {
		os.Args = append(os.Args[:1], os.Args[2:]...)
	}

	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: %s --factory-url=URL [flags]\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "       %s glidein           # run as a condor glidein (env-driven)\n\n", os.Args[0])
		fmt.Fprintln(os.Stderr, "htgoose-remote-agent runs on a batch-system login node and calls back")
		fmt.Fprintln(os.Stderr, "to an htgoose factory. Normally launched by the factory over SSH or by")
		fmt.Fprintln(os.Stderr, "an operator via the one-time-use bootstrap snippet.")
		fmt.Fprintln(os.Stderr, "")
		fmt.Fprintln(os.Stderr, "Flags:")
		flag.PrintDefaults()
	}

	factoryURL := flag.String("factory-url", "",
		"Factory base URL. Required unless --factory-socket is set.")
	factorySocket := flag.String("factory-socket", "",
		"Path to a Unix socket the agent dials for every factory request. "+
			"Used by the SSH reverse-tunnel path.")
	bootstrapToken := flag.String("bootstrap-token", "",
		"One-time bootstrap token issued by the factory when dialing via SSH")
	targetID := flag.String("target-id", "",
		"Target ID hint (ignored when --bootstrap-token is set)")
	apiKey := flag.String("api-key", "",
		"Previously-issued API key — present after the first successful activation")
	showVersion := flag.Bool("version", false, "Print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Printf("htgoose-remote-agent %s (commit %s)\n", version.Version, version.Commit)
		return
	}
	if *factoryURL == "" && *factorySocket == "" {
		fmt.Fprintln(os.Stderr, "remote-agent: --factory-url or --factory-socket is required")
		flag.Usage()
		os.Exit(2)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigCh
		cancel()
	}()

	// Persistent credentials at $XDG_CONFIG_HOME/htgoose-remote-agent/
	// — so an agent restart picks up the existing API key instead of
	// printing a new device code and waiting on the operator. Best-
	// effort: when $HOME isn't resolvable (truly stripped env) we
	// skip persistence rather than fail the launch.
	creds, credErr := agent.NewCredStore()
	if credErr != nil {
		fmt.Fprintf(os.Stderr,
			"htgoose-remote-agent: credential store disabled: %v\n",
			credErr)
		creds = nil
	}

	err := agent.Run(ctx, agent.Options{
		FactoryURL:     *factoryURL,
		FactorySocket:  *factorySocket,
		BootstrapToken: *bootstrapToken,
		APIKey:         *apiKey,
		TargetID:       *targetID,
		Version:        version.Version,
		Stdout:         os.Stdout,
		Stderr:         os.Stderr,
		Creds:          creds,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "remote-agent:", err)
		os.Exit(1)
	}
}

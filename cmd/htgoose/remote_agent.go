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

// runRemoteAgent is the entry point for `htgoose remote-agent`. It
// runs the connect-back loop documented in internal/factory/agent.
//
// CLI:
//
//   htgoose remote-agent --factory-url=https://h.example.org \
//       [--bootstrap-token=...] [--target-id=...] [--api-key=...]
func runRemoteAgent(args []string) int {
	fs := flag.NewFlagSet("htgoose remote-agent", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	factoryURL := fs.String("factory-url", "", "Factory base URL (required)")
	bootstrapToken := fs.String("bootstrap-token", "",
		"One-time bootstrap token issued by the factory when dialing via SSH")
	targetID := fs.String("target-id", "",
		"Target ID hint (ignored when --bootstrap-token is set)")
	apiKey := fs.String("api-key", "",
		"Previously-issued API key — present after the first successful activation")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *factoryURL == "" {
		fmt.Fprintln(os.Stderr, "remote-agent: --factory-url is required")
		fs.Usage()
		return 2
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigCh
		cancel()
	}()

	err := agent.Run(ctx, agent.Options{
		FactoryURL:     *factoryURL,
		BootstrapToken: *bootstrapToken,
		APIKey:         *apiKey,
		TargetID:       *targetID,
		Version:        version.Version,
		Stdout:         os.Stdout,
		Stderr:         os.Stderr,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "remote-agent:", err)
		return 1
	}
	return 0
}

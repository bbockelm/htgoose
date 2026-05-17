# htgoose

A Go-native glidein workload-management system for HTCondor.

`htgoose` aims to be a modern, single-binary replacement for
[GlideinWMS](https://glideinwms.fnal.gov/) — the long-running Python service
that provisions glidein jobs onto Grid, cloud, and HPC resources so
they can join a user's HTCondor pool. It is built on the
[`golang-htcondor`](https://github.com/bbockelm/golang-htcondor) bindings
and follows the same dev-container, build, and tooling conventions.

> **Status:** early scaffold. The CLI currently prints a version banner.
> Factory and frontend functionality will land incrementally on this base.

## Why a rewrite?

- One static Go binary instead of a multi-process Python deployment.
- Native ClassAd / CEDAR support via the `golang-htcondor` bindings — no
  shelling out to `condor_*` tools.
- Simpler operator surface: one config, one service, structured logs.
- Easier integration with current HTCondor features (token auth, IDTOKENS,
  shared-port, etc.) by reusing the upstream Go security stack.

## Repository layout

```
.
├── cmd/htgoose/         # Main CLI entry point
├── version/             # Build-stamped version info (set via -ldflags)
├── htgoose.go           # Top-level package doc
├── .devcontainer/       # VS Code / Codespaces dev-container config
├── Dockerfile           # Rocky Linux 9 dev image with Go + HTCondor client
├── Makefile             # Build / test / lint / docker targets
└── reference/           # Read-only checkouts: golang-htcondor, glideinwms, ...
                         # (gitignored — populated locally for context)
```

## Quick start

Requirements: Go 1.25.7 or newer.

```bash
make build
./bin/htgoose -version
```

Or without installing anything except Go:

```bash
go run ./cmd/htgoose
```

## Development

The repo ships a dev-container that mirrors `golang-htcondor`'s setup:
Rocky Linux 9, Go 1.25.7, `golangci-lint`, `pre-commit`, and the HTCondor
25.x client packages.

Open the folder in VS Code with the **Dev Containers** extension installed
and choose *Reopen in Container*, or build the same image manually:

```bash
make docker-build
make docker-shell
```

Common targets:

```bash
make test        # unit tests
make lint        # golangci-lint
make ci          # tidy + fmt + vet + lint + test
```

## License

Apache 2.0 — see [LICENSE](LICENSE).

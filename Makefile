# Makefile for htgoose

.PHONY: help
help: ## Display this help message
	@echo "htgoose - Makefile targets:"
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-20s\033[0m %s\n", $$1, $$2}'

VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
LDFLAGS := -X github.com/bbockelm/htgoose/version.Version=$(VERSION) \
           -X github.com/bbockelm/htgoose/version.Commit=$(COMMIT)

BIN_DIR := bin
WEB_DIR := web
WEB_OUT := $(WEB_DIR)/out
EMBED_DIST := internal/httpserver/webui/dist

# Remote-agent cross-compile. The factory ships the right binary to
# the target's login node at dial time. Default tuples cover the bulk
# of HTC sites; add to AGENT_TARGETS as needed.
AGENT_TARGETS := \
	linux/amd64 \
	linux/arm64 \
	darwin/amd64 \
	darwin/arm64
AGENT_EMBED_DIR := internal/factory/agentbin/dist

.PHONY: build-agent
build-agent: ## Cross-compile htgoose-remote-agent for every tuple in AGENT_TARGETS
	@mkdir -p $(AGENT_EMBED_DIR)
	@for target in $(AGENT_TARGETS); do \
		goos=$${target%/*}; \
		goarch=$${target#*/}; \
		out="$(AGENT_EMBED_DIR)/htgoose-remote-agent-$$goos-$$goarch"; \
		echo "Building $$out..."; \
		GOOS=$$goos GOARCH=$$goarch CGO_ENABLED=0 go build \
			-ldflags "$(LDFLAGS)" -o "$$out" ./cmd/htgoose-remote-agent || exit 1; \
	done
	@ls -1 $(AGENT_EMBED_DIR)/htgoose-remote-agent-* 2>/dev/null | sed 's|^|  |' || true

.PHONY: build
build: build-agent ## Build htgoose with embedded multi-arch remote agents
	@echo "Building htgoose (version=$(VERSION) commit=$(COMMIT))..."
	@mkdir -p $(BIN_DIR)
	go build -v -tags embed_agent -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/htgoose ./cmd/htgoose

.PHONY: build-noagent
build-noagent: ## Build htgoose without cross-compiled agents (faster dev iteration; remote = local arch only)
	@echo "Building htgoose without embedded agent..."
	@mkdir -p $(BIN_DIR)
	go build -v -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/htgoose ./cmd/htgoose

.PHONY: build-embedded
build-embedded: build-frontend build-agent ## Build htgoose with embedded frontend + multi-arch remote agents
	@echo "Building htgoose with embedded frontend + agents..."
	@mkdir -p $(BIN_DIR)
	go build -v -tags "embed_frontend embed_agent" -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/htgoose ./cmd/htgoose

.PHONY: build-frontend
build-frontend: ## Build the Next.JS static export and stage it for embedding
	cd $(WEB_DIR) && npm install --no-audit --no-fund && npm run build
	@rm -rf $(EMBED_DIST)
	@mkdir -p $(EMBED_DIST)
	cp -R $(WEB_OUT)/. $(EMBED_DIST)/

.PHONY: run
run: ## Build and run the htgoose CLI
	go run -ldflags "$(LDFLAGS)" ./cmd/htgoose

# `make demo` starts htgoose in demo mode with a scratch SQLite DB and
# prints a one-time admin login URL on stderr. Override DEMO_DB,
# DEMO_LISTEN, or HTGOOSE_LOG_LEVEL=debug to taste.
DEMO_DB ?= /tmp/htgoose-demo.sqlite
DEMO_LISTEN ?= :9637
DEMO_TSDB ?= /tmp/htgoose-demo-tsdb
DEMO_LOCAL_DIR ?= /tmp/htgoose-demo

# Demo runs as the invoking user and shouldn't try to land state files
# under /var/lib/condor, so we pin LOCAL_DIR (which the TSDB/KEK/UDS
# default paths derive from) and HTGOOSE_TSDB_DIR explicitly.
.PHONY: demo
demo: build-embedded ## Run htgoose in demo mode with the Next.js frontend embedded (prints a single-use admin URL)
	@rm -rf $(DEMO_TSDB)
	@mkdir -p $(DEMO_LOCAL_DIR)
	_CONDOR_LOCAL_DIR=$(DEMO_LOCAL_DIR) \
	HTGOOSE_TSDB_DIR=$(DEMO_TSDB) HTGOOSE_LOG_LEVEL=info \
		$(BIN_DIR)/htgoose -demo -db $(DEMO_DB) -listen $(DEMO_LISTEN)

.PHONY: demo-noweb
demo-noweb: build ## Run htgoose in demo mode WITHOUT the frontend (faster Go-only iteration)
	@rm -rf $(DEMO_TSDB)
	@mkdir -p $(DEMO_LOCAL_DIR)
	_CONDOR_LOCAL_DIR=$(DEMO_LOCAL_DIR) \
	HTGOOSE_TSDB_DIR=$(DEMO_TSDB) HTGOOSE_LOG_LEVEL=info \
		$(BIN_DIR)/htgoose -demo -db $(DEMO_DB) -listen $(DEMO_LISTEN)

# --- Integration testbed (test/integration/) ---------------------------
# `make it-build` bakes the four-component image; `make it-run` starts
# it with the docker flags SLURM needs (SYS_RESOURCE, stable hostname).
# Tail the logs with `make it-logs`. Drop into the running container
# with `make it-shell`.

IT_IMAGE     ?= htgoose-it:dev
IT_NAME      ?= htgoose-it
IT_HOSTNAME  ?= htgoose-it

.PHONY: it-build
it-build: build ## Build the integration testbed Docker image
	docker build -t $(IT_IMAGE) -f test/integration/Dockerfile .

.PHONY: it-run
it-run: ## Run the integration testbed container in the background
	docker rm -f $(IT_NAME) 2>/dev/null || true
	docker run -d --name $(IT_NAME) --hostname $(IT_HOSTNAME) \
		--cap-add=SYS_RESOURCE \
		-p 9637:9637 -p 11000:11000 -p 9619:9619 \
		$(IT_IMAGE)

.PHONY: it-shell
it-shell: ## Open an interactive shell in the running testbed container
	docker exec -it $(IT_NAME) /bin/bash

.PHONY: it-logs
it-logs: ## Tail supervisord + per-daemon logs from the testbed
	docker exec $(IT_NAME) tail -F \
		/opt/htgoose-it/minicondor/log/master.err \
		/opt/htgoose-it/htgoose/log/htgoose.err \
		/opt/htgoose-it/slurm/log/slurmctld.err \
		/opt/htgoose-it/factory/log/factory.err 2>/dev/null

.PHONY: it-stop
it-stop: ## Stop and remove the testbed container
	docker rm -f $(IT_NAME) 2>/dev/null || true

.PHONY: test
test: ## Run all unit tests
	go test -v ./...

.PHONY: test-race
test-race: ## Run tests with the race detector
	go test -v -race ./...

.PHONY: test-cover
test-cover: ## Run tests with coverage report
	go test -v -coverprofile=coverage.out -covermode=atomic ./...
	go tool cover -html=coverage.out -o coverage.html
	@echo "Coverage report generated: coverage.html"

.PHONY: lint
lint: ## Run golangci-lint
	golangci-lint run

.PHONY: lint-fix
lint-fix: ## Run golangci-lint with auto-fix
	golangci-lint run --fix

.PHONY: fmt
fmt: ## Format code with gofmt
	gofmt -s -w .

.PHONY: tidy
tidy: ## Run go mod tidy
	go mod tidy

.PHONY: verify
verify: ## Verify module dependencies
	go mod verify

.PHONY: vet
vet: ## Run go vet
	go vet ./...

.PHONY: clean
clean: ## Remove build artifacts
	rm -rf $(BIN_DIR)
	rm -f coverage.out coverage.html
	find . -name "*.test" -delete

.PHONY: ci
ci: tidy fmt vet lint test ## Run all CI checks locally

# --- Docker targets ----------------------------------------------------

DOCKER_IMAGE ?= htgoose:dev
DOCKER_PLATFORM ?= linux/arm64,linux/amd64

.PHONY: docker-build
docker-build: ## Build the dev Docker image
	docker build -t $(DOCKER_IMAGE) .

.PHONY: docker-build-multiarch
docker-build-multiarch: ## Build a multi-architecture Docker image
	docker buildx build --platform $(DOCKER_PLATFORM) -t $(DOCKER_IMAGE) .

.PHONY: docker-shell
docker-shell: ## Drop into an interactive shell in the dev image
	docker build -t $(DOCKER_IMAGE) .
	docker run --rm -it -v $(PWD):/workspace -w /workspace $(DOCKER_IMAGE) /bin/bash

.PHONY: docker-clean
docker-clean: ## Remove the dev Docker image
	docker rmi $(DOCKER_IMAGE) || true

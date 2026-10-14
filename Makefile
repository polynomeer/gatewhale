GO ?= go
# no_fs_access keeps Coraza from writing request bodies to temporary files
# (INV08); the engine refuses to start without it.
GO_TAGS ?= no_fs_access
GOFILES = $(shell find . -name '*.go' -not -path './vendor/*')

.PHONY: help fmt fmt-check vet test check-imports check-specs check build-linux envoy-validate dev-up dev-down dev-logs vet-integration test-integration integration-suite fuzz

ENVOY_IMAGE = envoyproxy/envoy:v1.39.4@sha256:74bd4eb5629708d3fadca1a5e6b85d208f338d7bb54e06b69565905c5294cc01
COMPOSE = docker compose -f deploy/dev/compose.yaml
# Container binaries target the local Docker host architecture.
LINUX_ARCH ?= $(shell $(GO) env GOARCH)

help: ## Show available targets
	@grep -E '^[a-zA-Z_-]+:.*## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*## "}; {printf "  %-16s %s\n", $$1, $$2}'

fmt: ## Format Go sources in place
	@gofmt -w $(GOFILES)

fmt-check: ## Fail if any Go source is not gofmt-formatted
	@out=$$(gofmt -l $(GOFILES)); if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi; echo "fmt-check: ok"

vet: ## Run go vet
	$(GO) vet -tags $(GO_TAGS) ./...

test: ## Run unit tests with the race detector
	$(GO) test -tags $(GO_TAGS) -race -count=1 ./...

check-imports: ## Enforce the data-path import boundary
	@./scripts/check-imports.sh

check-specs: ## Check that specs and examples are well-formed
	@./scripts/check-specs.sh

check: fmt-check vet vet-integration check-imports check-specs test ## Run all pre-commit checks

build-linux: ## Build static Linux binaries for the dev containers
	CGO_ENABLED=0 GOOS=linux GOARCH=$(LINUX_ARCH) $(GO) build -tags $(GO_TAGS) -trimpath -o bin/linux/gatewhale-engine ./cmd/gatewhale-engine
	CGO_ENABLED=0 GOOS=linux GOARCH=$(LINUX_ARCH) $(GO) build -trimpath -o bin/linux/recording-origin ./tests/origin/cmd/recording-origin

envoy-validate: ## Validate the dev Envoy config with the pinned image
	docker run --rm -v "$(CURDIR)/deploy/dev/envoy.yaml:/etc/envoy/envoy.yaml:ro" $(ENVOY_IMAGE) --mode validate -c /etc/envoy/envoy.yaml

dev-up: build-linux ## Start the S0 dev stack (Envoy, engine, recording origin)
	$(COMPOSE) up -d --build --wait

dev-down: ## Stop the dev stack and remove its containers and networks
	$(COMPOSE) down --remove-orphans

dev-logs: ## Show dev stack logs
	$(COMPOSE) logs --no-color

vet-integration: ## Type-check the integration tests without running them
	$(GO) vet -tags integration,$(GO_TAGS) ./tests/integration/...

test-integration: ## Run both Envoy integration suites on fresh dev stacks (KEEP=1 keeps the last up)
	@$(MAKE) --no-print-directory integration-suite SUITE=s0 GW_INSPECTOR=s0-marker GW_S0_ALLOW_CRASH=true
	@$(MAKE) --no-print-directory integration-suite SUITE=s1 GW_INSPECTOR=coraza-crs GW_S0_ALLOW_CRASH=false

# integration-suite runs the tests for one engine inspector: s0 (marker
# inspector, S0 non-delivery and failure tests) or s1 (real Coraza and CRS).
integration-suite:
	@$(MAKE) dev-down >/dev/null 2>&1 || true
	@GW_INSPECTOR=$(GW_INSPECTOR) GW_S0_ALLOW_CRASH=$(GW_S0_ALLOW_CRASH) $(MAKE) dev-up
	@status=0; GW_SUITE=$(SUITE) GW_INSPECTOR=$(GW_INSPECTOR) $(GO) test -tags integration,$(GO_TAGS) -count=1 -v ./tests/integration/... || status=$$?; \
	  mkdir -p tests/integration/out; \
	  $(COMPOSE) logs --no-color --no-log-prefix envoy > tests/integration/out/$(SUITE)-envoy.log 2>&1; \
	  $(COMPOSE) logs --no-color --no-log-prefix engine > tests/integration/out/$(SUITE)-engine.log 2>&1; \
	  if [ -z "$(KEEP)" ]; then $(MAKE) dev-down >/dev/null 2>&1; fi; \
	  exit $$status

FUZZTIME ?= 30s

fuzz: ## Run every fuzz target for FUZZTIME each (not part of check)
	$(GO) test -tags $(GO_TAGS) ./internal/inspection/jsoncheck/ -run '^$$' -fuzz FuzzValidate -fuzztime $(FUZZTIME)
	$(GO) test -tags $(GO_TAGS) ./internal/inspection/formcheck/ -run '^$$' -fuzz FuzzParse -fuzztime $(FUZZTIME)
	$(GO) test -tags $(GO_TAGS) ./internal/inspection/multipartcheck/ -run '^$$' -fuzz FuzzParse -fuzztime $(FUZZTIME)

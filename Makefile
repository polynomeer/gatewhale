GO ?= go
GOFILES = $(shell find . -name '*.go' -not -path './vendor/*')

.PHONY: help fmt fmt-check vet test check-imports check-specs check build-linux envoy-validate dev-up dev-down dev-logs vet-integration test-integration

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
	$(GO) vet ./...

test: ## Run unit tests with the race detector
	$(GO) test -race -count=1 ./...

check-imports: ## Enforce the data-path import boundary
	@./scripts/check-imports.sh

check-specs: ## Check that specs and examples are well-formed
	@./scripts/check-specs.sh

check: fmt-check vet vet-integration check-imports check-specs test ## Run all pre-commit checks

build-linux: ## Build static Linux binaries for the dev containers
	CGO_ENABLED=0 GOOS=linux GOARCH=$(LINUX_ARCH) $(GO) build -trimpath -o bin/linux/gatewhale-engine ./cmd/gatewhale-engine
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
	$(GO) vet -tags integration ./tests/integration/...

test-integration: ## Run Envoy integration tests on a fresh dev stack (KEEP=1 keeps it up)
	@$(MAKE) dev-down >/dev/null 2>&1 || true
	@$(MAKE) dev-up
	@status=0; $(GO) test -tags integration -count=1 -v ./tests/integration/... || status=$$?; \
	  mkdir -p tests/integration/out; \
	  $(COMPOSE) logs --no-color --no-log-prefix envoy > tests/integration/out/envoy.log 2>&1; \
	  $(COMPOSE) logs --no-color --no-log-prefix engine > tests/integration/out/engine.log 2>&1; \
	  if [ -z "$(KEEP)" ]; then $(MAKE) dev-down >/dev/null 2>&1; fi; \
	  exit $$status

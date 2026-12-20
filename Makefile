GO ?= go
# no_fs_access keeps Coraza from writing request bodies to temporary files
# (INV08); the engine refuses to start without it.
GO_TAGS ?= no_fs_access
GOFILES = $(shell find . -name '*.go' -not -path './vendor/*')

.PHONY: help fmt fmt-check vet test check-imports check-specs check build-linux envoy-validate envoy-render dev-up dev-down dev-logs vet-integration test-integration integration-suite fuzz test-differential test-postgres test-multinode ui-install ui-check ftw-tool test-crs perf vuln-tool vulncheck sbom notices-check trivy-tool imagescan perf-reference test-memory test-events test-ack-times test-idp test-soak

ENVOY_IMAGE = envoyproxy/envoy:v1.39.6@sha256:1fde8efee875e4e4f6a39a90fe49d9338e1caacce5762034ef9fb4bbb9ad6aed
COMPOSE = docker compose -f deploy/dev/compose.yaml
# Container binaries target the local Docker host architecture.
LINUX_ARCH ?= $(shell $(GO) env GOARCH)
# ext_proc per-message timeout for the dev and test stacks, in Envoy duration
# syntax. The documented budget is 200 ms (docs/04 section 3); a loaded dev
# host may raise it (0.200s to 2s, for example 1s) until S2-05 sets the
# budget (B-01). Above 2s the over-budget body test may stop timing out.
GW_MESSAGE_TIMEOUT ?= 0.200s
# Container memory limit of the dev engine (NF03, ADR023); test-memory
# lowers it so the memory admission gate can be exercised.
GW_ENGINE_MEM_LIMIT ?= 6g
GW_ENGINE_GOMEMLIMIT ?=
GW_ENGINE_GOGC ?=
GW_ENGINE_SLOTS ?= 0
# Security event output faults for make test-events (T26).
GW_EVENT_OUTPUT ?= -
GW_EVENT_QUEUE_EVENTS ?= 10000
GW_EVENT_QUEUE_BYTES ?= 33554432
GW_EVENT_STALL ?= false
GW_EVENT_FAULT ?=
ENVOY_RENDERED = deploy/dev/.generated/envoy.yaml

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
	CGO_ENABLED=0 GOOS=linux GOARCH=$(LINUX_ARCH) $(GO) build -tags $(GO_TAGS) -trimpath -o bin/linux/gatewhale-control ./cmd/gatewhale-control

envoy-validate: ## Validate the dev Envoy config with the pinned image
	docker run --rm -v "$(CURDIR)/deploy/dev/envoy.yaml:/etc/envoy/envoy.yaml:ro" $(ENVOY_IMAGE) --mode validate -c /etc/envoy/envoy.yaml

envoy-render: ## Render the dev Envoy config with GW_MESSAGE_TIMEOUT
	@echo '$(GW_MESSAGE_TIMEOUT)' | grep -Eq '^[0-9]+(\.[0-9]{1,3})?s$$' && \
	  awk -v t='$(GW_MESSAGE_TIMEOUT)' 'BEGIN { v = t + 0; exit !(v >= 0.2 && v <= 2) }' || \
	  { echo "GW_MESSAGE_TIMEOUT must be between 0.200s and 2s, like 1s or 0.500s" >&2; exit 1; }
	@mkdir -p $(dir $(ENVOY_RENDERED))
	@sed 's/^\( *message_timeout: \)0\.200s$$/\1$(GW_MESSAGE_TIMEOUT)/' deploy/dev/envoy.yaml > $(ENVOY_RENDERED)
	@test "$$(grep -c '^ *message_timeout: $(GW_MESSAGE_TIMEOUT)$$' $(ENVOY_RENDERED))" = 1 || { echo "envoy-render: message_timeout not set" >&2; exit 1; }
	@echo "envoy-render: message_timeout $(GW_MESSAGE_TIMEOUT)"

dev-up: build-linux envoy-render ## Start the S0 dev stack (Envoy, engine, recording origin)
	GW_ENVOY_CONFIG=./.generated/envoy.yaml GW_MESSAGE_TIMEOUT=$(GW_MESSAGE_TIMEOUT) GW_ENGINE_MEM_LIMIT=$(GW_ENGINE_MEM_LIMIT) GW_ENGINE_GOMEMLIMIT=$(GW_ENGINE_GOMEMLIMIT) GW_ENGINE_GOGC=$(GW_ENGINE_GOGC) GW_ENGINE_SLOTS=$(GW_ENGINE_SLOTS) GW_EVENT_OUTPUT=$(GW_EVENT_OUTPUT) GW_EVENT_QUEUE_EVENTS=$(GW_EVENT_QUEUE_EVENTS) GW_EVENT_QUEUE_BYTES=$(GW_EVENT_QUEUE_BYTES) GW_EVENT_STALL=$(GW_EVENT_STALL) GW_POLICY_DIR=$(or $(GW_POLICY_DIR),./policies) $(COMPOSE) up -d --build --wait

dev-down: ## Stop the dev stack and remove its containers and networks
	$(COMPOSE) down --remove-orphans

dev-logs: ## Show dev stack logs
	$(COMPOSE) logs --no-color

vet-integration: ## Type-check the integration tests without running them
	$(GO) vet -tags integration,$(GO_TAGS) ./tests/integration/...
	$(GO) vet -tags differential,$(GO_TAGS) ./tests/differential/...
	$(GO) vet -tags multinode,$(GO_TAGS) ./tests/multinode/...
	$(GO) vet -tags postgres,$(GO_TAGS) ./internal/storage/... ./internal/control/... ./internal/api/... ./internal/cli/... ./internal/nodeapi/...

test-integration: ## Run both Envoy integration suites on fresh dev stacks (KEEP=1 keeps the last up, RUN=regex filters tests)
	@$(MAKE) --no-print-directory integration-suite SUITE=s0 GW_INSPECTOR=s0-marker GW_S0_ALLOW_CRASH=true
	@$(MAKE) --no-print-directory integration-suite SUITE=s1 GW_INSPECTOR=coraza-crs GW_S0_ALLOW_CRASH=false

# integration-suite runs the tests for one engine inspector: s0 (marker
# inspector, S0 non-delivery and failure tests) or s1 (real Coraza and CRS).
integration-suite:
	@$(MAKE) dev-down >/dev/null 2>&1 || true
	@# A writable copy of the dev policies, so tests can change one and reload (T17).
	@rm -rf tests/integration/out/policies && mkdir -p tests/integration/out && cp -R deploy/dev/policies tests/integration/out/policies
	@GW_INSPECTOR=$(GW_INSPECTOR) GW_S0_ALLOW_CRASH=$(GW_S0_ALLOW_CRASH) GW_POLICY_DIR=../../tests/integration/out/policies $(MAKE) dev-up
	@status=0; GW_SUITE=$(SUITE) GW_EVENT_FAULT=$(GW_EVENT_FAULT) GW_INSPECTOR=$(GW_INSPECTOR) GW_MESSAGE_TIMEOUT=$(GW_MESSAGE_TIMEOUT) $(GO) test -tags integration,$(GO_TAGS) -count=1 -v $(if $(RUN),-run '$(RUN)') ./tests/integration/... || status=$$?; \
	  mkdir -p tests/integration/out; \
	  $(COMPOSE) logs --no-color --no-log-prefix envoy > tests/integration/out/$(SUITE)-envoy.log 2>&1; \
	  $(COMPOSE) logs --no-color --no-log-prefix engine > tests/integration/out/$(SUITE)-engine.log 2>&1; \
	  if [ -z "$(KEEP)" ]; then $(MAKE) dev-down >/dev/null 2>&1; fi; \
	  exit $$status

test-memory: ## Flood a 4-slot engine with a 256 MiB limit, no soft limit, and GOGC=200 and check memory admission (NF03, S6-04)
	@$(MAKE) --no-print-directory integration-suite SUITE=memory GW_INSPECTOR=coraza-crs GW_S0_ALLOW_CRASH=false GW_ENGINE_MEM_LIMIT=$(or $(MEM),256m) GW_ENGINE_GOMEMLIMIT=$(or $(GOMEM),off) GW_ENGINE_GOGC=$(or $(GOGC),200) GW_ENGINE_SLOTS=4 RUN=TestS6MemoryAdmission

test-events: ## Break the security event output (write errors, then a stalled writer) and check requests continue and losses are counted (T26, S6-05)
	@$(MAKE) --no-print-directory integration-suite SUITE=events-write GW_INSPECTOR=s0-marker GW_S0_ALLOW_CRASH=false GW_EVENT_OUTPUT=/dev/full GW_EVENT_FAULT=write_error RUN=TestS6EventOutputFailure
	@$(MAKE) --no-print-directory integration-suite SUITE=events-stall GW_INSPECTOR=s0-marker GW_S0_ALLOW_CRASH=false GW_EVENT_STALL=true GW_EVENT_QUEUE_EVENTS=50 GW_EVENT_FAULT=stall RUN=TestS6EventOutputFailure

IDP_COMPOSE = docker compose -f deploy/idp/compose.yaml
IDP_OUT = tests/idp/out

test-idp: ## Sign in to the API, CLI, and UI flow with a local Dex OIDC provider (S6-08, ADR025; needs ui/dist)
	@test -f ui/dist/index.html || { echo "build the UI first: make ui-install ui-check" >&2; exit 1; }
	@GW_IDP_TLS=/nonexistent $(IDP_COMPOSE) down -v >/dev/null 2>&1 || true
	@rm -rf $(IDP_OUT) && mkdir -p $(IDP_OUT)
	@$(GO) run ./tests/idp/cmd/mkcert $(IDP_OUT)/tls
	$(GO) build -tags $(GO_TAGS) -o $(IDP_OUT)/gatewhale-control ./cmd/gatewhale-control
	$(GO) build -o $(IDP_OUT)/gatewhalectl ./cmd/gatewhalectl
	@GW_IDP_TLS=$(CURDIR)/$(IDP_OUT)/tls $(IDP_COMPOSE) up -d --wait >/dev/null
	@status=0; GW_CONTROL_BIN=$(CURDIR)/$(IDP_OUT)/gatewhale-control GW_CTL_BIN=$(CURDIR)/$(IDP_OUT)/gatewhalectl GW_UI_DIR=$(CURDIR)/ui/dist GW_IDP_OUT=$(CURDIR)/$(IDP_OUT) GW_IDP_CA=$(CURDIR)/$(IDP_OUT)/tls/ca.pem \
	  $(GO) test -tags idp,$(GO_TAGS) -count=1 -v ./tests/idp/ || status=$$?; \
	  GW_IDP_TLS=$(CURDIR)/$(IDP_OUT)/tls $(IDP_COMPOSE) logs --no-color dex > $(IDP_OUT)/dex.log 2>&1; \
	  GW_IDP_TLS=$(CURDIR)/$(IDP_OUT)/tls $(IDP_COMPOSE) down -v >/dev/null 2>&1; exit $$status

FUZZTIME ?= 30s

POSTGRES_IMAGE = postgres:17-alpine@sha256:84962f84a57fd2e6333de040999ad81cb6497e10bbf428579955fec06c5db325

test-postgres: ## Run storage tests against a disposable PostgreSQL from the pinned image
	@docker rm -f gatewhale-test-pg >/dev/null 2>&1 || true
	@docker run -d --rm --name gatewhale-test-pg -e POSTGRES_HOST_AUTH_METHOD=trust -p 127.0.0.1:15432:5432 $(POSTGRES_IMAGE) >/dev/null
	@for i in $$(seq 1 60); do docker exec gatewhale-test-pg pg_isready -U postgres -q && break; sleep 1; done
	@status=0; GW_POSTGRES_URL=postgres://postgres@127.0.0.1:15432/postgres?sslmode=disable $(GO) test -tags postgres,$(GO_TAGS) -count=1 -v ./internal/storage/... ./internal/control/... ./internal/api/... ./internal/cli/... ./internal/nodeapi/... || status=$$?; \
	  docker rm -f gatewhale-test-pg >/dev/null 2>&1; exit $$status

MULTI_COMPOSE = docker compose -f deploy/multinode/compose.yaml
MULTI_OUT = tests/multinode/out
MULTI_ENV = GW_PKI_DIR=$(CURDIR)/$(MULTI_OUT)/pki GW_ENVOY_CONFIG=$(CURDIR)/$(ENVOY_RENDERED) GW_MESSAGE_TIMEOUT=$(GW_MESSAGE_TIMEOUT)

test-ack-times: ## Measure activation and cached-rollback ACK times on the two-node stack (NF04, NF05, S6-07; ACK_RUNS=20 each)
	@$(MAKE) --no-print-directory test-multinode RUN=TestS6AckTimes GW_ACK_RUNS=$(or $(ACK_RUNS),20) GW_ACK_OUT=$(CURDIR)/$(MULTI_OUT)/ack-times.json MULTI_TIMEOUT=60m

test-multinode: build-linux envoy-render ## Run the two-node signed-bundle tests (T19, T20, T29) on a fresh stack (KEEP=1 keeps it up, RUN=regex filters tests)
	@$(MULTI_ENV) $(MULTI_COMPOSE) --profile probe --profile tools down -v --remove-orphans >/dev/null 2>&1 || true
	@rm -rf $(MULTI_OUT) && mkdir -p $(MULTI_OUT)
	@$(GO) run ./tests/multinode/cmd/mkpki $(MULTI_OUT)/pki
	@$(MULTI_ENV) $(MULTI_COMPOSE) build
	@$(MULTI_ENV) $(MULTI_COMPOSE) up -d
	@status=0; $(MULTI_ENV) GW_ACK_RUNS=$(GW_ACK_RUNS) GW_ACK_OUT=$(GW_ACK_OUT) $(GO) test -tags multinode,$(GO_TAGS) -count=1 -timeout $(or $(MULTI_TIMEOUT),15m) -v $(if $(RUN),-run '$(RUN)') ./tests/multinode/ || status=$$?; \
	  for s in control engine-a engine-b envoy-a envoy-b origin; do $(MULTI_ENV) $(MULTI_COMPOSE) logs --no-color --no-log-prefix $$s > $(MULTI_OUT)/$$s.log 2>&1; done; \
	  if [ -z "$(KEEP)" ]; then $(MULTI_ENV) $(MULTI_COMPOSE) --profile probe --profile tools down -v --remove-orphans >/dev/null 2>&1; fi; \
	  exit $$status

ui-install: ## Install the management UI's pinned dependencies from the lockfile (Node 24, scripts disabled)
	cd ui && npm ci

ui-check: ## Typecheck, test, and build the management UI (run ui-install first)
	cd ui && npm run typecheck && npm test && npm run build

GO_FTW_VERSION = v2.6.0
FTW_OUT = tests/ftw/out
FTW_ENV = GW_ENVOY_CONFIG=$(CURDIR)/$(FTW_OUT)/envoy.yaml GW_FTW_POLICIES=$(CURDIR)/tests/ftw/policies GW_FTW_OUT=$(CURDIR)/$(FTW_OUT) GW_MESSAGE_TIMEOUT=$(GW_MESSAGE_TIMEOUT) GW_INSPECTOR=coraza-crs
FTW_COMPOSE = docker compose -f deploy/dev/compose.yaml -f deploy/ftw/compose.yaml

ftw-tool: ## Install the pinned go-ftw (ADR020) into bin/tools
	GOBIN=$(CURDIR)/bin/tools GOFLAGS= $(GO) install github.com/coreruleset/go-ftw/v2@$(GO_FTW_VERSION)

test-crs: build-linux envoy-render ## Run the pinned CRS regression tests with go-ftw through the dev Envoy (S5-04a)
	@go version -m bin/tools/go-ftw 2>/dev/null | grep -q "go-ftw/v2	$(GO_FTW_VERSION)" || { echo "bin/tools/go-ftw is missing or not $(GO_FTW_VERSION); run make ftw-tool" >&2; exit 1; }
	@$(MAKE) dev-down >/dev/null 2>&1 || true
	@rm -rf $(FTW_OUT) && mkdir -p $(FTW_OUT) && chmod 0777 $(FTW_OUT)
	@$(GO) run -tags $(GO_TAGS) ./tests/ftw/cmd/ftwprep 10000 $(FTW_OUT)/ftw.yaml
	@# CRS tests address the WAF as localhost; serve the dev site under that name too.
	@sed 's/domains: \["app.gatewhale.test"\]/domains: ["app.gatewhale.test", "localhost"]/' $(ENVOY_RENDERED) > $(FTW_OUT)/envoy.yaml
	@grep -q '"localhost"' $(FTW_OUT)/envoy.yaml
	@$(FTW_ENV) $(FTW_COMPOSE) up -d --build --wait
	@status=0; bin/tools/go-ftw run --config $(FTW_OUT)/ftw.yaml -d third_party/coreruleset/tests/regression/tests -l $(FTW_OUT)/ftw.log -o json > $(FTW_OUT)/result.json 2> $(FTW_OUT)/go-ftw.log || status=$$?; \
	  $(GO) run ./tests/ftw/cmd/ftwsummary $(FTW_OUT)/result.json $(FTW_OUT)/failed.re > $(FTW_OUT)/summary.json || status=4; \
	  bin/tools/go-ftw run --config $(FTW_OUT)/ftw.yaml -d third_party/coreruleset/tests/regression/tests -l $(FTW_OUT)/ftw.log -i "$$(cat $(FTW_OUT)/failed.re)" --debug > $(FTW_OUT)/failed-debug.log 2>&1; \
	  $(GO) run ./tests/ftw/cmd/ftwclassify $(FTW_OUT)/failed-debug.log tests/ftw/expected-delivered.txt > $(FTW_OUT)/classified.json || status=$$?; \
	  $(FTW_ENV) $(FTW_COMPOSE) logs --no-color --no-log-prefix engine > $(FTW_OUT)/engine.log 2>&1; \
	  if [ -z "$(KEEP)" ]; then $(FTW_ENV) $(FTW_COMPOSE) down --remove-orphans >/dev/null 2>&1; fi; \
	  echo "summary in $(FTW_OUT)/summary.json, classification in $(FTW_OUT)/classified.json"; \
	  case "$$status" in 3) echo "new deliveries to the origin; see classified.json" >&2; exit 3;; 4) echo "go-ftw produced no result; see go-ftw.log" >&2; exit 4;; esac

PERF_OUT = tests/perf/out

perf: build-linux envoy-render ## Run the reduced performance matrix of S5-05 (several hours; results in tests/perf/out)
	@$(MAKE) dev-down >/dev/null 2>&1 || true
	@rm -rf $(PERF_OUT) && mkdir -p $(PERF_OUT)
	@$(MAKE) -s build-linux >/dev/null
	@docker compose -f deploy/dev/compose.yaml build >/dev/null
	@OUT=$(CURDIR)/$(PERF_OUT) GW_MESSAGE_TIMEOUT=$(GW_MESSAGE_TIMEOUT) ./tests/perf/run.sh

PERF_REF_OUT = tests/perf/reference/out

perf-reference: build-linux envoy-render ## Measure the support envelope on the approximated reference node (S6-02; hours; results in tests/perf/reference/out)
	@$(MAKE) dev-down >/dev/null 2>&1 || true
	@rm -rf $(PERF_REF_OUT) && mkdir -p $(PERF_REF_OUT)
	CGO_ENABLED=0 GOOS=linux GOARCH=$(LINUX_ARCH) $(GO) build -trimpath -o bin/linux/loadgen ./tests/perf/cmd/loadgen
	@docker compose -f deploy/dev/compose.yaml build >/dev/null
	@OUT=$(CURDIR)/$(PERF_REF_OUT) GW_MESSAGE_TIMEOUT=$(GW_MESSAGE_TIMEOUT) ./tests/perf/reference.sh
	$(GO) run ./tests/perf/cmd/envelope $(PERF_REF_OUT)/results.jsonl > $(PERF_REF_OUT)/envelope.md

SOAK_OUT = tests/perf/soak/out

test-soak: build-linux envoy-render ## One hour of published-capacity load with attacks and a mid-run policy switch on the reference node (S6-10; DURATION=60m)
	@$(MAKE) dev-down >/dev/null 2>&1 || true
	@rm -rf $(SOAK_OUT) && mkdir -p $(SOAK_OUT)
	CGO_ENABLED=0 GOOS=linux GOARCH=$(LINUX_ARCH) $(GO) build -trimpath -o bin/linux/loadgen ./tests/perf/cmd/loadgen
	@docker compose -f deploy/dev/compose.yaml build >/dev/null
	@OUT=$(CURDIR)/$(SOAK_OUT) GW_MESSAGE_TIMEOUT=$(GW_MESSAGE_TIMEOUT) ./tests/perf/soak.sh
	$(GO) run ./tests/perf/cmd/soak $(SOAK_OUT) | tee $(SOAK_OUT)/summary.md

test-differential: ## Compare backend parsers (python3, node, ruby) with the WAF on accepted bodies
	$(GO) test -tags differential,$(GO_TAGS) -count=1 -v ./tests/differential/

fuzz: ## Run every fuzz target for FUZZTIME each (not part of check)
	$(GO) test -tags $(GO_TAGS) ./internal/inspection/jsoncheck/ -run '^$$' -fuzz FuzzValidate -fuzztime $(FUZZTIME)
	$(GO) test -tags $(GO_TAGS) ./internal/inspection/formcheck/ -run '^$$' -fuzz FuzzParse -fuzztime $(FUZZTIME)
	$(GO) test -tags $(GO_TAGS) ./internal/inspection/multipartcheck/ -run '^$$' -fuzz FuzzParse -fuzztime $(FUZZTIME)
	$(GO) test -tags $(GO_TAGS) ./internal/inspection/corazaadapter/ -run '^$$' -fuzz FuzzJSONMapping -fuzztime $(FUZZTIME)
	$(GO) test -tags $(GO_TAGS) ./internal/inspection/corazaadapter/ -run '^$$' -fuzz FuzzFormMapping -fuzztime $(FUZZTIME)
	$(GO) test ./internal/routing/ -run '^$$' -fuzz FuzzSelect -fuzztime $(FUZZTIME)
	$(GO) test ./internal/bundle/ -run '^$$' -fuzz FuzzVerify -fuzztime $(FUZZTIME)

GOVULNCHECK_VERSION = v1.8.0
RELEASE_OUT = dist/release
SBOM_FLAGS = -tags $(GO_TAGS) -version "$$(git rev-parse HEAD)" -timestamp "$$(git log -1 --format=%cI)"

vuln-tool: ## Install the pinned govulncheck (ADR021) into bin/tools
	GOBIN=$(CURDIR)/bin/tools GOFLAGS= $(GO) install golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION)

vulncheck: ## Scan Go modules and the standard library for reachable known vulnerabilities (S5-06)
	@go version -m bin/tools/govulncheck 2>/dev/null | grep -q "golang.org/x/vuln	$(GOVULNCHECK_VERSION)" || { echo "bin/tools/govulncheck is missing or not $(GOVULNCHECK_VERSION); run make vuln-tool" >&2; exit 1; }
	@mkdir -p $(RELEASE_OUT)
	@bin/tools/govulncheck -version > $(RELEASE_OUT)/govulncheck.txt
	@bin/tools/govulncheck -tags $(GO_TAGS) ./... >> $(RELEASE_OUT)/govulncheck.txt 2>&1; status=$$?; tail -4 $(RELEASE_OUT)/govulncheck.txt; echo "vulncheck: exit $$status, report in $(RELEASE_OUT)/govulncheck.txt"; exit $$status

sbom: ## Write the CycloneDX SBOM and third-party notices to dist/release (run ui-install first)
	@mkdir -p $(RELEASE_OUT)
	$(GO) run ./tools/release/cmd/sbom $(SBOM_FLAGS) -sbom $(RELEASE_OUT)/sbom.cdx.json -notices $(RELEASE_OUT)/THIRD_PARTY_NOTICES
	@echo "sbom: $(RELEASE_OUT)/sbom.cdx.json and $(RELEASE_OUT)/THIRD_PARTY_NOTICES"

TRIVY_VERSION = 0.76.1
TRIVY = bin/tools/trivy --cache-dir $(CURDIR)/dist/trivy-cache
# Images a release ships or pins: the data-plane proxy, the management
# database, and GateWhale's own images (ADR026).
SCAN_IMAGES = $(ENVOY_IMAGE) $(POSTGRES_IMAGE) gatewhale/engine:dev gatewhale/control:dev

trivy-tool: ## Install the pinned Trivy image scanner (ADR026) into bin/tools
	@./tools/release/install-trivy.sh

imagescan: build-linux ## Scan the release images; fail on fixable HIGH or CRITICAL findings not accepted in deploy/imagescan/trivyignore.yaml (S6-09)
	@bin/tools/trivy --version 2>/dev/null | grep -q "Version: $(TRIVY_VERSION)" || { echo "bin/tools/trivy is missing or not $(TRIVY_VERSION); run make trivy-tool" >&2; exit 1; }
	@docker compose -f deploy/dev/compose.yaml build engine >/dev/null
	@docker build -q -f deploy/multinode/Dockerfile.control -t gatewhale/control:dev . >/dev/null
	@mkdir -p $(RELEASE_OUT)/imagescan
	@status=0; for img in $(SCAN_IMAGES); do \
	  n=$$(echo $$img | cut -d@ -f1 | tr '/:' '__'); \
	  $(TRIVY) image --quiet --scanners vuln --format json --output $(RELEASE_OUT)/imagescan/$$n.json $$img || status=1; \
	  $(TRIVY) image --quiet --scanners vuln --severity HIGH,CRITICAL --ignore-unfixed --ignorefile deploy/imagescan/trivyignore.yaml --exit-code 1 $$img > $(RELEASE_OUT)/imagescan/$$n.txt 2>&1 || { status=1; echo "imagescan: $$img has fixable HIGH or CRITICAL findings (see $(RELEASE_OUT)/imagescan/$$n.txt)"; }; \
	done; echo "imagescan: exit $$status, reports in $(RELEASE_OUT)/imagescan"; exit $$status

notices-check: ## Fail if the committed THIRD_PARTY_NOTICES differs from the dependencies (run ui-install first)
	@mkdir -p $(RELEASE_OUT)
	@$(GO) run ./tools/release/cmd/sbom $(SBOM_FLAGS) -notices $(RELEASE_OUT)/THIRD_PARTY_NOTICES
	@diff -u THIRD_PARTY_NOTICES $(RELEASE_OUT)/THIRD_PARTY_NOTICES >/dev/null || { echo "THIRD_PARTY_NOTICES is stale; copy $(RELEASE_OUT)/THIRD_PARTY_NOTICES over it" >&2; exit 1; }
	@echo "notices-check: ok"

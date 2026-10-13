GO ?= go
GOFILES = $(shell find . -name '*.go' -not -path './vendor/*')

.PHONY: help fmt fmt-check vet test check-imports check-specs check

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

check: fmt-check vet check-imports check-specs test ## Run all pre-commit checks

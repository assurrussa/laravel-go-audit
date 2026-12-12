GOLANGCI_LINT_VERSION ?= v2.15.0
GOLANGCI_LINT_DIR := .cache/tools/golangci-lint/$(GOLANGCI_LINT_VERSION)
GOLANGCI_LINT ?= $(or $(wildcard $(GOLANGCI_LINT_DIR)/golangci-lint),golangci-lint)

.PHONY: check test consumer vet lint-install lint fmt fmt-check

check: fmt-check lint vet test consumer

lint-install:
	GOBIN="$(CURDIR)/$(GOLANGCI_LINT_DIR)" go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION)

lint:
	$(GOLANGCI_LINT) config verify
	$(GOLANGCI_LINT) run --timeout=5m ./...

fmt:
	$(GOLANGCI_LINT) fmt ./...

fmt-check:
	$(GOLANGCI_LINT) fmt --diff ./...

vet:
	go vet ./...

test:
	go test -race -count=1 ./...

consumer: test
	python3 scripts/test-consumer.py

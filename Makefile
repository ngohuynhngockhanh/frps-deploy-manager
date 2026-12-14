# frps-deploy-manager — build & tooling
#
# Go is bootstrapped locally into ~/go-sdk (no system install / no sudo).
# Run `make bootstrap-go` once if the toolchain is missing.

GO       ?= $(HOME)/go-sdk/bin/go
GOVER    ?= go1.26.5
BIN      := bin/frps-deploy-manager
PKG      := ./cmd/frps-deploy-manager

# Version stamped into the binary
VERSION  ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS  := -X main.version=$(VERSION)

export GOFLAGS ?=
export CGO_ENABLED = 0

# This host's pure-Go DNS resolver times out on the local stub resolver, so
# module fetching (tidy/get) must use the cgo resolver. Compiled binaries stay
# CGO_ENABLED=0 (static); only the go tooling's DNS uses cgo.
GET_ENV := CGO_ENABLED=1 GODEBUG=netdns=cgo

.PHONY: all build run test tidy fmt vet clean bootstrap-go build-frps build-fpmultiuser get ci test-race test-e2e-ui verify-live

all: build

## bootstrap-go: download the official Go toolchain into ~/go-sdk
bootstrap-go:
	@if [ ! -x "$(GO)" ]; then \
		echo "Downloading $(GOVER) into ~/go-sdk ..."; \
		tmp=$$(mktemp -d); \
		curl -fsSL -o $$tmp/go.tgz "https://go.dev/dl/$(GOVER).linux-amd64.tar.gz"; \
		rm -rf $(HOME)/go-sdk && mkdir -p $(HOME)/go-sdk; \
		tar -C $(HOME)/go-sdk --strip-components=1 -xzf $$tmp/go.tgz; \
		rm -rf $$tmp; \
	fi
	@$(GO) version

## build: compile the manager binary
build:
	@mkdir -p bin
	$(GO) build -trimpath -ldflags '$(LDFLAGS)' -o $(BIN) $(PKG)
	@echo "built $(BIN) ($(VERSION))"

## run: build + run on 127.0.0.1:2050
run: build
	./$(BIN)

## test: unit tests
test:
	$(GO) test ./...

## test-race: full race detector + uncached unit/integration suite
test-race:
	CGO_ENABLED=1 $(GO) test -race -count=1 ./...
	cd third_party/fp-multiuser && CGO_ENABLED=1 $(GO) test -race -count=1 ./...

NODE     ?= $(shell command -v node 2>/dev/null || ls -1 $(HOME)/.nvm/versions/node/*/bin/node 2>/dev/null | tail -n 1)

## test-e2e-ui: build binary and run Headless Chromium Playwright E2E suite
test-e2e-ui: build
	$(NODE) scripts/e2e-playwright.mjs

## ci: full local pre-acceptance CI gate (gofmt, vet, CSP/secret/Tailwind checks, race+coverage, Playwright E2E)
ci:
	GO="$(GO)" ./scripts/ci-check.sh

## verify-live: read-only production health, security headers, DB perms/integrity, and live :443 TLS check
verify-live:
	./scripts/verify-live.sh

tidy:
	$(GET_ENV) $(GO) mod tidy

## get: add a dependency, e.g. `make get PKG=modernc.org/sqlite@latest`
get:
	$(GET_ENV) $(GO) get $(PKG)

fmt:
	$(GO) fmt ./...

vet:
	$(GO) vet ./...

clean:
	rm -rf bin dist

## ui: rebuild the embedded Tailwind stylesheet from the input file.
## Downloads the Tailwind standalone CLI into .toolcache/ on first use.
TW := .toolcache/tailwindcss
ui:
	@if [ ! -x "$(TW)" ]; then \
		mkdir -p .toolcache; \
		echo "Downloading Tailwind standalone CLI ..."; \
		curl -fsSL -o $(TW) https://github.com/tailwindlabs/tailwindcss/releases/latest/download/tailwindcss-linux-x64; \
		chmod +x $(TW); \
	fi
	$(TW) -i internal/web/tailwind/input.css -o internal/web/static/tailwind.css --minify
	@echo "rebuilt internal/web/static/tailwind.css"

## build-frps: cross-compile frps (linux/amd64) from ~/ksp-frp into bin/
build-frps:
	@mkdir -p bin
	cd $(HOME)/ksp-frp && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
		$(GO) build -trimpath -o $(CURDIR)/bin/frps ./cmd/frps
	@echo "built bin/frps"

## build-fpmultiuser: cross-compile fp-multiuser (linux/amd64) from third_party/
build-fpmultiuser:
	@mkdir -p bin
	cd third_party/fp-multiuser && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
		$(GO) build -trimpath -o $(CURDIR)/bin/fp-multiuser ./cmd/fp-multiuser
	@echo "built bin/fp-multiuser"

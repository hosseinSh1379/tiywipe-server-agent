# TidyWipe Server Agent — developer and release tasks. Linux only (the agent uses Linux system calls).
#   make            vet + test + build
#   make check      everything CI runs (vet, staticcheck, tests, race detector, govulncheck, examples)
#   make release VERSION=1.0.0

GO        ?= go
BIN       ?= tidywipe
STATICCHECK ?= staticcheck
GOVULNCHECK ?= govulncheck
VERSION   ?= 0.0.0-dev

.PHONY: all build vet test race lint vuln examples check-examples check release clean

all: vet test build

build:
	CGO_ENABLED=0 $(GO) build -trimpath -o $(BIN) ./cmd/tidywipe

vet:
	$(GO) vet ./...

test:
	$(GO) test -count=1 ./...

race:
	$(GO) test -race -count=1 ./...

lint:
	$(STATICCHECK) ./...

vuln:
	$(GOVULNCHECK) ./...

# examples/ is generated from the binary (single source of truth): the commented configuration and the systemd
# units exactly as `tidywipe agent install` writes them, with every optional unit enabled.
examples: build
	@tmp=$$(mktemp -d) && trap 'rm -rf "$$tmp"' EXIT && \
	./$(BIN) agent install --root "$$tmp" --enable-auto-cleanup --enable-remote-cleanup >/dev/null && \
	rm -rf examples/systemd && mkdir -p examples/systemd && \
	cp "$$tmp"/etc/systemd/system/tidywipe-* examples/systemd/ && \
	cp internal/install/config.example.yaml examples/config.yaml && \
	echo "examples/ regenerated"

check-examples: build
	@tmp=$$(mktemp -d) && trap 'rm -rf "$$tmp"' EXIT && \
	./$(BIN) agent install --root "$$tmp" --enable-auto-cleanup --enable-remote-cleanup >/dev/null && \
	diff -ru examples/systemd "$$tmp/etc/systemd/system" && \
	diff -u examples/config.yaml internal/install/config.example.yaml && \
	echo "examples/ is up to date" || { echo "examples/ is stale: run 'make examples'"; exit 1; }

check: vet lint test race vuln check-examples

release:
	packaging/build-release.sh $(VERSION)

clean:
	rm -rf dist $(BIN)

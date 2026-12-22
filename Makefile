BINARY     = defensia-agent
BUILD_DIR  = build
CMD_PATH   = ./cmd/defensia-agent
VERSION    = 0.1.0
LDFLAGS    = -ldflags "-s -w -X main.version=$(VERSION)"

.PHONY: all build build-linux build-helper tidy test clean lab-build lab-up lab-down lab-reset lab-verify lab-test lab-attack lab-load

# LAB_VMS: VM name(s) for the lab-* targets; empty = all 8 fixed lab VMs
# (lab/matrix.sh). LAB_DOWN_ARGS: extra flags for lab-down (--all also
# deletes goldens, --panel also tears down the lab panel compose project).
LAB_VMS =
LAB_DOWN_ARGS =

# TARGET/LEG: target VM + leg for lab-attack (lab/attack.sh <target>
# <leg>). Defaults match the lab's one fixed attack target and the full
# ssh+web+mail run.
TARGET ?= debian12-nocsf
LEG ?= all

# LAB_ARCH: target arch for lab-build, derived from the host (OrbStack VMs
# follow the Mac's architecture; CI cross-compiles amd64 the same way).
LAB_ARCH ?= $(shell uname -m | sed -e 's/x86_64/amd64/' -e 's/aarch64/arm64/')

all: build

## build: compile for the current platform
build:
	go build $(LDFLAGS) -o $(BUILD_DIR)/$(BINARY) $(CMD_PATH)

## build-linux: cross-compile for Linux amd64 (for deployment)
build-linux:
	GOOS=linux GOARCH=amd64 go build $(LDFLAGS) \
		-o $(BUILD_DIR)/$(BINARY)-linux-amd64 $(CMD_PATH)

## build-linux-arm: cross-compile for Linux arm64
build-linux-arm:
	GOOS=linux GOARCH=arm64 go build $(LDFLAGS) \
		-o $(BUILD_DIR)/$(BINARY)-linux-arm64 $(CMD_PATH)

## build-helper: cross-compile the fanotify helper for Linux (amd64 + arm64)
#
# The helper is a second binary: the agent fetches it at runtime from
# /downloads/fanotify-helper-linux-<arch> and only when the file is absent, so
# a host that already has one keeps it across every agent update. Nothing in
# this repo built it before, which is why the published copy predates the
# protocol it now has to speak — rebuild and republish BOTH arches whenever
# internal/fanwire changes.
build-helper:
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build $(LDFLAGS) \
		-o $(BUILD_DIR)/fanotify-helper-linux-amd64 ./internal/malware/fanotify_helper
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build $(LDFLAGS) \
		-o $(BUILD_DIR)/fanotify-helper-linux-arm64 ./internal/malware/fanotify_helper

## tidy: download deps and tidy go.mod
tidy:
	go mod tidy

## test: run all tests
test:
	go test ./...

## clean: remove build artifacts
clean:
	rm -rf $(BUILD_DIR)

## install: install to /usr/local/bin (requires root)
install: build-linux
	install -m 0755 $(BUILD_DIR)/$(BINARY)-linux-amd64 /usr/local/bin/$(BINARY)

help:
	@grep -E '^## ' Makefile | sed 's/## //'

## lab-build: build agent + integration test binaries for the lab VMs (linux/$(LAB_ARCH))
lab-build:
	GOOS=linux GOARCH=$(LAB_ARCH) CGO_ENABLED=0 go build -o $(BUILD_DIR)/defensia-agent-linux-$(LAB_ARCH) $(CMD_PATH)
	GOOS=linux GOARCH=$(LAB_ARCH) CGO_ENABLED=0 go test -c -tags integration -o $(BUILD_DIR)/integration-linux-$(LAB_ARCH).test ./test/integration

## lab-up: create/start the CSF test lab (OrbStack); idempotent
lab-up: lab-build
	lab/up.sh $(LAB_VMS)

## lab-down: delete lab VMs (LAB_DOWN_ARGS=--all also goldens, --panel stops lab panel)
lab-down:
	lab/down.sh $(LAB_DOWN_ARGS) $(LAB_VMS)

## lab-reset: restore lab VMs from their golden clones
lab-reset: lab-build
	lab/reset.sh $(LAB_VMS)

## lab-verify: health gate for the lab; non-zero if the lab is broken
lab-verify:
	lab/verify.sh $(LAB_VMS)

## lab-test: run integration suites in every lab VM; report in lab/reports/; non-zero on any failure
lab-test: lab-build
	lab/test.sh $(LAB_VMS)

## lab-attack: send real SSH/WordPress/IMAP brute-force traffic from lab-attacker against TARGET (default debian12-nocsf), leg LEG (default all)
lab-attack:
	lab/attack.sh $(TARGET) $(LEG)

## lab-load: AGG-05 load proof — replay one virtual server-day (lab/load/profile.json) through debian12-nocsf aggregation off/on/burst, report in lab/reports/
lab-load:
	lab/load/run.sh

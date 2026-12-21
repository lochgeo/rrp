VERSION ?= dev
COMMIT ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
BUILD_DATE ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)

GORP_LAB ?= ../gorp-lab
RRP_BIN := $(CURDIR)/target/release/rrp

.PHONY: build test fmt clippy check lab-up lab-down e2e benchmark

build:
	RRP_VERSION=$(VERSION) RRP_COMMIT=$(COMMIT) RRP_BUILD_DATE=$(BUILD_DATE) cargo build --release

test:
	cargo test

fmt:
	cargo fmt

clippy:
	cargo clippy --all-targets

check: clippy test

lab-up: build
	$(MAKE) -C $(GORP_LAB) lab-up GORP_BIN=$(RRP_BIN)

lab-down:
	$(MAKE) -C $(GORP_LAB) lab-down

e2e:
	$(MAKE) -C $(GORP_LAB) e2e GORP_BIN=$(RRP_BIN)

benchmark:
	$(MAKE) -C $(GORP_LAB) benchmark

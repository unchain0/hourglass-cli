# Hourglass automation Makefile (Rust)

.PHONY: all build build-cli build-save-tokens build-token-refresh build-setup-auth build-hourglass test test-short clean lint fmt fmt-check parity ci ci-local help run run-once save-tokens token-refresh setup-auth copy-to-vps copy-to-vps-password docker-build docker-run docker-compose-up docker-compose-down docker-auth-bootstrap

CARGO ?= cargo
BUILD_DIR ?= target/release
DOCKER_IMAGE=hourglass-rejections-cli
APP_VERSION?=dev
GIT_COMMIT?=$(shell git rev-parse --short=12 HEAD 2>/dev/null || echo unknown)

all: clean fmt-check lint test build

## help: Show this help message
help:
	@echo "Available targets:"
	@grep -E '^##' $(MAKEFILE_LIST) | sed 's/## //'

## build: Build all binaries
build: build-cli build-save-tokens build-token-refresh build-setup-auth build-hourglass

## build-cli: Build the main cli binary
build-cli:
	@echo "Building cli..."
	$(CARGO) build --release --locked --bin cli

## build-save-tokens: Build the save-tokens utility
build-save-tokens:
	@echo "Building save-tokens..."
	$(CARGO) build --release --locked --bin save-tokens

## build-token-refresh: Build the token-refresh utility
build-token-refresh:
	@echo "Building token-refresh..."
	$(CARGO) build --release --locked --bin token-refresh

## build-setup-auth: Build the setup-auth utility
build-setup-auth:
	@echo "Building setup-auth..."
	$(CARGO) build --release --locked --bin setup-auth

## build-hourglass: Build the hourglass CLI
build-hourglass:
	@echo "Building hourglass..."
	$(CARGO) build --release --locked --bin hourglass

## test: Run all workspace tests
test:
	@echo "Running tests..."
	$(CARGO) test --workspace --locked

## test-short: Run library and binary unit tests only
test-short:
	@echo "Running unit tests (short)..."
	$(CARGO) test --workspace --locked --lib --bins

## fmt: Format Rust code
fmt:
	$(CARGO) fmt --all

## fmt-check: Check Rust formatting without modifying files
fmt-check:
	$(CARGO) fmt --all -- --check

## lint: Run clippy on all targets
lint:
	$(CARGO) clippy --workspace --all-targets --locked -- -D warnings

## parity: Verify generated API registry against the measured catalog
parity:
	$(CARGO) xtask parity check

## ci: Run all CI checks
ci: fmt-check lint test parity build

## ci-local: Run CI checks locally
ci-local: fmt-check lint test build parity

## clean: Clean build artifacts
clean:
	$(CARGO) clean
	rm -f parity.json coverage.out coverage.html

## run: Run the daemon
run:
	$(CARGO) run --release --locked --bin cli

## run-once: Run once mode
run-once:
	$(CARGO) run --release --locked --bin cli -- -once

## save-tokens: Authenticate and save tokens for immediate/manual VPS use
save-tokens:
	$(CARGO) run --release --locked --bin save-tokens

## token-refresh: Try to refresh tokens automatically
token-refresh:
	$(CARGO) run --release --locked --bin token-refresh

## setup-auth: Provision tokens + WebAuthn credentials for automatic renewal
setup-auth:
	$(CARGO) run --release --locked --bin setup-auth

## copy-to-vps: Copy tokens and WebAuthn credentials to a VPS using SSH keys
## Usage: make copy-to-vps VPS=user@your-vps.com
copy-to-vps:
	@if [ -z "$(VPS)" ]; then \
		echo "Usage: make copy-to-vps VPS=user@your-vps.com"; \
		echo ""; \
		echo "If your VPS uses password authentication, use: make copy-to-vps-password"; \
		exit 1; \
	fi
	@echo "Copying authentication files to $(VPS)..."
	@ssh "$(VPS)" 'install -d -m 700 ~/.hourglass-cli' && \
		scp ~/.hourglass-cli/auth-tokens.json ~/.hourglass-cli/webauthn-credentials.json "$(VPS):~/.hourglass-cli/" || \
		(echo "❌ copy failed!" && echo "For password auth, use: make copy-to-vps-password VPS=$(VPS)" && exit 1)

## copy-to-vps-password: Copy tokens to VPS with password (interactive)
## Usage: make copy-to-vps-password VPS=user@your-vps.com
copy-to-vps-password:
	@if [ -z "$(VPS)" ]; then \
		echo "=== VPS with Password Authentication ==="; \
		echo ""; \
		echo "Usage: make copy-to-vps-password VPS=user@your-vps.com"; \
		echo ""; \
		echo "Options for VPS with password auth:"; \
		echo ""; \
		echo "1. METHOD: SSH key setup (RECOMMENDED - do once)"; \
		echo "   ssh-copy-id user@your-vps.com"; \
		echo "   # Then use: make copy-to-vps VPS=user@your-vps.com"; \
		echo ""; \
		echo "2. METHOD: use this target with the VPS address"; \
		echo "   make copy-to-vps-password VPS=user@your-vps.com"; \
		echo ""; \
		exit 1; \
	fi
	@echo "=== Copying to $(VPS) with password auth ==="
	@echo "You will be prompted for your VPS password..."
	@echo ""
	@ssh "$(VPS)" 'install -d -m 700 ~/.hourglass-cli'
	@scp ~/.hourglass-cli/auth-tokens.json ~/.hourglass-cli/webauthn-credentials.json "$(VPS):~/.hourglass-cli/"

## docker-build: Build Docker image
docker-build:
	@echo "Building Docker image..."
	docker build --pull --build-arg APP_VERSION=$(APP_VERSION) --build-arg VCS_REF=$(GIT_COMMIT) -t $(DOCKER_IMAGE):$(APP_VERSION) .

## docker-run: Run Docker container
docker-run:
	@echo "Running Docker container..."
	docker run --rm -it --env-file .env $(DOCKER_IMAGE):$(APP_VERSION)

## docker-compose-up: Start with Docker Compose
docker-compose-up:
	@echo "Starting with Docker Compose..."
	APP_VERSION=$(APP_VERSION) GIT_COMMIT=$(GIT_COMMIT) docker compose up -d --build

## docker-compose-down: Stop Docker Compose
docker-compose-down:
	docker compose down

## docker-auth-bootstrap: Import locally generated authentication into the Compose volume
## Usage: make docker-auth-bootstrap AUTH_SOURCE_DIR=$$HOME/.hourglass-cli
docker-auth-bootstrap:
	@test -n "$(AUTH_SOURCE_DIR)" || (echo "AUTH_SOURCE_DIR is required" && exit 1)
	AUTH_SOURCE_DIR="$(AUTH_SOURCE_DIR)" docker compose --profile bootstrap run --rm auth-bootstrap

.DEFAULT_GOAL := help

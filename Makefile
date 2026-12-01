# IMTREX development & maintenance Makefile.
#
# Automatically selects macOS native containers (`container` CLI) on Darwin and
# `docker` on all other platforms. Override with `CONTAINER_CLI=docker` if needed.

SHELL := /usr/bin/env bash
.DEFAULT_GOAL := help

# Load optional .env overrides without failing when absent.
ifneq (,$(wildcard .env))
  include .env
  export
endif

UNAME_S := $(shell uname -s)
ifeq ($(UNAME_S),Darwin)
  CONTAINER_CLI ?= container
else
  CONTAINER_CLI ?= docker
endif

DEV_NETWORK ?= imtrex-dev
DEV_PG_CONTAINER ?= imtrex-dev-postgres
DEV_BACKEND_CONTAINER ?= imtrex-dev-backend
DEV_FRONTEND_CONTAINER ?= imtrex-dev-frontend

DEV_PG_VOLUME ?= imtrex-dev-pgdata
DEV_GOMOD_VOLUME ?= imtrex-dev-gomod
DEV_GOBUILD_VOLUME ?= imtrex-dev-gobuild
DEV_WEB_MODULES_VOLUME ?= imtrex-dev-web-modules

POSTGRES_IMAGE ?= postgres:16-alpine
GO_DEV_IMAGE ?= golang:1.26-bookworm
NODE_DEV_IMAGE ?= node:22-bookworm-slim

POSTGRES_USER ?= imtrex
POSTGRES_PASSWORD ?= imtrex
POSTGRES_DB ?= imtrex

DEV_PG_PORT ?= 5433
DEV_API_PORT ?= 8787
DEV_PROXY_PORT ?= 8788
DEV_WEB_PORT ?= 5173
DEV_MEMORY ?= 2G

# macOS `container` defaults to 1 GiB per micro-VM, which is tight for Go builds and Next.js dev.
ifeq ($(CONTAINER_CLI),container)
  DEV_RUNTIME_FLAGS := -m $(DEV_MEMORY)
else
  DEV_RUNTIME_FLAGS :=
endif

.PHONY: help development development-up development-down development-status \
        development-logs development-backend development-frontend development-postgres \
        _dev-preflight _dev-network _dev-volumes test

help: ## Show available make targets
	@echo "Runtime: $(CONTAINER_CLI) (OS: $(UNAME_S))"
	@echo ""
	@awk 'BEGIN {FS = ":.*## "} /^[a-zA-Z0-9_-]+:.*## / {printf "  make %-22s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

development: development-up ## Start PostgreSQL, Go backend, and Next.js frontend in dev containers

development-up: _dev-preflight _dev-network _dev-volumes development-postgres development-backend development-frontend ## Spin up all development containers
	@echo ""
	@echo "[dev] runtime:  $(CONTAINER_CLI) ($(UNAME_S))"
	@echo "[dev] frontend: http://localhost:$(DEV_WEB_PORT)"
	@echo "[dev] backend:  http://localhost:$(DEV_API_PORT)"
	@echo "[dev] proxy:    http://127.0.0.1:$(DEV_PROXY_PORT)"
	@echo "[dev] postgres: postgres://$(POSTGRES_USER)@127.0.0.1:$(DEV_PG_PORT)/$(POSTGRES_DB)"
	@echo "[dev] stop all: make development-down"

_dev-preflight:
	@command -v "$(CONTAINER_CLI)" >/dev/null 2>&1 || { \
		echo "[dev] '$(CONTAINER_CLI)' not found in PATH."; \
		if [ "$(UNAME_S)" = "Darwin" ] && [ "$(CONTAINER_CLI)" = "container" ]; then \
			echo "[dev] Install Apple's container CLI or run with CONTAINER_CLI=docker."; \
		fi; \
		exit 1; \
	}
	@if [ "$(CONTAINER_CLI)" = "container" ]; then \
		container system status >/dev/null 2>&1 || container system start; \
	fi

_dev-network: _dev-preflight
	@$(CONTAINER_CLI) network inspect "$(DEV_NETWORK)" >/dev/null 2>&1 || \
		$(CONTAINER_CLI) network create "$(DEV_NETWORK)"

_dev-volumes: _dev-preflight
	@for vol in "$(DEV_PG_VOLUME)" "$(DEV_GOMOD_VOLUME)" "$(DEV_GOBUILD_VOLUME)" "$(DEV_WEB_MODULES_VOLUME)"; do \
		$(CONTAINER_CLI) volume inspect "$$vol" >/dev/null 2>&1 || $(CONTAINER_CLI) volume create "$$vol"; \
	done

development-postgres: _dev-network _dev-volumes ## Start or restart the PostgreSQL dev container
	@$(CONTAINER_CLI) rm -f "$(DEV_PG_CONTAINER)" >/dev/null 2>&1 || true
	@$(CONTAINER_CLI) run -d \
		--name "$(DEV_PG_CONTAINER)" \
		--network "$(DEV_NETWORK)" \
		-e POSTGRES_USER="$(POSTGRES_USER)" \
		-e POSTGRES_PASSWORD="$(POSTGRES_PASSWORD)" \
		-e POSTGRES_DB="$(POSTGRES_DB)" \
		-p "127.0.0.1:$(DEV_PG_PORT):5432" \
		-v "$(DEV_PG_VOLUME):/var/lib/postgresql/data" \
		"$(POSTGRES_IMAGE)"
	@echo "[dev] waiting for PostgreSQL..."
	@for attempt in $$(seq 1 30); do \
		if $(CONTAINER_CLI) exec "$(DEV_PG_CONTAINER)" pg_isready -U "$(POSTGRES_USER)" -d "$(POSTGRES_DB)" >/dev/null 2>&1; then \
			exit 0; \
		fi; \
		sleep 1; \
	done; \
	echo "[dev] PostgreSQL did not become ready in time" >&2; exit 1

development-backend: _dev-network _dev-volumes ## Start or restart the Go backend dev container
	@pg_host="$(DEV_PG_CONTAINER)"; \
	if [ "$(CONTAINER_CLI)" = "container" ]; then \
		pg_host=$$($(CONTAINER_CLI) inspect "$(DEV_PG_CONTAINER)" | python3 -c "import json,sys; n=json.load(sys.stdin)[0].get('networks',[{}])[0]; print((n.get('ipv4Address') or n.get('address','')).split('/')[0])"); \
		[ -n "$$pg_host" ] || { echo "[dev] could not resolve $(DEV_PG_CONTAINER) IP; run make development-postgres first" >&2; exit 1; }; \
	fi; \
	$(CONTAINER_CLI) rm -f "$(DEV_BACKEND_CONTAINER)" >/dev/null 2>&1 || true; \
	$(CONTAINER_CLI) run -d \
		--name "$(DEV_BACKEND_CONTAINER)" \
		--network "$(DEV_NETWORK)" \
		$(DEV_RUNTIME_FLAGS) \
		-w /workspace \
		-p "$(DEV_API_PORT):8787" \
		-p "127.0.0.1:$(DEV_PROXY_PORT):8788" \
		-e "IMTREX_PG_DSN=postgres://$(POSTGRES_USER):$(POSTGRES_PASSWORD)@$${pg_host}:5432/$(POSTGRES_DB)?sslmode=disable" \
		-e "GOTOOLCHAIN=auto" \
		-e "ANTHROPIC_API_KEY=$${ANTHROPIC_API_KEY:-}" \
		-e "OPENAI_API_KEY=$${OPENAI_API_KEY:-}" \
		-e "IMTREX_LLM_PROVIDER=$${IMTREX_LLM_PROVIDER:-}" \
		-e "IMTREX_LLM_MODEL=$${IMTREX_LLM_MODEL:-}" \
		-e "IMTREX_LLM_BASE_URL=$${IMTREX_LLM_BASE_URL:-}" \
		-e "IMTREX_LLM_PROXY=$${IMTREX_LLM_PROXY:-}" \
		-v "$(CURDIR):/workspace" \
		-v "$(DEV_GOMOD_VOLUME):/go/pkg/mod" \
		-v "$(DEV_GOBUILD_VOLUME):/root/.cache/go-build" \
		"$(GO_DEV_IMAGE)" \
		go run ./cmd/imtrex -addr :8787 -proxy 0.0.0.0:8788

development-frontend: _dev-network _dev-volumes ## Start or restart the Next.js frontend dev container
	@backend_host="$(DEV_BACKEND_CONTAINER)"; \
	if [ "$(CONTAINER_CLI)" = "container" ]; then \
		backend_host=$$($(CONTAINER_CLI) inspect "$(DEV_BACKEND_CONTAINER)" | python3 -c "import json,sys; n=json.load(sys.stdin)[0].get('networks',[{}])[0]; print((n.get('ipv4Address') or n.get('address','')).split('/')[0])"); \
		[ -n "$$backend_host" ] || { echo "[dev] could not resolve $(DEV_BACKEND_CONTAINER) IP; run make development-backend first" >&2; exit 1; }; \
	fi; \
	$(CONTAINER_CLI) rm -f "$(DEV_FRONTEND_CONTAINER)" >/dev/null 2>&1 || true; \
	$(CONTAINER_CLI) run -d \
		--name "$(DEV_FRONTEND_CONTAINER)" \
		--network "$(DEV_NETWORK)" \
		$(DEV_RUNTIME_FLAGS) \
		-w /workspace/web \
		-p "$(DEV_WEB_PORT):5173" \
		-e "IMTREX_API=http://$${backend_host}:8787" \
		-e "HOSTNAME=0.0.0.0" \
		-e "PORT=5173" \
		-v "$(CURDIR)/web:/workspace/web" \
		-v "$(DEV_WEB_MODULES_VOLUME):/workspace/web/node_modules" \
		"$(NODE_DEV_IMAGE)" \
		sh -c 'lock_hash=$$(sha256sum package-lock.json | cut -d" " -f1); if [ ! -f node_modules/.lock.sha256 ] || [ "$$(cat node_modules/.lock.sha256)" != "$$lock_hash" ]; then npm ci && echo "$$lock_hash" > node_modules/.lock.sha256; fi && npx next dev -H 0.0.0.0 -p 5173'

development-down: ## Stop and remove all development containers (preserves volumes)
	@for name in "$(DEV_FRONTEND_CONTAINER)" "$(DEV_BACKEND_CONTAINER)" "$(DEV_PG_CONTAINER)"; do \
		$(CONTAINER_CLI) rm -f "$$name" >/dev/null 2>&1 || true; \
	done
	@echo "[dev] stopped development containers (runtime: $(CONTAINER_CLI))"

development-status: ## List running development containers
	@if [ "$(CONTAINER_CLI)" = "container" ]; then \
		container ls; \
	else \
		docker ps --filter "name=imtrex-dev-"; \
	fi

development-logs: ## Show recent logs from backend and frontend dev containers
	@if [ "$(CONTAINER_CLI)" = "container" ]; then \
		echo "=== $(DEV_BACKEND_CONTAINER) ==="; \
		$(CONTAINER_CLI) logs -n 50 "$(DEV_BACKEND_CONTAINER)" 2>&1 || true; \
		echo "=== $(DEV_FRONTEND_CONTAINER) ==="; \
		$(CONTAINER_CLI) logs -n 50 "$(DEV_FRONTEND_CONTAINER)" 2>&1 || true; \
	else \
		echo "=== $(DEV_BACKEND_CONTAINER) ==="; \
		$(CONTAINER_CLI) logs --tail 50 "$(DEV_BACKEND_CONTAINER)" 2>&1 || true; \
		echo "=== $(DEV_FRONTEND_CONTAINER) ==="; \
		$(CONTAINER_CLI) logs --tail 50 "$(DEV_FRONTEND_CONTAINER)" 2>&1 || true; \
	fi

test: ## Run Go unit tests
	go test ./...

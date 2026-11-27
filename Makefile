SHELL := /bin/sh
COMPOSE := docker compose -f infra/docker-compose.yml --env-file .env --project-name sentinelforge
UV := uv
PNPM := pnpm

.DEFAULT_GOAL := help

.PHONY: help up down logs ps build migrate seed test test-api test-worker test-shared test-web lint lint-api lint-web typecheck fmt secrets clean doctor

help: ## Show available targets
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2}'

up: ## Boot the full stack (db, redis, minio, api, worker, web) and wait for health
	$(COMPOSE) up -d --build --wait

down: ## Stop the stack
	$(COMPOSE) down

logs: ## Tail logs for every service
	$(COMPOSE) logs -f --tail=200

ps: ## Show service state
	$(COMPOSE) ps

build: ## Rebuild images
	$(COMPOSE) build

migrate: ## Apply database migrations
	$(COMPOSE) exec -T api alembic upgrade head

seed: ## Load the synthetic seed corpus
	$(COMPOSE) exec -T api python -m sentinelforge_api.seed

test: test-api test-worker test-shared test-web ## Run every test suite

test-api: ## Run api tests
	cd apps/api && $(UV) run --extra dev pytest -q

test-worker: ## Run worker tests
	cd apps/worker && $(UV) run --extra dev pytest -q

test-shared: ## Run shared schema tests
	cd packages/shared && $(UV) run --extra dev pytest -q

test-web: ## Run web tests
	$(PNPM) --filter @sentinelforge/web test

lint: lint-api lint-web ## Lint everything

lint-api: ## Lint python
	cd apps/api && $(UV) run --extra dev ruff check .
	cd apps/worker && $(UV) run --extra dev ruff check .
	cd packages/shared && $(UV) run --extra dev ruff check .

lint-web: ## Lint typescript
	$(PNPM) --filter @sentinelforge/web lint

typecheck: ## Typecheck python and typescript
	cd apps/api && $(UV) run --extra dev mypy sentinelforge_api
	cd apps/worker && $(UV) run --extra dev mypy sentinelforge_worker
	cd packages/shared && $(UV) run --extra dev mypy sentinelforge_shared
	$(PNPM) --filter @sentinelforge/web typecheck

fmt: ## Format everything
	cd apps/api && $(UV) run --extra dev ruff format .
	cd apps/worker && $(UV) run --extra dev ruff format .
	cd packages/shared && $(UV) run --extra dev ruff format .
	$(PNPM) --filter @sentinelforge/web format

secrets: ## Scan the working tree for committed secrets
	gitleaks detect --no-git --redact --source . --config .gitleaks.toml

clean: ## Stop the stack and delete volumes and build output
	$(COMPOSE) down -v --remove-orphans
	rm -rf apps/web/.next apps/web/node_modules node_modules

doctor: ## Check local prerequisites
	@docker --version
	@docker compose version
	@node --version
	@$(PNPM) --version
	@$(UV) --version

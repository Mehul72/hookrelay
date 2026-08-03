SHELL := /bin/bash
.DEFAULT_GOAL := help

COMPOSE  := docker compose
GO       := go
API      := http://localhost:8080

# Integration, e2e and fault tests need real infrastructure. These point at the
# Compose services from the host.
TEST_ENV := \
	HOOKRELAY_ENV=development \
	HOOKRELAY_DATABASE_URL=postgres://hookrelay:hookrelay@localhost:5432/hookrelay_test?sslmode=disable \
	HOOKRELAY_KAFKA_BROKERS=localhost:29092 \
	HOOKRELAY_REDIS_ADDR=localhost:6379 \
	HOOKRELAY_MASTER_KEY=$$(cat .env 2>/dev/null | grep '^HOOKRELAY_MASTER_KEY=' | cut -d= -f2) \
	HOOKRELAY_ALLOW_PRIVATE_NETWORKS=true \
	HOOKRELAY_ALLOW_INSECURE_HTTP=true

.PHONY: help
help: ## Show available targets
	@grep -hE '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) \
		| awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-18s\033[0m %s\n", $$1, $$2}'

.PHONY: setup
setup: ## Generate .env with a fresh master key and download Go modules
	@if [ ! -f .env ]; then \
		cp .env.example .env; \
		key=$$(openssl rand -hex 32); \
		if [[ "$$OSTYPE" == "darwin"* ]]; then \
			sed -i '' "s/^HOOKRELAY_MASTER_KEY=.*/HOOKRELAY_MASTER_KEY=$$key/" .env; \
		else \
			sed -i "s/^HOOKRELAY_MASTER_KEY=.*/HOOKRELAY_MASTER_KEY=$$key/" .env; \
		fi; \
		echo "Created .env with a freshly generated HOOKRELAY_MASTER_KEY."; \
	else \
		echo ".env already exists; leaving it alone."; \
	fi
	@$(GO) mod download
	@echo "Setup complete. Next: make up"

.PHONY: up
up: setup ## Build images and start the full environment
	$(COMPOSE) up -d --build
	@echo "Waiting for the API to report ready..."
	@for i in $$(seq 1 60); do \
		if curl -fsS $(API)/health/ready >/dev/null 2>&1; then echo "API ready."; exit 0; fi; \
		sleep 2; \
	done; \
	echo "API did not become ready in time."; $(COMPOSE) ps; exit 1

.PHONY: down
down: ## Stop everything and remove volumes
	$(COMPOSE) down -v --remove-orphans

.PHONY: logs
logs: ## Tail service logs
	$(COMPOSE) logs -f --tail=100

.PHONY: seed
seed: ## Create a dev tenant and print its API key once
	@set -a; . ./.env; set +a; \
	HOOKRELAY_DATABASE_URL=postgres://hookrelay:hookrelay@localhost:5432/hookrelay?sslmode=disable \
	$(GO) run ./cmd/seed -name dev-tenant

.PHONY: demo
demo: ## Full failure/retry/dead-letter/replay walkthrough against a live stack
	@./scripts/demo.sh

.PHONY: test
test: ## Unit tests, with and without the race detector
	$(GO) test ./...
	$(GO) test -race ./internal/... ./cmd/...

.PHONY: test-integration
test-integration: testdb ## Integration tests against real Postgres, Kafka and Redis
	@set -a; . ./.env; set +a; env $(TEST_ENV) $(GO) test -race -tags=integration -count=1 -timeout=15m ./tests/integration/...

.PHONY: test-e2e
test-e2e: testdb ## End-to-end test: API -> outbox -> Kafka -> worker -> receiver
	@set -a; . ./.env; set +a; env $(TEST_ENV) $(GO) test -tags=e2e -count=1 -timeout=15m ./tests/e2e/...

.PHONY: test-fault
test-fault: testdb ## Fault-injection tests (crashes, outages, duplicates, leases)
	@set -a; . ./.env; set +a; env $(TEST_ENV) $(GO) test -tags=fault -count=1 -timeout=25m -v ./tests/fault/...

.PHONY: testdb
testdb: ## Create the hookrelay_test database if it does not exist
	@docker exec hookrelay-postgres-1 psql -U hookrelay -d hookrelay -tc \
		"SELECT 1 FROM pg_database WHERE datname='hookrelay_test'" | grep -q 1 || \
	docker exec hookrelay-postgres-1 psql -U hookrelay -d hookrelay -c \
		"CREATE DATABASE hookrelay_test" >/dev/null
	@echo "Test database ready."

.PHONY: benchmark
benchmark: ## Run all four benchmark profiles and write a report
	@./scripts/benchmark.sh

.PHONY: fmt
fmt: ## Format all Go source
	gofmt -w ./cmd ./internal ./migrations ./tests ./benchmarks

.PHONY: lint
lint: ## gofmt check, go vet and staticcheck
	@out=$$(gofmt -l ./cmd ./internal ./migrations ./tests ./benchmarks); \
	if [ -n "$$out" ]; then echo "gofmt needed on:"; echo "$$out"; exit 1; fi
	$(GO) vet ./...
	@if command -v staticcheck >/dev/null 2>&1; then staticcheck ./...; \
	else echo "staticcheck not installed; skipping (CI installs it)"; fi

.PHONY: metrics
metrics: ## Print where metrics are exposed
	@echo "api               $(API)/metrics"
	@echo "outbox-publisher  internal :9101 (replicated; use docker compose exec)"
	@echo "delivery-worker   (internal :9102; docker compose exec delivery-worker ...)"
	@echo "retry-scheduler   http://localhost:9103/metrics"

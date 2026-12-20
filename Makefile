.DEFAULT_GOAL := help
COMPOSE ?= $(shell if docker compose version >/dev/null 2>&1; then echo 'docker compose'; else echo docker-compose; fi)
GO ?= go
SERVICES := gateway auth secrets notification

.PHONY: help init config build up down restart ps logs test smoke \
	db-status db-promote db-rejoin backup restore demo-db-failover demo-mq-failover demo-backup \
	loadtest loadtest-smoke rbac-check acl-check waf-check waf-reload kibana-setup \
	demo-bruteforce demo-outage tls-status tls-rotate tls-revoke tls-crl

help: ## Show available commands
	@awk 'BEGIN {FS = ":.*##"} /^[a-zA-Z_-]+:.*##/ {printf "%-18s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

init: ## Generate missing local keys, passwords and .env
	@sh scripts/init.sh

config: init ## Validate the unified Compose configuration
	$(COMPOSE) config --quiet

build: init ## Build all four application images
	$(COMPOSE) build

up: init ## Build and start the whole stack (app, WAF, HAProxy, monitoring, ELK)
	$(COMPOSE) up -d --build --wait --wait-timeout 600
	@COMPOSE='$(COMPOSE)' sh scripts/kibana_setup.sh

down: ## Stop the unified stack, preserving volumes and keys
	$(COMPOSE) down

restart: ## Restart the unified stack
	$(COMPOSE) restart

ps: ## Show all components and healthchecks
	$(COMPOSE) ps

logs: ## Follow logs; optionally pass SERVICE=gateway
	$(COMPOSE) logs -f $(SERVICE)

test: ## Run vet and race tests in each Go module
	@set -e; for service in $(SERVICES); do \
		(cd "$$service" && $(GO) vet ./... && env NOTIFICATION_IT_RABBITMQ_URL= $(GO) test -race ./...); \
	done

smoke: up ## Check real registration, secrets, access decisions and email delivery
	$(COMPOSE) run --rm --no-deps tools python scripts/smoke.py


db-status: ## Show secrets_db node roles and replication state
	@COMPOSE='$(COMPOSE)' sh scripts/db.sh status

db-promote: ## Fail over secrets_db: promote the standby and fence the old primary
	@COMPOSE='$(COMPOSE)' sh scripts/db.sh promote

db-rejoin: ## Return the fenced secrets_db node to the cluster as a standby
	@COMPOSE='$(COMPOSE)' sh scripts/db.sh rejoin

backup: ## Dump both databases into backups/ with verification and retention
	@COMPOSE='$(COMPOSE)' sh scripts/backup.sh

restore: ## Restore a database from a dump: make restore FILE=backups/secrets_db-....dump
	@COMPOSE='$(COMPOSE)' sh scripts/restore.sh '$(FILE)'

demo-db-failover: ## Demo: kill the secrets_db primary, promote the standby, rejoin
	@COMPOSE='$(COMPOSE)' python3 scripts/reliability_demo.py db

demo-mq-failover: ## Demo: kill the RabbitMQ queue leader, deliver through the rest
	@COMPOSE='$(COMPOSE)' python3 scripts/reliability_demo.py mq

demo-backup: ## Demo: back up, lose data, restore from the backup
	@COMPOSE='$(COMPOSE)' python3 scripts/reliability_demo.py backup

# ---- 6: балансировка и нагрузочное тестирование ----
LOADTEST_PROFILE ?= load
loadtest: ## Load test via WAF -> HAProxy -> 3 gateways (LOADTEST_PROFILE=smoke|load|stress)
	@mkdir -p loadtest/results
	$(COMPOSE) run --rm --no-deps --user "$$(id -u):$$(id -g)" -v "$(CURDIR)/loadtest/results:/results" k6 run \
		-e PROFILE=$(LOADTEST_PROFILE) --summary-export=/results/summary-$(LOADTEST_PROFILE).json \
		-o experimental-prometheus-rw --tag testid=$(LOADTEST_PROFILE)-$$(date +%Y%m%d-%H%M%S) /scripts/k6.js

loadtest-smoke: ## Short 30-second load test run
	@$(MAKE) --no-print-directory loadtest LOADTEST_PROFILE=smoke

# ---- 7-8: RBAC, ACL, TLS, WAF ----
rbac-check: ## Check the RBAC role/permission matrix through the real API
	$(COMPOSE) run --rm --no-deps -v "$(CURDIR)/.secrets/admin_password:/run/secrets/admin_password:ro" \
		-e ADMIN_EMAIL="$$(sed -n 's/^ADMIN_EMAIL=//p' .env | tail -n 1)" tools python scripts/rbac_check.py

acl-check: ## Check the IP ACL: a denylisted client gets 403 ip_blocked
	@COMPOSE='$(COMPOSE)' sh scripts/acl_check.sh

waf-check: ## Check TLS and the WAF rules (rate limit, scanners, service paths, CRS)
	python3 scripts/waf_check.py

waf-reload: ## Reload WAF configuration and certificates without downtime
	$(COMPOSE) exec -T waf nginx -t
	$(COMPOSE) exec -T waf nginx -s reload

tls-status: ## Show the server certificate, CRL and revoked certificates
	@sh scripts/tls.sh status

tls-rotate: ## Planned replacement: new key and certificate, WAF reload
	@COMPOSE='$(COMPOSE)' sh scripts/tls.sh rotate

tls-revoke: ## Compromise: revoke the current certificate (or SERIAL=...), publish CRL, replace
	@COMPOSE='$(COMPOSE)' sh scripts/tls.sh revoke $(SERIAL)

tls-crl: ## Re-issue the CRL (valid for 30 days)
	@sh scripts/tls.sh crl

# ---- 10: мониторинг ИБ ----
kibana-setup: ## Create the Kibana data view and saved security searches
	@COMPOSE='$(COMPOSE)' sh scripts/kibana_setup.sh

demo-bruteforce: ## Warning demo: password guessing from one IP -> ElastAlert email
	@COMPOSE='$(COMPOSE)' python3 scripts/siem_demo.py bruteforce

demo-outage: ## Alert demo: all auth replicas down -> 5xx + HAProxy alert emails
	@COMPOSE='$(COMPOSE)' python3 scripts/siem_demo.py outage

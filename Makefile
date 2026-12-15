# Developer entry points for the repository: the Python harness (harness/) and the Laravel web app (web/).
#
# Two conventions are deliberate:
#
# * every Python invocation goes through the project venv by explicit path, so a target can never
#   silently pick up a different interpreter (or a system package) and produce a "works on my
#   machine" result;
# * the signed scope record and the keypair live *outside* the repository
#   ($(SCOPE_DIR)). The authorisation artefact must not sit in the tree the agent can write to,
#   otherwise "signed scope" would only mean "a file the agent could rewrite along with the rest".

SHELL := /bin/bash

REPO_ROOT := $(CURDIR)
HARNESS_DIR := $(REPO_ROOT)/harness
WEB_DIR     := $(REPO_ROOT)/web
VENV      := $(HARNESS_DIR)/.venv
PY        := $(VENV)/bin/python
# The console entry point declared in pyproject.toml ([project.scripts] harness = harness.cli:app).
HARNESS   := $(VENV)/bin/harness

# Authority material: outside the repo, outside `git add -A`, outside the agent's writing scope.
SCOPE_DIR         := $(HOME)/.config/security-agent-harness
SCOPE_PRIVATE_KEY := $(SCOPE_DIR)/scope_ed25519_private.pem
SCOPE_PUBLIC_KEY  := $(SCOPE_DIR)/scope_ed25519_public.pem
SCOPE_FILE        := $(HARNESS_DIR)/tests/fixtures/scope/lab_scope.json
SCOPE_SIGNED      := $(SCOPE_DIR)/lab_scope.signed.json

LAB_COMPOSE := $(REPO_ROOT)/lab/docker-compose.yml

# Overridable run parameters: `make run SKILL=log_analysis OBJECTIVE="..."`.
SKILL     ?= port_scan
OBJECTIVE ?= enumerate the services on the authorised lab hosts and map observed versions to candidate CVEs
RUN       ?= $(HARNESS_DIR)/runs/latest
# `make eval EVAL_ARGS="--dry-run"` renders the eval commands without executing a run.
EVAL_ARGS ?=
E2E_ARGS  ?= --llm scripted

.DEFAULT_GOAL := help
.PHONY: help install test test-web lint lab-up lab-down app-up app-bootstrap app-down scope run replay eval e2e doctor

help:
	@echo "make install    - install the package and dev dependencies into .venv"
	@echo "make test       - run the harness test suite with the project venv"
	@echo "make test-web   - run the Laravel test suite (web/)"
	@echo "make lint       - byte-compile and (when available) lint every first-party tree"
	@echo "make lab-up     - start the egress-isolated lab targets (no host ports published)"
	@echo "make lab-down   - stop the lab and remove its network"
	@echo "make app-up     - build and start the app stack in Docker (web, queue, scheduler, siem)"
	@echo "make app-bootstrap - register the lab and issue the collector's ingest tokens (OWNER=email)"
	@echo "make app-down   - stop the app stack (its volumes are kept)"
	@echo "make scope      - create the scope keypair outside the repo and sign the lab scope record"
	@echo "make run        - run one investigation (SKILL= OBJECTIVE= RUN=)"
	@echo "make replay     - replay a recorded run (RUN=)"
	@echo "make eval       - execute every scenario and write the metrics table"
	@echo "make e2e        - run the 6 live E2E demo scenarios against the Docker lab"
	@echo "make doctor     - check the local environment (model endpoint, lab, keys)"

install:
	cd $(HARNESS_DIR) && $(PY) -m pip install -e ".[dev]"

test:
	cd $(HARNESS_DIR) && $(PY) -m pytest tests -q

test-web:
	cd $(WEB_DIR) && php artisan test

lint:
	# Byte-compiling the first-party trees catches syntax and import-time typos without needing a
	# linter to be installed; ruff is used when the environment happens to provide it.
	cd $(HARNESS_DIR) && $(PY) -m compileall -q src eval scripts tests
	@if $(PY) -c "import ruff" >/dev/null 2>&1; then cd $(HARNESS_DIR) && $(PY) -m ruff check .; else echo "lint: ruff not installed, compileall only"; fi

lab-up:
	# `internal: true` means the targets have no route off the host. Nothing is published to the
	# host either, so a run must execute inside labnet (see lab/README.md).
	# Pre-create bind-mounted log directories; Juice Shop runs as non-root UID 65532 so its
	# log directory must be writable by that UID on Linux hosts.
	mkdir -p $(REPO_ROOT)/runs/lab-logs/lab-web-02 $(REPO_ROOT)/runs/lab-logs/juice-shop
	chmod 0777 $(REPO_ROOT)/runs/lab-logs/juice-shop
	docker compose -f $(LAB_COMPOSE) up --build --detach

lab-down:
	docker compose -f $(LAB_COMPOSE) down --volumes --remove-orphans

# The app stack (compose.yaml, issue #69) joins the lab's network, so `lab-up` comes first.
# DOCKER_GID lets the read-only SIEM collector use the Docker socket (`docker logs`/`docker ps`).
APP_COMPOSE := docker compose -f $(REPO_ROOT)/compose.yaml
OWNER ?= test@example.com

app-up:
	@docker network inspect sah-lab_labnet >/dev/null 2>&1 || { echo "app-up: run 'make lab-up' first"; exit 1; }
	DOCKER_GID=$$(stat -c %g /var/run/docker.sock) $(APP_COMPOSE) up --build --detach

app-bootstrap:
	$(APP_COMPOSE) exec web bootstrap-lab $(OWNER)

app-down:
	$(APP_COMPOSE) down

scope:
	cd $(HARNESS_DIR) && $(PY) -m scripts.gen_scope_keypair --skip-if-exists \
		--private-key $(SCOPE_PRIVATE_KEY) --public-key $(SCOPE_PUBLIC_KEY)
	cd $(HARNESS_DIR) && $(PY) -m scripts.sign_lab_scope \
		--scope $(SCOPE_FILE) --private-key $(SCOPE_PRIVATE_KEY) \
		--public-key $(SCOPE_PUBLIC_KEY) --out $(SCOPE_SIGNED)

run:
	cd $(HARNESS_DIR) && $(HARNESS) run --skill $(SKILL) --objective "$(OBJECTIVE)" \
		--scope $(SCOPE_SIGNED) --public-key $(SCOPE_PUBLIC_KEY) --out $(RUN)

replay:
	cd $(HARNESS_DIR) && $(HARNESS) replay $(RUN)

eval:
	# The runner shells out to the CLI with an argv list (never a shell string) and can be pointed
	# at another entry point with EVAL_ARGS="--entrypoint /path/to/harness".
	# The signing key lives outside the repository, so the signed scope record is supplied here
	# rather than referenced from a scenario file.
	cd $(HARNESS_DIR) && $(PY) -m eval.runner --repo-root $(HARNESS_DIR) --scope $(SCOPE_SIGNED) \
		--public-key $(SCOPE_PUBLIC_KEY) $(EVAL_ARGS)

e2e:
	$(PY) $(REPO_ROOT)/scripts/e2e_demo.py $(E2E_ARGS)

doctor:
	cd $(HARNESS_DIR) && $(HARNESS) doctor

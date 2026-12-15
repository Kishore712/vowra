# One entry point for local work and CI. `make help` lists the targets.
SHELL := /bin/bash
.DEFAULT_GOAL := help

PY        ?= .venv/bin/python
IMAGE     ?= vowra:dev
TF_DIR    := deploy/terraform
TF_ROOTS  := $(TF_DIR)/modules/vowra $(TF_DIR)/bootstrap $(TF_DIR)/live
ENVS      := staging production
TRIVY     := docker run --rm -v $(CURDIR):/src:ro -v /var/run/docker.sock:/var/run/docker.sock -v vowra-trivy-cache:/root/.cache aquasec/trivy:latest
TFLINT    := docker run --rm -e GITHUB_TOKEN -v $(CURDIR)/$(TF_DIR):/t --entrypoint sh ghcr.io/terraform-linters/tflint:latest -c

.PHONY: help
help: ## Show this help
	@grep -hE '^[a-z0-9-]+:.*## ' $(MAKEFILE_LIST) | awk 'BEGIN{FS=":.*## "}{printf "  %-16s %s\n", $$1, $$2}'

# ------------------------------------------------------------------ Python
.PHONY: venv lint test test-fast
venv: ## Create .venv and install Vowra with dev tools
	python3.12 -m venv .venv && .venv/bin/pip install -e ".[dev]"

lint: ## ruff + strict mypy
	$(PY) -m ruff check src tests && $(PY) -m ruff format --check src tests && $(PY) -m mypy src

test: ## All tests (unit, integration, e2e) with coverage
	$(PY) -m pytest --cov=vowra

test-fast: ## Tests without the multi-process e2e suite
	$(PY) -m pytest -m "not e2e"

# ------------------------------------------------------------------- image
.PHONY: image image-scan compose-up compose-down
image: ## Build the container image (linux/amd64, as deployed)
	docker build --platform linux/amd64 -t $(IMAGE) .

image-scan: ## Fail on fixable HIGH/CRITICAL vulnerabilities in the image
	$(TRIVY) image --quiet --scanners vuln --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 $(IMAGE)

compose-up: ## Run a relay and two nodes locally (http://localhost:8790-8792)
	docker compose -f deploy/compose/docker-compose.yml up -d --build --wait

compose-down: ## Stop the local stack (keeps its volumes)
	docker compose -f deploy/compose/docker-compose.yml down

.PHONY: dev
dev: ## Run a relay and two nodes from source, no Docker (Ctrl-C stops all)
	$(PY) -m vowra.cli.dev

# --------------------------------------------------------------- Terraform
.PHONY: tf-fmt tf-check tf-validate tf-test tf-lint iac-scan infra-check
tf-fmt: ## Format all Terraform
	terraform fmt -recursive $(TF_DIR)

tf-check: ## Fail if Terraform is not formatted
	terraform fmt -recursive -check -diff $(TF_DIR)

tf-validate: ## terraform validate every root (no backend, no credentials)
	@set -e; for d in $(TF_ROOTS); do echo "== $$d"; terraform -chdir=$$d init -backend=false -input=false >/dev/null; terraform -chdir=$$d validate; done

tf-test: tf-validate ## terraform test with mocked providers (module, bootstrap, each env)
	terraform -chdir=$(TF_DIR)/modules/vowra test
	terraform -chdir=$(TF_DIR)/bootstrap test
	@set -e; for e in $(ENVS); do echo "== live/$$e"; terraform -chdir=$(TF_DIR)/live test -var-file=envs/$$e.tfvars; done

tf-lint: ## tflint with the Google ruleset
	$(TFLINT) 'tflint --config /t/.tflint.hcl --init >/dev/null && for d in /t/modules/vowra /t/bootstrap /t/live; do (cd $$d && tflint --config /t/.tflint.hcl -f compact) || exit 1; done'

iac-scan: ## Trivy misconfiguration scan of Terraform and the Dockerfile
	$(TRIVY) config --quiet --exit-code 1 --severity MEDIUM,HIGH,CRITICAL --skip-dirs '**/.terraform' /src

infra-check: tf-check tf-test tf-lint iac-scan ## Everything CI runs for infrastructure

# ------------------------------------------------------------------ deploy
# ENV=staging IMAGE_REPO=REGION-docker.pkg.dev/PROJECT/vowra make push
# ENV=staging VOWRA_IMAGE=...@sha256:... make plan apply
.PHONY: push plan apply
push: ## Build and push the image to IMAGE_REPO; prints the digest to deploy
	@test -n "$(IMAGE_REPO)" || { echo "set IMAGE_REPO (bootstrap output image_repository)"; exit 1; }
	docker buildx build --platform linux/amd64 -t $(IMAGE_REPO)/vowra:$$(git rev-parse --short=12 HEAD 2>/dev/null || date +%Y%m%d%H%M%S) --push --metadata-file .image.json .
	@$(PY) -c 'import json;d=json.load(open(".image.json"));print("VOWRA_IMAGE=" + d["image.name"].split(",")[0].rsplit(":",1)[0] + "@" + d["containerimage.digest"])'

# envs/<env>.local.* (git-ignored, your real values) win over the committed examples.
ENV_VARS    = $(if $(wildcard $(TF_DIR)/live/envs/$(ENV).local.tfvars),envs/$(ENV).local.tfvars,envs/$(ENV).tfvars)
ENV_BACKEND = $(if $(wildcard $(TF_DIR)/live/envs/$(ENV).local.backend.hcl),envs/$(ENV).local.backend.hcl,envs/$(ENV).backend.hcl)

plan: ## terraform plan for ENV with VOWRA_IMAGE (pinned by digest)
	@test -n "$(ENV)" -a -n "$(VOWRA_IMAGE)" || { echo "set ENV and VOWRA_IMAGE"; exit 1; }
	@echo "using $(ENV_VARS) and $(ENV_BACKEND)"
	terraform -chdir=$(TF_DIR)/live init -input=false -reconfigure -backend-config=$(ENV_BACKEND)
	terraform -chdir=$(TF_DIR)/live plan -input=false -var-file=$(ENV_VARS) -var vowra_image=$(VOWRA_IMAGE) -out=$(ENV).tfplan

apply: ## Apply the plan saved by `make plan` for ENV
	@test -n "$(ENV)" || { echo "set ENV"; exit 1; }
	terraform -chdir=$(TF_DIR)/live apply -input=false $(ENV).tfplan

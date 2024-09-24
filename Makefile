PYTHON ?= python3
VENV ?= .venv
VENV_PYTHON := $(VENV)/bin/python
ifeq ($(wildcard $(VENV_PYTHON)),)
PY := $(PYTHON)
else
PY := $(VENV_PYTHON)
endif
PIP_CACHE ?= $(HOME)/.cache/pip
NPM_CACHE ?= $(HOME)/.npm
WEB := web
OSF_HOST ?= 127.0.0.1
OSF_PORT ?= 8000
TARGET_PORT ?= 8081

.PHONY: install install-python install-web test test-python test-web lint typecheck build run run-api run-target clean

install: install-python install-web

install-python:
	$(PYTHON) -m venv $(VENV)
	PIP_CACHE_DIR=$(PIP_CACHE) $(VENV_PYTHON) -m pip install --upgrade pip
	PIP_CACHE_DIR=$(PIP_CACHE) $(VENV_PYTHON) -m pip install -e ".[dev]"

install-web:
	cd $(WEB) && npm install --no-audit --no-fund --cache $(NPM_CACHE)

test: test-python test-web

test-python:
	$(PY) -m pytest -q

test-web:
	cd $(WEB) && npm run test:run

lint:
	$(PY) -m ruff check openapi_security_fuzzer tests

typecheck:
	cd $(WEB) && npm run typecheck

build: typecheck
	cd $(WEB) && npm run build

run:
	@echo "API:    http://$(OSF_HOST):$(OSF_PORT)"
	@echo "Target: http://127.0.0.1:$(TARGET_PORT)"
	@trap 'kill 0' INT TERM EXIT; \
	$(PY) -m uvicorn openapi_security_fuzzer.server.app:app --host $(OSF_HOST) --port $(OSF_PORT) & \
	$(PY) -m uvicorn openapi_security_fuzzer.sample_target.app:app --host 127.0.0.1 --port $(TARGET_PORT) & \
	wait

run-api:
	$(PY) -m uvicorn openapi_security_fuzzer.server.app:app --host $(OSF_HOST) --port $(OSF_PORT)

run-target:
	$(PY) -m uvicorn openapi_security_fuzzer.sample_target.app:app --host 127.0.0.1 --port $(TARGET_PORT)

clean:
	rm -rf $(VENV) web/node_modules web/dist .pytest_cache .ruff_cache osf.db sample_target.db
	find . -type d -name __pycache__ -prune -exec rm -rf {} +

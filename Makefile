PY ?= ./venv/bin/python
PIP ?= $(PY) -m pip
SITEKEY ?=
HOST ?=
URL ?=

.PHONY: help venv install dev test live lint fmt typecheck build clean doctor

help:
	@echo "make install     install the package into ./venv (editable)"
	@echo "make dev         install with dev extras"
	@echo "make test        offline test suite"
	@echo "make live        tests that hit the real service (URL=... for e2e)"
	@echo "make lint        ruff check"
	@echo "make fmt         ruff format"
	@echo "make typecheck   mypy"
	@echo "make build       build sdist and wheel"
	@echo "make doctor      self-test against URL=https://example.com/"

venv:
	python3 -m venv venv

install: venv
	$(PIP) install -q -e .

dev: venv
	$(PIP) install -q -e ".[dev]"

test:
	$(PY) -m pytest -q

live:
	YANDEXCAPTCHA_LIVE=1 $(PY) -m pytest -q

lint:
	$(PY) -m ruff check yandexcaptcha tests examples

fmt:
	$(PY) -m ruff format yandexcaptcha tests examples

typecheck:
	$(PY) -m mypy yandexcaptcha

build:
	$(PIP) install -q build
	$(PY) -m build

clean:
	rm -rf build dist *.egg-info .pytest_cache .ruff_cache .mypy_cache
	find . -name __pycache__ -type d -prune -exec rm -rf {} +

doctor:
	$(PY) -m yandexcaptcha doctor $(if $(URL),--url $(URL),) $(if $(SITEKEY),--sitekey $(SITEKEY) --host $(HOST),)

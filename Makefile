.PHONY: help install test lint typecheck audit build clean

help:
	@echo "Available Makefile targets:"
	@echo "  install    - Install apkrevive in editable mode with development dependencies"
	@echo "  test       - Run test suite with pytest"
	@echo "  lint       - Check code formatting and rules using ruff"
	@echo "  typecheck  - Run static type checking with mypy"
	@echo "  audit      - Scan dependencies for known security vulnerabilities via pip-audit"
	@echo "  build      - Build sdist and wheel distribution packages"
	@echo "  clean      - Remove build artifacts, distribution packages, and caches"

install:
	pip install -e ".[dev]"

test:
	pytest tests/ -rs --tb=short

lint:
	ruff check .

typecheck:
	mypy apkrevive --ignore-missing-imports

audit:
	pip-audit

build:
	python -m build

clean:
	rm -rf build/ dist/ *.egg-info .eggs/
	rm -rf .pytest_cache/ .mypy_cache/ .ruff_cache/
	rm -rf .coverage htmlcov/
	find . -type d -name "__pycache__" -exec rm -rf {} + 2>/dev/null || true
	find . -type f -name "*.py[cod]" -delete 2>/dev/null || true
	find . -type f -name "*$$py.class" -delete 2>/dev/null || true

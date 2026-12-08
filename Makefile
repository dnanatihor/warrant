PYTHON ?= python3
export PYTHONPATH := src:.

SUITES ?= banking,slack
PROVIDER ?= anthropic

.PHONY: install test bench compiler-eval agentdojo demo lint

install:
	$(PYTHON) -m pip install -e ".[dev]"

test:
	$(PYTHON) -m pytest -m "not llm and not agentdojo"

bench:
	$(PYTHON) -m injectbench.run --out results/

compiler-eval:
	$(PYTHON) -m evals.compiler_eval --provider $(PROVIDER) --model $(MODEL)

agentdojo:
	$(PYTHON) -m warrant.adapters.agentdojo --model $(MODEL) --suites $(SUITES)

demo:
	$(PYTHON) -m demo

lint:
	$(PYTHON) -m ruff check src tests injectbench demo evals

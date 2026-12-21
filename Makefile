# vERA developer targets. The demo app is DELIBERATELY VULNERABLE: loopback only.
PYTHON ?= $(if $(wildcard .venv/bin/python),.venv/bin/python,python3)

.PHONY: help test test-real-model demo demo-scripted

help:
	@echo "make test             full test suite (scripted engine; real_model tests deselected)"
	@echo "make test-real-model  structural tests with OpenJarvis + Ollama (VERA_RUN_REAL_MODEL=1)"
	@echo "make demo             demo app + vera assess --real-model (needs Ollama + qwen3:8b)"
	@echo "make demo-scripted    demo app + vera assess --engine scripted (no model needed)"

test:
	$(PYTHON) -m pytest

OLLAMA_URL = $(or $(OLLAMA_HOST),http://127.0.0.1:11434)

test-real-model:
	@curl -sf --noproxy '*' --max-time 5 $(OLLAMA_URL)/api/tags > /dev/null || \
	  (echo "Ollama not reachable at $(OLLAMA_URL); start it with 'ollama serve' and 'ollama pull qwen3:8b'"; exit 2)
	VERA_RUN_REAL_MODEL=1 $(PYTHON) -m pytest -m real_model -rs

demo:
	PYTHON=$(PYTHON) examples/demo-vuln-app/run_demo.sh real

demo-scripted:
	PYTHON=$(PYTHON) examples/demo-vuln-app/run_demo.sh scripted

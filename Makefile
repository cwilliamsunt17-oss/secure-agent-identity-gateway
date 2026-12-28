.PHONY: setup test serve demo compile
setup:
	python3 -m venv .venv
	.venv/bin/python -m pip install -e '.[dev]'
	.venv/bin/python scripts/setup_demo.py

test:
	python -m pytest -q

serve:
	python -m agent_gateway.server

demo:
	python scripts/demo_walkthrough.py

compile:
	python -m compileall -q src scripts tests

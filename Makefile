PYTHON ?= python3

.PHONY: test mutants regen

# the pytest suite, then the evaluator
test:
	$(PYTHON) -m pytest -q
	$(PYTHON) evaluate.py

# removes each defense in a scratch copy; exit 0 only if every mutant turns the suite red
mutants:
	$(PYTHON) mutants.py

# rewrites the README results block from evaluate.py output
regen:
	$(PYTHON) regen.py

# Spec

Goal: record a keyed hash-chained trace for each agent run (an invoice-to-purchase-order reconciler) and show that the verifier refuses tampered, truncated or doctored traces.

Inputs: the bundled synthetic data under `data/`; a `TRACE_KEY` of 16 or more characters for keyed checks.

Outputs: trace files, the verifier verdict per trace, and the evaluator results table of N/N counts.

Success: `make test` exits 0 (pytest green and every evaluator row N/N) and `make mutants` exits 0 (every removed check turns the suite red).

Limits: truth of tool outputs, key management, non-repudiation toward a third party, older-valid-trace replacement and concurrent tool calls are out of scope. See the README Limitations section.

| step | command | what it proves |
|---|---|---|
| results table | `python3 evaluate.py` | every tamper class is refused, clean traces are accepted |
| test suite | `make test` | the suite and the evaluator pass on the working tree and in a fresh clone |
| mutation pass | `make mutants` | each removed check turns its tests red, exit 0 only when all are killed |
| readme sync | `make regen` | the README results block equals the evaluate.py output, a clean clone stays clean |

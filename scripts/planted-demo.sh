#!/bin/bash
# Planted-failure demo for the README first screen: runs on a scratch copy or a temp file,
# never edits the tree. Expected exit code: 1.
s=$(mktemp -d "${TMPDIR:-/tmp}/it.XXXXXX") && export TRACE_KEY=demo-key-not-secret-0 && python3 agent.py --out "$s/t" > /dev/null && sed 's/"qty":7/"qty":8/' "$s"/t/run-INV-*15.jsonl > "$s/x" && cat "$s/x" > "$s"/t/run-INV-*15.jsonl && python3 verify.py "$s/t" --expect

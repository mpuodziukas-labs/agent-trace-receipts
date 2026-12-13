"""Rewrites the README results block from the live evaluate.py output. Idempotent."""
import contextlib
import io
import pathlib
import re

import evaluate

readme = pathlib.Path(__file__).resolve().parent / "README.md"
buf = io.StringIO()
with contextlib.redirect_stdout(buf):
    rc = evaluate.main([])
if rc != 0:
    raise SystemExit("regen: evaluate.py failed, README left unchanged")
text = readme.read_text()
pat = r"(<!-- results:start -->\n```\n).*?(\n```\n<!-- results:end -->)"
new, n = re.subn(pat, lambda m: m.group(1) + buf.getvalue().strip() + m.group(2), text, count=1, flags=re.S)
if n != 1:
    raise SystemExit("regen: results block markers not found in README.md")
readme.write_text(new)

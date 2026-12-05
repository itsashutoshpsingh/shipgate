"""Render the portfolio live page: live/index.tmpl.html with results/ inlined. Usage: build_live.py OUT_DIR"""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

out = Path(sys.argv[1])
out.mkdir(parents=True, exist_ok=True)
with tempfile.TemporaryDirectory() as td:
    p = Path(td, "data.json")
    subprocess.run([sys.executable, str(ROOT / "scripts" / "export_live.py"), str(p)], check=True)
    data = p.read_text()
json.loads(data)
html = (ROOT / "live" / "index.tmpl.html").read_text().replace("/*DATA*/", data.replace("</", "<\\/"))
(out / "index.html").write_text(html)
print(f"wrote {out / 'index.html'} ({len(html)} bytes)")

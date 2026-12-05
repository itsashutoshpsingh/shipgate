"""Record which feed and tool versions produced the results."""

import json
import os
import subprocess
from pathlib import Path


def out(*argv: str) -> str:
    try:
        return subprocess.run(argv, capture_output=True, text=True, timeout=60).stdout.strip()
    except FileNotFoundError:
        return ""


cache = Path(os.environ.get("TRIVY_CACHE_DIR", "work/trivy-cache"))
kev = json.loads(Path("feeds/kev.json").read_text())
print(json.dumps({
    "kev": {"catalogVersion": kev["catalogVersion"], "dateReleased": kev["dateReleased"], "count": kev["count"]},
    "trivy_db": json.loads((cache / "db" / "metadata.json").read_text()),
    "trivy_java_db": json.loads((cache / "java-db" / "metadata.json").read_text()),
    "tools": {
        "trivy": out("trivy", "--version").splitlines()[0] if out("trivy", "--version") else "",
        "cosign": next((ln.split()[-1] for ln in out("cosign", "version").splitlines() if ln.startswith("GitVersion")), ""),
        # go-installed syft reports "[not provided]"; fall back to the pin in scripts/tools.sh
        "syft": next(ln.split("@")[1] for ln in Path("scripts/tools.sh").read_text().splitlines() if "anchore/syft" in ln),
        "opa": out("opa", "version").splitlines()[0] if out("opa", "version") else "",
        "crane": out("crane", "version"),
    },
}, indent=2, sort_keys=True))

"""Run shipgate and two common baselines on every corpus image.

Baselines:
  trivy-gate   trivy image --exit-code 1 --severity CRITICAL,HIGH --ignore-unfixed
               (the configuration shown in the aquasecurity/trivy-action README)
  trivy-critical         trivy image --exit-code 1 --severity CRITICAL
  cosign-only            cosign verify --key trusted.pub (signature check alone)
  cosign+trivy-critical  both of the above must pass

Writes results/raw/<case>.json (full evidence) and results/runs.jsonl (one line per case and gate).
"""

from __future__ import annotations

import json
import os
import sys

from lab import INSECURE, RESULTS, ROOT, WORK, cases, read_json, sh

sys.path.insert(0, str(ROOT / "src"))
from shipgate import config, feeds  # noqa: E402
from shipgate.attest import attest  # noqa: E402
from shipgate.decide import decide  # noqa: E402
from shipgate.evidence import collect  # noqa: E402
from shipgate.tools import Runner  # noqa: E402


def trivy_gate(ref: str, *severity_flags: str) -> str:
    p = sh(["trivy", "image", "--quiet", "--image-src", "remote", "--insecure", "--skip-db-update", "--skip-java-db-update",
            "--offline-scan", "--scanners", "vuln", "--exit-code", "1", *severity_flags, "--format", "json", ref], check=False)
    if p.returncode not in (0, 1):
        raise RuntimeError(p.stderr[-500:])
    return "deny" if p.returncode == 1 else "allow"


def cosign_only(ref: str) -> str:
    p = sh(["cosign", "verify", "--key", str(WORK / "keys" / "trusted.pub"), "--insecure-ignore-tlog=true", *INSECURE, ref], check=False)
    return "allow" if p.returncode == 0 else "deny"


def main() -> int:
    os.chdir(ROOT)
    os.environ.setdefault("COSIGN_PASSWORD", "")  # lab keys have an empty password
    cfg = config.load(ROOT / "eval" / "shipgate.yaml")
    fd = feeds.load(cfg)
    runner = Runner()
    images = read_json(RESULTS / "corpus_images.json")
    raw = RESULTS / "raw"
    raw.mkdir(parents=True, exist_ok=True)
    lines = []
    for case in cases():
        ref = images["cases"][case["id"]]["gate_ref"]
        ev = collect(runner, ref, cfg, fd)
        dec = decide(runner, ev, cfg)
        if dec["allow"]:
            # What the GitHub Action does with --attest: admission control requires this verdict.
            attest(runner, ev, dec, str(WORK / "keys" / "trusted.key"), insecure=True, tlog=False)
        (raw / f"{case['id']}.json").write_text(json.dumps({"evidence": ev, "decision": dec}, indent=1, sort_keys=True) + "\n")
        row = {"case": case["id"], "digest": ev["digest"],
               "shipgate": "allow" if dec["allow"] else "deny", "shipgate_rules": sorted({d["rule"] for d in dec["deny"]}),
               "shipgate_kev": sorted({f["id"] for f in ev["vulns"]["findings"] if f["kev"]}),
               "trivy-gate": trivy_gate(ref, "--severity", "CRITICAL,HIGH", "--ignore-unfixed"),
               "trivy-critical": trivy_gate(ref, "--severity", "CRITICAL"),
               "cosign-only": cosign_only(ref)}
        # A common pairing: signature check, then fail on any CRITICAL.
        row["cosign+trivy-critical"] = "allow" if row["cosign-only"] == "allow" and row["trivy-critical"] == "allow" else "deny"
        lines.append(row)
        print(f"{case['id']:<34} shipgate={row['shipgate']:<5} {','.join(row['shipgate_rules']):<28} "
              f"trivy-gate={row['trivy-gate']:<5} cosign+crit={row['cosign+trivy-critical']:<5} cosign-only={row['cosign-only']}", flush=True)
    (RESULTS / "runs.jsonl").write_text("".join(json.dumps(r, sort_keys=True) + "\n" for r in lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())

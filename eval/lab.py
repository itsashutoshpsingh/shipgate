"""Shared helpers for the known-answer lab."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
WORK = ROOT / "work"
RESULTS = ROOT / "results"
REGISTRY = os.environ.get("SG_REGISTRY", "localhost:5000")
TRUSTED_BUILDER = "https://github.com/itsashutoshpsingh/shipgate/.github/workflows/demo.yml@refs/heads/main"
WRONG_BUILDER = "https://ci.example.invalid/pipelines/unknown"
INSECURE = ["--allow-insecure-registry", "--allow-http-registry"]


def sh(argv: list[str], check: bool = True, env: dict | None = None, **kw) -> subprocess.CompletedProcess:
    e = {**os.environ, "COSIGN_PASSWORD": "", **(env or {})}
    p = subprocess.run(argv, capture_output=True, text=True, env=e, **kw)
    if check and p.returncode != 0:
        raise RuntimeError(f"{' '.join(argv)} failed:\n{p.stderr[-2000:]}")
    return p


def corpus() -> dict:
    return yaml.safe_load((ROOT / "eval" / "corpus.yml").read_text())


def cases() -> list[dict]:
    """Expand corpus.yml into one record per image."""
    c = corpus()
    out = []
    for vname, v in c["variants"].items():
        for b in c["variant_bases"]:
            out.append({"id": f"{b}-{vname}", "group": "supply chain", "base": b, "payload": None, **v})
    for item in c["content"]:
        for b in item["bases"]:
            out.append({"id": f"{b}-{item['payload']}", "group": "contents", "base": b, "payload": item["payload"],
                        "sign": "trusted", "provenance": "trusted", "sbom": "trusted",
                        "expect": item["expect"], "rules": item["rules"]})
    for item in c["base_cases"]:
        out.append({"id": f"base-{item['base']}", "group": "base image", "base": item["base"], "payload": None,
                    "sign": "trusted", "provenance": "trusted", "sbom": "trusted",
                    "expect": None, "rules": [], "why": item["why"]})
    return out


def read_json(path: Path, default=None):
    return json.loads(path.read_text()) if path.exists() else default


def write_json(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")

"""Evaluate the Rego policy with OPA. The policy, not this code, makes the decision."""

from __future__ import annotations

import hashlib
import json
import tempfile
from importlib import resources
from pathlib import Path

from .tools import Runner, last_line


def policy_path() -> Path:
    return Path(str(resources.files("shipgate") / "policy" / "shipgate.rego"))


def policy_sha256(path: Path | None = None) -> str:
    return hashlib.sha256((path or policy_path()).read_bytes()).hexdigest()


def decide(runner: Runner, evidence: dict, cfg: dict, policy: Path | None = None) -> dict:
    policy = policy or policy_path()
    with tempfile.TemporaryDirectory() as td:
        inp = Path(td, "input.json")
        dat = Path(td, "data.json")
        inp.write_text(json.dumps(evidence))
        dat.write_text(json.dumps({"shipgate_config": cfg}))
        r = runner.run(["opa", "eval", "--format", "json", "--data", str(policy), "--data", str(dat),
                        "--input", str(inp), "data.shipgate.decision"])
    if r.code != 0:
        raise RuntimeError(f"opa eval failed: {last_line(r.err)}")
    out = json.loads(r.out)
    try:
        return out["result"][0]["expressions"][0]["value"]
    except (KeyError, IndexError) as e:
        raise RuntimeError("opa returned no decision") from e

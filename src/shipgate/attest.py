"""Sign the gate's verdict as an in-toto attestation, so admission control can require it."""

from __future__ import annotations

import json
import tempfile
from datetime import UTC, datetime
from pathlib import Path

from . import __version__
from .decide import policy_sha256
from .tools import Runner, last_line

VERDICT_TYPE = "https://github.com/itsashutoshpsingh/shipgate/verdict/v1"


def predicate(evidence: dict, decision: dict, now: datetime | None = None) -> dict:
    now = now or datetime.now(UTC)
    return {
        "allow": decision["allow"],
        "deny": [d["rule"] for d in decision["deny"]],
        "warn": [w["rule"] for w in decision["warn"]],
        "checkedAt": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "kevCatalog": evidence["feeds"]["kev_catalog"],
        "policySha256": policy_sha256(),
        "shipgateVersion": __version__,
    }


def attest(runner: Runner, evidence: dict, decision: dict, key: str | None, insecure: bool, tlog: bool = True) -> None:
    pred = predicate(evidence, decision)
    with tempfile.TemporaryDirectory() as td:
        p = Path(td, "verdict.json")
        p.write_text(json.dumps(pred))
        argv = ["cosign", "attest", "--yes", "--type", VERDICT_TYPE, "--predicate", str(p)]
        argv += ["--key", key] if key else []
        argv += [] if tlog else ["--tlog-upload=false"]
        argv += ["--allow-insecure-registry", "--allow-http-registry"] if insecure else []
        r = runner.run([*argv, evidence["pinned"]])
    if r.code != 0:
        raise RuntimeError(f"cosign attest failed: {last_line(r.err)}")

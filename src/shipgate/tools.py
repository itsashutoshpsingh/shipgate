"""Thin wrappers around the external tools (crane, cosign, trivy, opa).

Every call goes through Runner.run so tests can replace the tools with recorded output.
"""

from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass


@dataclass
class Result:
    code: int
    out: str
    err: str


class ToolMissing(RuntimeError):
    pass


class Runner:
    def __init__(self, timeout: int = 900):
        self.timeout = timeout

    def run(self, argv: list[str], stdin: str | None = None, env: dict | None = None) -> Result:
        if shutil.which(argv[0]) is None:
            raise ToolMissing(f"{argv[0]} is not on PATH")
        p = subprocess.run(argv, input=stdin, capture_output=True, text=True, timeout=self.timeout, env=env)
        return Result(p.returncode, p.stdout, p.stderr)


def last_line(text: str, limit: int = 200) -> str:
    lines = [ln.strip() for ln in text.strip().splitlines() if ln.strip()]
    return (lines[-1] if lines else "")[:limit]

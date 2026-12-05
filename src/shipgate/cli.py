"""shipgate command line."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import __version__, config, feeds, report
from .attest import attest
from .decide import decide, policy_path
from .evidence import collect
from .tools import Runner, ToolMissing


def check(args: argparse.Namespace, runner: Runner | None = None) -> int:
    runner = runner or Runner()
    overrides = {"registry": {"insecure": True}} if args.insecure else None
    cfg = config.load(args.config, overrides)
    fd = feeds.load(cfg)
    results = []
    worst = 0
    for ref in args.images:
        try:
            ev = collect(runner, ref, cfg, fd)
            dec = decide(runner, ev, cfg)
        except (LookupError, RuntimeError, ToolMissing) as e:
            print(f"ERROR  {ref}: {e}", file=sys.stderr)
            worst = 2
            continue
        results.append({"evidence": ev, "decision": dec})
        print(report.text(ev, dec))
        summary = os.environ.get("GITHUB_STEP_SUMMARY")
        if summary:
            with open(summary, "a") as fh:
                fh.write(report.markdown(ev, dec))
        if dec["allow"] and args.attest:
            attest(runner, ev, dec, args.attest_key, cfg["registry"]["insecure"], cfg["signature"]["tlog"])
            print("  verdict attestation signed")
        if not dec["allow"]:
            worst = max(worst, 1)
    if args.json:
        Path(args.json).write_text(json.dumps(results, indent=2) + "\n")
    return worst


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="shipgate", description=__doc__)
    ap.add_argument("--version", action="version", version=f"shipgate {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    c = sub.add_parser("check", help="gate one or more images; exit 0 allow, 1 deny, 2 error")
    c.add_argument("images", nargs="+")
    c.add_argument("-c", "--config", default="shipgate.yaml" if Path("shipgate.yaml").exists() else None)
    c.add_argument("--json", help="write evidence and decisions to this file")
    c.add_argument("--attest", action="store_true", help="sign a verdict attestation for allowed images")
    c.add_argument("--attest-key", help="cosign private key for --attest (default: keyless)")
    c.add_argument("--insecure", action="store_true", help="allow plain-HTTP registries (local labs only)")

    sub.add_parser("policy", help="print the path of the Rego policy")

    args = ap.parse_args(argv)
    if args.cmd == "policy":
        print(policy_path())
        return 0
    try:
        return check(args)
    except config.ConfigError as e:
        print(f"config error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())

"""Human-readable output: terminal text and a Markdown block for the GitHub job summary."""

from __future__ import annotations


def _checks(ev: dict) -> list[tuple[str, bool, str]]:
    v = ev["vulns"]
    kev = [f for f in v["findings"] if f["kev"]]
    return [
        ("signature", ev["signature"]["verified"], "verified" if ev["signature"]["verified"] else ev["signature"]["error"]),
        ("provenance", ev["provenance"]["verified"], ev["provenance"]["builder_id"] or "none"),
        ("sbom", ev["sbom"]["verified"], f"{ev['sbom']['components']} components" if ev["sbom"]["verified"] else "none"),
        ("scan", v["scanned"] and not kev, f"{len(v['findings'])} findings, {len(kev)} known exploited" if v["scanned"] else v["error"]),
        ("base", not v.get("os", {}).get("eosl", False), f"{v.get('os', {}).get('family', '?')} {v.get('os', {}).get('name', '')}"),
    ]


def text(ev: dict, decision: dict) -> str:
    lines = [f"{'ALLOW' if decision['allow'] else 'DENY '}  {ev['pinned']}"]
    for name, ok, detail in _checks(ev):
        lines.append(f"  {'ok ' if ok else 'XX '} {name:<11} {detail}")
    for d in decision["deny"]:
        lines.append(f"  deny  [{d['rule']}] {d['msg']}")
    for w in decision["warn"][:10]:
        lines.append(f"  warn  [{w['rule']}] {w['msg']}")
    if len(decision["warn"]) > 10:
        lines.append(f"  warn  ... {len(decision['warn']) - 10} more")
    return "\n".join(lines)


def markdown(ev: dict, decision: dict) -> str:
    head = "✅ **allowed**" if decision["allow"] else "⛔ **blocked**"
    rows = "\n".join(f"| {n} | {'pass' if ok else 'fail'} | {d.replace('|', '/')} |" for n, ok, d in _checks(ev))
    out = [f"### shipgate: {head}", f"`{ev['pinned']}`", "", "| check | result | detail |", "|---|---|---|", rows]
    if decision["deny"]:
        out += ["", "**Blocked because**", *[f"- `{d['rule']}` {d['msg']}" for d in decision["deny"]]]
    if decision["warn"]:
        out += ["", f"<details><summary>{len(decision['warn'])} warnings</summary>", "",
                *[f"- `{w['rule']}` {w['msg']}" for w in decision["warn"]], "</details>"]
    return "\n".join(out) + "\n"

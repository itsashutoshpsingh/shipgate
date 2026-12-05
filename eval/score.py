"""Score every gate against the ground truth. Pure function of results/truth.json and results/runs.jsonl.

Writes results/table.md, results/table.json and results/cases.csv.
"""

from __future__ import annotations

import csv
import json
import sys

from lab import RESULTS, cases, read_json, write_json

GATES = [("shipgate", "shipgate"), ("trivy-gate", "Trivy HIGH+ gate*"), ("cosign+trivy-critical", "Signature + Trivy CRITICAL**"),
         ("cosign-only", "Signature only***")]


def kind(case_id: str, group: str) -> str:
    if group == "supply chain":
        return case_id.split("-", 1)[1]
    if group == "contents":
        return "contents"
    return "base image"


def score(truth: dict, runs: list[dict]) -> dict:
    by_case = {r["case"]: r for r in runs}
    order = [c["id"] for c in cases()]
    missing = [c for c in order if c not in by_case]
    if missing:
        raise SystemExit(f"no run for {missing}")
    out: dict = {"cases": len(order), "deny_cases": 0, "allow_cases": 0, "gates": {}, "rows": [], "per_case": []}
    for g, _ in GATES:
        out["gates"][g] = {"correct": 0, "false_allow": 0, "false_block": 0}
    reason_ok = 0
    kev_ok = 0
    rows: dict[str, dict] = {}
    for cid in order:
        t = truth["cases"][cid]
        r = by_case[cid]
        out["deny_cases" if t["expect"] == "deny" else "allow_cases"] += 1
        k = kind(cid, t["group"])
        row = rows.setdefault(k, {"kind": k, "n": 0, "expect": set(), **{g: 0 for g, _ in GATES}})
        row["n"] += 1
        row["expect"].add(t["expect"])
        rec = {"case": cid, "group": t["group"], "expect": t["expect"], "truth_rules": ";".join(t["rules"]),
               "truth_kev": ";".join(t["kev"]), "digest": r["digest"]}
        for g, _ in GATES:
            ok = r[g] == t["expect"]
            s = out["gates"][g]
            s["correct"] += ok
            s["false_allow"] += t["expect"] == "deny" and r[g] == "allow"
            s["false_block"] += t["expect"] == "allow" and r[g] == "deny"
            row[g] += ok
            rec[g] = r[g]
        got = set(r["shipgate_rules"])
        want = set(t["rules"])
        unknown = set(t.get("unknown_rules", []))
        rules_match = want <= got and got <= want | unknown
        reason_ok += rules_match
        kev_match = set(r["shipgate_kev"]) == set(t["kev"]) or "kev" in unknown
        kev_ok += kev_match
        rec.update({"shipgate_rules": ";".join(sorted(got)), "shipgate_kev": ";".join(r["shipgate_kev"]),
                    "rules_match": rules_match, "kev_match": kev_match})
        out["per_case"].append(rec)
    out["shipgate_reasons_correct"] = reason_ok
    out["shipgate_kev_sets_correct"] = kev_ok
    for row in rows.values():
        row["expect"] = "/".join(sorted(row["expect"]))
    out["rows"] = list(rows.values())
    return out


LABELS = {
    "good": "Signed, attested, clean", "unsigned": "Unsigned", "wrong-signer": "Signed by an untrusted key",
    "tampered-tag": "Tag moved to a different image after signing", "no-provenance": "No provenance attestation",
    "wrong-builder": "Provenance from a builder not on the allow list", "forged-provenance": "Provenance signed by an untrusted key",
    "no-sbom": "No SBOM attestation", "contents": "Planted libraries (KEV and non-KEV criticals)",
    "base image": "Old point release or end-of-support base",
}


def markdown(s: dict, truth: dict, images: dict) -> str:
    gl = [g for g, _ in GATES]
    head = "| Case | Images | Right answer | " + " | ".join(lbl for _, lbl in GATES) + " |"
    lines = ["# shipgate known-answer results", "",
             f"{s['cases']} images ({s['deny_cases']} must be blocked, {s['allow_cases']} must be allowed), built "
             f"{images['built_at']}; KEV catalogue {json.load(open('feeds/kev.json'))['catalogVersion']}.", "",
             "## Correct decisions", "",
             "| Gate | Correct | Unsafe images allowed | Safe images blocked |", "|---|---|---|---|"]
    for g, lbl in GATES:
        x = s["gates"][g]
        lines.append(f"| {lbl} | {x['correct']}/{s['cases']} | {x['false_allow']}/{s['deny_cases']} | {x['false_block']}/{s['allow_cases']} |")
    lines += ["", f"shipgate named the right rule set on {s['shipgate_reasons_correct']}/{s['cases']} images and the exact set of "
              f"known-exploited CVEs on {s['shipgate_kev_sets_correct']}/{s['cases']}.", "", "## By case", "", head,
              "|---|---|---|" + "---|" * len(gl)]
    for row in s["rows"]:
        lines.append(f"| {LABELS[row['kind']]} | {row['n']} | {row['expect']} | " + " | ".join(f"{row[g]}/{row['n']}" for g in gl) + " |")
    lines += ["", "\\* `trivy image --exit-code 1 --severity CRITICAL,HIGH --ignore-unfixed`, the example in the trivy-action README. "
              "It blocked every image built on the three current bases, because on scan day each base had HIGH CVEs with a fix "
              "in the distro repository; its blocks in the supply-chain rows have nothing to do with signatures.",
              "\\*\\* `cosign verify --key` must pass and `trivy image --exit-code 1 --severity CRITICAL` must pass. "
              "Every Debian 12 image fails the CRITICAL check because of CVE-2023-45853 in zlib1g, which Debian has not fixed "
              "(it is in MiniZip, which the package does not build); that is why it catches 1 of 3 in the provenance and SBOM rows.",
              "\\*\\*\\* `cosign verify --key` with the trusted key and nothing else.", "",
              "Per image: [`cases.csv`](cases.csv). Truth and how it was computed: [`truth.json`](truth.json), "
              "[`../docs/method.md`](../docs/method.md)."]
    return "\n".join(lines) + "\n"


def main() -> int:
    truth = read_json(RESULTS / "truth.json")
    images = read_json(RESULTS / "corpus_images.json")
    runs = [json.loads(x) for x in (RESULTS / "runs.jsonl").read_text().splitlines() if x.strip()]
    s = score(truth, runs)
    per_case = s.pop("per_case")
    write_json(RESULTS / "table.json", s)
    (RESULTS / "table.md").write_text(markdown(s, truth, images))
    with open(RESULTS / "cases.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(per_case[0].keys()))
        w.writeheader()
        w.writerows(per_case)
    print((RESULTS / "table.md").read_text())
    return 0


if __name__ == "__main__":
    sys.exit(main())

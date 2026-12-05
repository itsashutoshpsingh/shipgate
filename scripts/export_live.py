"""Export the numbers the portfolio live page shows, straight from results/. No hand-typed figures."""

import json
import sys
from pathlib import Path

R = Path(__file__).resolve().parent.parent / "results"


def main(out: str) -> None:
    table = json.loads((R / "table.json").read_text())
    survey = json.loads((R / "survey" / "summary.json").read_text())
    images = json.loads((R / "survey" / "images.json").read_text())
    truth = json.loads((R / "truth.json").read_text())
    runs = {json.loads(x)["case"]: json.loads(x) for x in (R / "runs.jsonl").read_text().splitlines() if x.strip()}
    cases = []
    for cid, t in truth["cases"].items():
        raw = json.loads((R / "raw" / f"{cid}.json").read_text())
        ev, dec = raw["evidence"], raw["decision"]
        r = runs[cid]
        cases.append({
            "id": cid, "group": t["group"], "expect": t["expect"], "kev": t["kev"],
            "checks": {"signature": ev["signature"]["verified"], "provenance": ev["provenance"]["verified"],
                       "builder": ev["provenance"]["builder_id"], "sbom": ev["sbom"]["verified"],
                       "findings": len(ev["vulns"]["findings"]),
                       "critical": sum(f["severity"] == "CRITICAL" for f in ev["vulns"]["findings"]),
                       "os": f"{ev['vulns']['os'].get('family', '')} {ev['vulns']['os'].get('name', '')}".strip(),
                       "eosl": ev["vulns"]["os"].get("eosl", False)},
            "deny": [d["msg"] for d in dec["deny"]], "rules": sorted({d["rule"] for d in dec["deny"]}),
            "gates": {g: r[g] for g in ("shipgate", "trivy-gate", "cosign+trivy-critical", "cosign-only")},
        })
    surv = [{"name": i["name"], "rank": i.get("rank"), "sig": i["signature"]["present"], "prov": i["provenance"]["present"],
             "prov_signed": i["provenance"]["signed"], "sbom": i["sbom"]["present"],
             "kev": [f["id"] for f in i["scan"].get("kev", [])], "eosl": i["scan"].get("os", {}).get("eosl", False),
             "os": f"{i['scan'].get('os', {}).get('family', '')} {i['scan'].get('os', {}).get('name', '')}".strip()}
            for i in images["images"] if "skipped" not in i]
    ci = json.loads((R / "corpus_images.json").read_text())
    tamper = {k: {"signed": v["signed_original"].split("@")[1], "now": v["pushed"].split("@")[1]}
              for k, v in ci["cases"].items() if "signed_original" in v}
    Path(out).write_text(json.dumps({"tamper": tamper, "table": table, "survey": survey, "survey_images": surv, "cases": cases,
                                     "built_at": json.loads((R / "corpus_images.json").read_text())["built_at"]},
                                    separators=(",", ":")))


if __name__ == "__main__":
    main(sys.argv[1])

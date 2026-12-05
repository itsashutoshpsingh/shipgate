"""Summarise results/survey/images.json into results/survey/table.md and summary.json."""

from __future__ import annotations

import statistics
import sys
from datetime import datetime

from lab import RESULTS, read_json, write_json

OUT = RESULTS / "survey"


def main() -> int:
    data = read_json(OUT / "images.json")
    imgs = [i for i in data["images"] if "skipped" not in i]
    skipped = [i for i in data["images"] if "skipped" in i]
    rank = {t["name"]: t["rank"] for t in data.get("top", [])}
    for i in data["images"]:
        i.setdefault("rank", rank.get(i["name"]))
    n = len(imgs)
    scanned = [i for i in imgs if i["scan"]["scanned"]]
    run = datetime.fromisoformat(data["run_started"].replace("Z", "+00:00"))
    ages = [(run - datetime.fromisoformat(i["created"].replace("Z", "+00:00"))).days for i in imgs if i.get("created")]
    kev_imgs = [i for i in scanned if i["scan"]["kev"]]
    kev_pkgs: dict[str, set[str]] = {}
    kev_where: dict[str, set[str]] = {}
    for i in kev_imgs:
        for f in i["scan"]["kev"]:
            kev_pkgs.setdefault(f["id"], set()).add(f["pkg"])
            kev_where.setdefault(f["id"], set()).add(i["name"])
    kev_cves = {f"{c} ({', '.join(sorted(kev_pkgs[c]))})": sorted(kev_where[c]) for c in kev_pkgs}
    s = {
        "images": n,
        "skipped": [{"name": i["name"], "rank": i.get("rank"), "why": i["skipped"]} for i in skipped],
        "signature_present": sum(i["signature"]["present"] for i in imgs),
        "provenance_present": sum(i["provenance"]["present"] for i in imgs),
        "provenance_signed": sum(i["provenance"]["signed"] for i in imgs),
        "sbom_present": sum(i["sbom"]["present"] for i in imgs),
        "scanned": len(scanned),
        "with_kev": len(kev_imgs),
        "kev_cves": {k: sorted(v) for k, v in sorted(kev_cves.items())},
        "eosl": sorted(i["name"] for i in scanned if i["scan"]["os"].get("eosl")),
        "deprecated": sorted(i["name"] for i in imgs if i.get("deprecated")),
        "median_age_days": statistics.median(ages) if ages else None,
        "older_than_90_days": sum(a > 90 for a in ages),
        "pass_default_policy": sum(i["signature"]["present"] and i["provenance"]["signed"] and not i["scan"].get("kev")
                                   and not i["scan"].get("os", {}).get("eosl") for i in scanned),
        "run_started": data["run_started"],
        "kev_catalog": data["kev_catalog"],
    }
    write_json(OUT / "summary.json", s)
    lines = [
        "# The 50 most-pulled Docker Official Images through shipgate's checks", "",
        f"Tag `latest`, linux/amd64, pinned by digest on {data['run_started'][:10]} (digests in [`images.json`](images.json)); "
        f"KEV catalogue {data['kev_catalog']}.", "",
        "| Check | Images | Share |", "|---|---|---|",
        f"| Sigstore/cosign signature found | {s['signature_present']}/{n} | {100 * s['signature_present'] / n:.0f}% |",
        f"| Build provenance record attached | {s['provenance_present']}/{n} | {100 * s['provenance_present'] / n:.0f}% |",
        f"| ... and that record is signed | {s['provenance_signed']}/{n} | {100 * s['provenance_signed'] / n:.0f}% |",
        f"| SBOM attached | {s['sbom_present']}/{n} | {100 * s['sbom_present'] / n:.0f}% |",
        f"| At least one known-exploited (KEV) vulnerability | {s['with_kev']}/{s['scanned']} | {100 * s['with_kev'] / max(1, s['scanned']):.0f}% |",
        f"| Base OS past end of support | {len(s['eosl'])}/{s['scanned']} | {100 * len(s['eosl']) / max(1, s['scanned']):.0f}% |",
        f"| Built more than 90 days before the run | {s['older_than_90_days']}/{len(ages)} | "
        f"{100 * s['older_than_90_days'] / max(1, len(ages)):.0f}% |",
        f"| Would pass shipgate's default policy | {s['pass_default_policy']}/{s['scanned']} | |",
        "", "Known-exploited CVEs found, and where:", "",
    ]
    lines += [f"- {k}: {', '.join(v)}" for k, v in s["kev_cves"].items()] or ["- none"]
    if s["eosl"]:
        lines += ["", f"End-of-support base OS: {', '.join(s['eosl'])}."]
    if s["skipped"]:
        lines += ["", "Skipped (no `latest` tag), so the list continues past rank 50: " +
                  ", ".join(f"{x['name']} (rank {x['rank']})" if x["rank"] else x["name"] for x in s["skipped"]) + "."]
    lines += ["", "Signature lookup: a `sha256-<digest>.sig` tag for the index or the amd64 image, or a Sigstore bundle in the "
              "OCI referrers API on Docker Hub. Provenance and SBOM: the attestation manifest BuildKit attaches to the index; "
              "\"signed\" means a DSSE envelope, which BuildKit attestations do not carry. Median image age: "
              f"{s['median_age_days']} days."]
    (OUT / "table.md").write_text("\n".join(lines) + "\n")
    print((OUT / "table.md").read_text())
    return 0


if __name__ == "__main__":
    sys.exit(main())

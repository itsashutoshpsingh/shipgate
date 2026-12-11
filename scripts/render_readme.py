"""Fill README.md from README.tmpl.md with numbers read from results/ (run by `make readme`)."""

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
R = ROOT / "results"


def main() -> None:
    t = json.loads((R / "table.json").read_text())
    s = json.loads((R / "survey" / "summary.json").read_text())
    f = json.loads((R / "feeds.json").read_text())
    g = t["gates"]
    a = json.loads((R / "admission" / "summary.json").read_text())
    labels = [("shipgate", "shipgate"), ("trivy-gate", "Trivy HIGH+ gate*"), ("cosign+trivy-critical", "Signature + Trivy CRITICAL**"),
              ("cosign-only", "Signature only")]
    gate_rows = "\n".join(f"| {lbl} | {g[k]['correct']}/{t['cases']} | {g[k]['false_allow']}/{t['deny_cases']} | "
                          f"{g[k]['false_block']}/{t['allow_cases']} |" for k, lbl in labels)
    import sys
    sys.path.insert(0, str(ROOT / "eval"))
    from score import LABELS
    case_rows = "\n".join(f"| {LABELS[r['kind']]} | {r['n']} | {r['expect']} | " + " | ".join(f"{r[k]}/{r['n']}" for k, _ in labels) + " |"
                          for r in t["rows"])
    kev_names = sorted({n for v in s["kev_cves"].values() for n in v})
    ssh = next(v for k, v in s["kev_cves"].items() if k.startswith("CVE-2026-123158"))
    vals = {
        "cases": t["cases"], "deny": t["deny_cases"], "allow": t["allow_cases"],
        "cosign_fa": g["cosign-only"]["false_allow"], "trivy_fb": g["trivy-gate"]["false_block"],
        "crit_fa": g["cosign+trivy-critical"]["false_allow"], "crit_fb": g["cosign+trivy-critical"]["false_block"],
        "sg_correct": g["shipgate"]["correct"], "sg_reasons": t["shipgate_reasons_correct"], "sg_kev": t["shipgate_kev_sets_correct"],
        "gate_rows": gate_rows, "case_rows": case_rows,
        "s_n": s["images"], "s_sig": "none" if s["signature_present"] == 0 else s["signature_present"],
        "s_prov": s["provenance_present"], "s_prov_signed": "none" if s["provenance_signed"] == 0 else s["provenance_signed"],
        "s_sbom": s["sbom_present"], "s_sig_count": s["signature_present"],
        "s_prov_signed_lc": "none" if s["provenance_signed"] == 0 else s["provenance_signed"], "s_kev": s["with_kev"],
        "s_kev_names": ", ".join(kev_names), "s_ssh_names": ", ".join(ssh), "s_pass": s["pass_default_policy"],
        "kev_version": f["kev"]["catalogVersion"], "trivy_version": f["tools"]["trivy"].replace("Version: ", ""),
        "trivy_db": f["trivy_db"]["UpdatedAt"][:19] + "Z", "cosign_version": f["tools"]["cosign"],
        "adm_kyverno": a["kyverno"], "adm_run": a["run"], "adm_safe": a["safe"], "adm_unsafe": a["unsafe"],
        "adm_safe_ok": a["safe"] - a["safe_refused"], "adm_unsafe_ok": a["unsafe"] - a["unsafe_admitted"],
        "opa_version": f["tools"]["opa"].replace("Version: ", ""),
    }
    text = (ROOT / "README.tmpl.md").read_text().format(**vals)
    (ROOT / "README.md").write_text(text)


if __name__ == "__main__":
    main()

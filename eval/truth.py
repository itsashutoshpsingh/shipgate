"""Ground truth for every corpus image, computed without Trivy.

- Supply-chain facts (signature, provenance, SBOM) are known by construction from corpus.yml.
- Known-exploited vulnerabilities come from OSV records (Debian, Alpine, Maven, PyPI exports),
  joined to the CISA KEV catalogue and matched with this script's own logic: package lists are
  read from each base image's package database, and distro versions are compared by dpkg/apk
  inside the base image itself.
- End of support comes from the distributions' published dates (EOSL table below).

The hand-written expectations in corpus.yml are checked against this; a mismatch stops the run.
Writes results/truth.json.
"""

from __future__ import annotations

import json
import sys
import zipfile
from datetime import date

from lab import RESULTS, WORK, cases, corpus, read_json, sh, write_json

OSV = WORK / "osv"
PIN_DATE = date(2026, 12, 5)

# Published end of security support. Sources: https://alpinelinux.org/releases/ ,
# https://wiki.debian.org/LTS (Debian 10 LTS ended 2024-06-30), https://www.debian.org/releases/
EOSL = {
    ("alpine", "3.14"): date(2023, 5, 1),
    ("alpine", "3.22"): date(2027, 5, 1),
    ("alpine", "3.24"): date(2028, 5, 1),  # 3.24 released June 2026; branches get two years
    ("debian", "10"): date(2024, 6, 30),
    ("debian", "12"): date(2028, 6, 30),
}


def kev_ids() -> set[str]:
    data = json.loads((WORK.parent / "feeds" / "kev.json").read_text())
    return {v["cveID"] for v in data["vulnerabilities"]}


def osv_records(ecosystem_zip: str, kev: set[str]):
    with zipfile.ZipFile(OSV / f"{ecosystem_zip}.zip") as z:
        for n in z.namelist():
            rec = json.loads(z.read(n))
            ids = {rec["id"], *rec.get("aliases", []), *rec.get("upstream", [])}
            ids = {i.replace("ALPINE-", "").replace("DEBIAN-", "") for i in ids}
            hit = ids & kev
            if hit:
                yield rec, hit


def base_packages(image: str) -> tuple[str, str, dict[str, str]]:
    """(family, version_id, {source package: version})"""
    osr = sh(["docker", "run", "--rm", "--entrypoint", "cat", image, "/etc/os-release"]).stdout
    kv = dict(line.split("=", 1) for line in osr.splitlines() if "=" in line)
    fam = kv["ID"].strip('"')
    ver = kv.get("VERSION_ID", "").strip('"')
    pkgs: dict[str, str] = {}
    if fam == "alpine":
        db = sh(["docker", "run", "--rm", "--entrypoint", "cat", image, "/lib/apk/db/installed"]).stdout
        for block in db.split("\n\n"):
            f = {ln[0]: ln[2:] for ln in block.splitlines() if len(ln) > 2 and ln[1] == ":"}
            if "P" in f:
                pkgs[f.get("o", f["P"])] = f["V"]
    else:
        out = sh(["docker", "run", "--rm", "--entrypoint", "dpkg-query", image, "-W", "-f",
                  "${source:Package}\t${source:Version}\n"]).stdout
        for line in out.splitlines():
            name, v = line.split("\t")
            pkgs[name] = v
    return fam, ver, pkgs


def compare_in_image(image: str, fam: str, pairs: list[tuple[str, str]]) -> list[int]:
    """-1/0/1 for each (a, b), using the image's own package manager."""
    if not pairs:
        return []
    if fam == "alpine":
        script = "".join(f"apk version -t '{a}' '{b}'\n" for a, b in pairs)
        out = sh(["docker", "run", "--rm", "-i", "--entrypoint", "sh", image], input=script).stdout.split()
        return [{"<": -1, "=": 0, ">": 1}[o] for o in out]
    script = "".join(
        f"if dpkg --compare-versions '{a}' lt '{b}'; then echo -1; elif dpkg --compare-versions '{a}' eq '{b}'; then echo 0; "
        f"else echo 1; fi\n" for a, b in pairs)
    out = sh(["docker", "run", "--rm", "-i", "--entrypoint", "sh", image], input=script).stdout.split()
    return [int(o) for o in out]


def base_truth(image: str, kev: set[str]) -> dict:
    fam, ver, pkgs = base_packages(image)
    major = ver.split(".")[0] if fam == "debian" else ".".join(ver.split(".")[:2])
    eco = f"Debian:{major}" if fam == "debian" else f"Alpine:v{major}"
    checks = []  # (cve, pkg, installed, introduced, fixed)
    for rec, hit in osv_records("Debian" if fam == "debian" else "Alpine", kev):
        for aff in rec.get("affected", []):
            if aff["package"]["ecosystem"] != eco or aff["package"]["name"] not in pkgs:
                continue
            for rng in aff.get("ranges", []):
                intro, fixed = "0", None
                for ev in rng["events"]:
                    intro = ev.get("introduced", intro)
                    fixed = ev.get("fixed", fixed)
                for cve in hit:
                    checks.append((cve, aff["package"]["name"], pkgs[aff["package"]["name"]], intro, fixed))
    pairs = []
    for _, _, inst, intro, fixed in checks:
        pairs.append((inst, intro if intro != "0" else inst))
        pairs.append((inst, fixed or inst))
    res = compare_in_image(image, fam, pairs)
    vulnerable = []
    for i, (cve, pkg, inst, intro, fixed) in enumerate(checks):
        ge_intro = intro == "0" or res[2 * i] >= 0
        lt_fixed = fixed is None or res[2 * i + 1] < 0
        if ge_intro and lt_fixed:
            vulnerable.append({"cve": cve, "package": pkg, "installed": inst, "fixed": fixed or ""})
    eosl_date = EOSL.get((fam, major))
    if eosl_date is None:
        raise SystemExit(f"no end-of-support date recorded for {fam} {major}")
    return {"family": fam, "version": ver, "ecosystem": eco, "packages": len(pkgs),
            "kev": sorted(vulnerable, key=lambda v: (v["cve"], v["package"])),
            "eosl": PIN_DATE > eosl_date, "eosl_date": eosl_date.isoformat()}


def _ver_tuple(v: str) -> tuple:
    out = []
    for part in v.replace("-", ".").split("."):
        out.append((0, int(part), "") if part.isdigit() else (1, 0, part))
    return tuple(out)


def payload_truth(name: str, spec: dict, kev: set[str]) -> list[dict]:
    if "maven" in spec:
        eco, zipname = "Maven", "Maven"
        g, a, v = spec["maven"].split(":")
        pkg = f"{g}:{a}"
    else:
        eco, zipname = "PyPI", "PyPI"
        pkg, v = spec["pypi"].split("==")
    found = []
    for rec, hit in osv_records(zipname, kev):
        for aff in rec.get("affected", []):
            if aff["package"]["ecosystem"] != eco or aff["package"]["name"].lower() != pkg.lower():
                continue
            affected = v in aff.get("versions", [])
            if not affected:
                for rng in aff.get("ranges", []):
                    intro, fixed, last = "0", None, None
                    for ev in rng["events"]:
                        intro = ev.get("introduced", intro)
                        fixed = ev.get("fixed", fixed)
                        last = ev.get("last_affected", last)
                    lo = intro == "0" or _ver_tuple(v) >= _ver_tuple(intro)
                    hi = (fixed is None or _ver_tuple(v) < _ver_tuple(fixed)) and (last is None or _ver_tuple(v) <= _ver_tuple(last))
                    affected |= lo and hi
            if affected:
                found += [{"cve": c, "package": pkg, "installed": v, "osv": rec["id"]} for c in sorted(hit)]
    return sorted({(f["cve"], f["package"]): f for f in found}.values(), key=lambda f: f["cve"])


def main() -> int:
    kev = kev_ids()
    c = corpus()
    images = read_json(RESULTS / "corpus_images.json")
    bases = {}
    for b in c["bases"]:
        ref = f"{images['bases'][b]['image']}@{images['bases'][b]['digest']}"
        bases[b] = base_truth(ref, kev)
        print(f"base {b:<10} {bases[b]['ecosystem']:<11} {bases[b]['packages']:>3} packages, "
              f"KEV {[v['cve'] for v in bases[b]['kev']]}, end of support {bases[b]['eosl']}")
    payloads = {n: payload_truth(n, s, kev) for n, s in c["payloads"].items()}
    for n, f in payloads.items():
        print(f"payload {n:<20} KEV {[x['cve'] for x in f]}")

    out = {"pin_date": PIN_DATE.isoformat(), "bases": bases, "payloads": payloads, "cases": {}}
    problems = []
    for case in cases():
        b = bases[case["base"]]
        rules = set(case["rules"])
        kev_found = list(b["kev"]) + (payloads[case["payload"]] if case["payload"] else [])
        if case["payload"] and ("kev" in case["rules"]) != bool(payloads[case["payload"]]):
            problems.append(f"{case['id']}: corpus.yml says kev={'kev' in case['rules']} but OSV says {payloads[case['payload']]}")
        if kev_found:
            rules.add("kev")
        if b["eosl"]:
            rules.add("eosl")
        expect = "deny" if rules else "allow"
        if case["expect"] and case["expect"] != expect:
            problems.append(f"{case['id']}: corpus.yml expects {case['expect']}, truth is {expect} ({sorted(rules)})")
        # After end of support the distro trackers stop recording new CVEs for that release,
        # so OSV cannot say whether more known-exploited bugs are present: a kev rule is then not scored.
        unknown = ["kev"] if b["eosl"] and "kev" not in rules else []
        out["cases"][case["id"]] = {"group": case["group"], "expect": expect, "rules": sorted(rules),
                                    "unknown_rules": unknown, "kev": sorted({k["cve"] for k in kev_found})}
    write_json(RESULTS / "truth.json", out)
    if problems:
        print("\n".join(problems), file=sys.stderr)
        return 1
    print(f"{len(out['cases'])} cases: {sum(v['expect'] == 'deny' for v in out['cases'].values())} deny, "
          f"{sum(v['expect'] == 'allow' for v in out['cases'].values())} allow")
    return 0


if __name__ == "__main__":
    sys.exit(main())

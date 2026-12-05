"""Collect the evidence for one image. Everything is checked against the digest, never the tag."""

from __future__ import annotations

import base64
import json
import re
from datetime import UTC, datetime

from .feeds import Feeds
from .tools import Runner, last_line

PROVENANCE_TYPES = ("https://slsa.dev/provenance/v1", "https://slsa.dev/provenance/v0.2")
SBOM_TYPES = ("https://cyclonedx.org/bom", "https://spdx.dev/Document")

_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")


def repository(ref: str) -> str:
    """'host:5000/app:1.0' -> 'host:5000/app'; 'app@sha256:..' -> 'app'."""
    ref = ref.split("@", 1)[0]
    last = ref.rsplit("/", 1)
    if ":" in last[-1]:
        ref = ref[: ref.rfind(":")]
    return ref


def _sig_flags(cfg: dict) -> list[str]:
    sig = cfg["signature"]
    flags: list[str] = []
    if sig["key"]:
        flags += ["--key", sig["key"]]
    else:
        if sig["identity"]:
            flags += ["--certificate-identity", sig["identity"]]
        else:
            flags += ["--certificate-identity-regexp", sig["identity_regexp"]]
        flags += ["--certificate-oidc-issuer", sig["issuer"]]
    if not sig["tlog"]:
        flags += ["--insecure-ignore-tlog=true"]
    if cfg["registry"]["insecure"]:
        flags += ["--allow-insecure-registry", "--allow-http-registry"]
    return flags


def resolve(runner: Runner, ref: str, cfg: dict) -> tuple[str, dict]:
    ins = ["--insecure"] if cfg["registry"]["insecure"] else []
    r = runner.run(["crane", "digest", *ins, ref])
    digest = r.out.strip()
    if r.code != 0 or not _DIGEST.match(digest):
        raise LookupError(f"cannot resolve {ref}: {last_line(r.err)}")
    pinned = f"{repository(ref)}@{digest}"
    c = runner.run(["crane", "config", *ins, pinned])
    conf = json.loads(c.out) if c.code == 0 and c.out.strip() else {}
    return pinned, conf


def verify_signature(runner: Runner, pinned: str, cfg: dict) -> dict:
    r = runner.run(["cosign", "verify", *_sig_flags(cfg), pinned])
    if r.code == 0:
        return {"verified": True, "error": ""}
    return {"verified": False, "error": last_line(r.err) or "cosign verify failed"}


def _statements(out: str) -> list[dict]:
    stmts = []
    for line in out.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        env = json.loads(line)
        payload = env.get("payload")
        if not payload:
            continue
        stmts.append(json.loads(base64.b64decode(payload)))
    return stmts


def _subject_matches(stmt: dict, digest: str) -> bool:
    want = digest.split(":", 1)[1]
    return any(s.get("digest", {}).get("sha256") == want for s in stmt.get("subject", []))


def verify_attestations(runner: Runner, pinned: str, cfg: dict, cosign_type: str, accept: tuple[str, ...]) -> list[dict]:
    r = runner.run(["cosign", "verify-attestation", "--type", cosign_type, *_sig_flags(cfg), pinned])
    if r.code != 0:
        return []
    digest = pinned.split("@", 1)[1]
    return [s for s in _statements(r.out) if s.get("predicateType") in accept and _subject_matches(s, digest)]


def provenance(runner: Runner, pinned: str, cfg: dict) -> dict:
    stmts = verify_attestations(runner, pinned, cfg, "slsaprovenance1", PROVENANCE_TYPES[:1])
    stmts += verify_attestations(runner, pinned, cfg, "slsaprovenance", PROVENANCE_TYPES[1:])
    if not stmts:
        return {"verified": False, "builder_id": "", "source_repo": "", "predicate_type": ""}
    s = stmts[0]
    p = s.get("predicate", {})
    if s["predicateType"].endswith("/v1"):
        builder = p.get("runDetails", {}).get("builder", {}).get("id", "")
        ext = p.get("buildDefinition", {}).get("externalParameters", {})
        repo = ext.get("workflow", {}).get("repository", "") or ext.get("source", "")
    else:
        builder = p.get("builder", {}).get("id", "")
        repo = p.get("invocation", {}).get("configSource", {}).get("uri", "")
    return {"verified": True, "builder_id": builder, "source_repo": repo, "predicate_type": s["predicateType"]}


def sbom(runner: Runner, pinned: str, cfg: dict) -> dict:
    stmts = verify_attestations(runner, pinned, cfg, "cyclonedx", SBOM_TYPES[:1])
    if not stmts:
        stmts = verify_attestations(runner, pinned, cfg, "spdxjson", SBOM_TYPES[1:])
    if not stmts:
        return {"verified": False, "components": 0, "format": ""}
    p = stmts[0].get("predicate", {})
    n = len(p.get("components", [])) if "components" in p else len(p.get("packages", []))
    return {"verified": True, "components": n, "format": stmts[0]["predicateType"]}


def scan(runner: Runner, pinned: str, cfg: dict, feeds: Feeds) -> dict:
    argv = ["trivy", "image", "--quiet", "--format", "json", "--scanners", "vuln", "--image-src", "remote",
            "--skip-db-update", "--skip-java-db-update", "--offline-scan"]
    if cfg["registry"]["insecure"]:
        argv.append("--insecure")
    r = runner.run([*argv, pinned])
    if r.code != 0 or not r.out.strip():
        return {"scanned": False, "error": last_line(r.err) or "trivy failed", "findings": [], "os": {}}
    return parse_trivy(json.loads(r.out), feeds)


def parse_trivy(report: dict, feeds: Feeds) -> dict:
    meta = report.get("Metadata", {}).get("OS", {}) or {}
    os_info = {"family": meta.get("Family", ""), "name": meta.get("Name", ""), "eosl": bool(meta.get("EOSL", False))}
    seen: set[tuple] = set()
    findings = []
    for res in report.get("Results", []) or []:
        for v in res.get("Vulnerabilities", []) or []:
            key = (v["VulnerabilityID"], v.get("PkgName", ""), v.get("InstalledVersion", ""), v.get("PkgPath", ""))
            if key in seen:
                continue
            seen.add(key)
            cve = v["VulnerabilityID"]
            findings.append({
                "id": cve,
                "pkg": v.get("PkgName", ""),
                "version": v.get("InstalledVersion", ""),
                "fixed": v.get("FixedVersion", "") or "",
                "severity": v.get("Severity", "UNKNOWN"),
                "path": v.get("PkgPath", "") or res.get("Target", ""),
                "kev": feeds.is_kev(cve),
                "epss": feeds.epss.get(cve),
            })
    findings.sort(key=lambda f: (not f["kev"], f["id"], f["pkg"]))
    return {"scanned": True, "error": "", "findings": findings, "os": os_info}


def age_days(conf: dict, now: datetime | None = None) -> int:
    created = conf.get("created")
    if not created:
        return -1
    ts = datetime.fromisoformat(created.replace("Z", "+00:00"))
    now = now or datetime.now(UTC)
    return max(0, (now - ts).days)


def collect(runner: Runner, ref: str, cfg: dict, feeds: Feeds) -> dict:
    pinned, conf = resolve(runner, ref, cfg)
    return {
        "ref": ref,
        "digest": pinned.split("@", 1)[1],
        "pinned": pinned,
        "age_days": age_days(conf),
        "signature": verify_signature(runner, pinned, cfg),
        "provenance": provenance(runner, pinned, cfg),
        "sbom": sbom(runner, pinned, cfg),
        "vulns": scan(runner, pinned, cfg, feeds),
        "feeds": {"kev_catalog": feeds.kev_version, "epss_date": feeds.epss_date},
    }

"""Run the gate's checks on the 50 most-pulled Docker Official Images (linux/amd64, tag latest).

What is measured per image, pinned by digest on the run date:
  - a Sigstore/cosign signature: a `sha256-<digest>.sig` tag, or a Sigstore bundle in the OCI referrers API
  - a build provenance record (in-toto SLSA) and an SBOM attached by BuildKit, and whether either is signed
  - known-exploited vulnerabilities: Trivy findings joined to the CISA KEV catalogue
  - base OS past end of support (Trivy's EOSL flag), and image age

Docker Hub supplies the list (pull counts), digests and signature lookups; manifests and layers are read
through mirror.gcr.io by digest (same bytes, same digest) because Docker Hub rate-limits anonymous pulls.
Writes results/survey/images.json, results/survey/table.md.
"""

from __future__ import annotations

import json
import os
import sys
import time
import urllib.error
import urllib.request
from datetime import UTC, datetime

from lab import RESULTS, ROOT, read_json, sh, write_json

sys.path.insert(0, str(ROOT / "src"))
from shipgate import feeds as feedmod  # noqa: E402
from shipgate.evidence import parse_trivy  # noqa: E402

UA = {"User-Agent": "shipgate-survey/0.1"}
HUB = "https://registry-1.docker.io"
MIRROR = "mirror.gcr.io"
OUT = RESULTS / "survey"
TOP = 50


HUB_INTERVAL = float(os.environ.get("SG_HUB_INTERVAL", "36"))  # anonymous Docker Hub: 100 requests an hour per address
_last_hub = [0.0]


def http(url: str, headers: dict | None = None, method: str = "GET") -> tuple[int, dict, bytes]:
    if url.startswith(HUB):
        wait = _last_hub[0] + HUB_INTERVAL - time.time()
        if wait > 0:
            time.sleep(wait)
        _last_hub[0] = time.time()
    req = urllib.request.Request(url, headers={**UA, **(headers or {})}, method=method)
    for attempt in range(5):
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                return r.status, {k.lower(): v for k, v in r.headers.items()}, r.read()
        except urllib.error.HTTPError as e:
            if e.code == 429 and attempt < 4:
                time.sleep(30 * (attempt + 1))
                continue
            return e.code, {k.lower(): v for k, v in e.headers.items()}, b""
    raise AssertionError


def top_images() -> list[dict]:
    # One page sorted by all-time pull count, highest first (the API's "ordering=pull_count" sorts descending).
    # hub.docker.com's CDN refuses Python's HTTP client and later pages; curl on page one is accepted.
    url = "https://hub.docker.com/v2/repositories/library/?page_size=100&ordering=pull_count"
    items = json.loads(sh(["curl", "-sf", "-m", "60", url]).stdout)["results"]
    counts = [x["pull_count"] for x in items]
    if counts != sorted(counts, reverse=True):
        raise SystemExit("Docker Hub did not return the list sorted by pull count")
    return [{"rank": i + 1, "name": x["name"], "pull_count": x["pull_count"], "last_updated": x.get("last_updated"),
             "deprecated": x.get("description", "").upper().startswith("DEPRECATED")} for i, x in enumerate(items)]


def token(repo: str) -> str:
    _, _, body = http(f"https://auth.docker.io/token?service=registry.docker.io&scope=repository:{repo}:pull")
    return json.loads(body)["token"]


ACCEPT = ", ".join(["application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json",
                    "application/vnd.oci.image.manifest.v1+json", "application/vnd.docker.distribution.manifest.v2+json"])


def hub_head(repo: str, ref: str, tok: str) -> str | None:
    """Digest, or None if the registry says 404. Anything else (rate limit, outage) stops the run, so a
    throttled lookup is never recorded as a missing tag or a missing signature."""
    code, h, _ = http(f"{HUB}/v2/{repo}/manifests/{ref}", {"Authorization": f"Bearer {tok}", "Accept": ACCEPT}, "HEAD")
    if code == 200:
        return h.get("docker-content-digest")
    if code == 404:
        return None
    raise RuntimeError(f"HEAD {repo}:{ref} returned {code}; rerun to resume")


def hub_referrers(repo: str, digest: str, tok: str) -> list[dict]:
    code, _, body = http(f"{HUB}/v2/{repo}/referrers/{digest}", {"Authorization": f"Bearer {tok}",
                                                                 "Accept": "application/vnd.oci.image.index.v1+json"})
    if code == 200:
        return json.loads(body).get("manifests", []) if body else []
    if code == 404:
        return []
    raise RuntimeError(f"referrers {repo}@{digest} returned {code}; rerun to resume")


def signatures(repo: str, index_digest: str, amd64: str, tok: str) -> dict:
    sig_tags = [d for d in sorted({index_digest, amd64}) if hub_head(repo, d.replace(":", "-") + ".sig", tok)]
    refs = hub_referrers(repo, index_digest, tok)
    sigstore_refs = [r for r in refs if "sigstore" in r.get("artifactType", "")]
    return {"cosign_sig_tags": sig_tags, "sigstore_referrers": len(sigstore_refs), "referrers_total": len(refs),
            "present": bool(sig_tags or sigstore_refs), "checked_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")}


def recheck_signatures(data: dict, path) -> None:
    """Second, throttled pass: strict 404 handling for every signature lookup."""
    for rec in data["images"]:
        if "skipped" in rec or rec.get("signature", {}).get("checked_at"):
            continue
        rec["signature"] = signatures(f"library/{rec['name']}", rec["index_digest"], rec["amd64_digest"], token(f"library/{rec['name']}"))
        write_json(path, data)
        print(f"recheck {rec['name']:<16} sig={rec['signature']['present']}", flush=True)


def retry_quota(argv: list[str]):
    """mirror.gcr.io has a per-minute read quota; wait it out rather than record a failure."""
    for _ in range(6):
        p = sh(argv, check=False)
        if p.returncode == 0 or "TOOMANYREQUESTS" not in p.stderr and "429" not in p.stderr:
            return p
        time.sleep(65)
    return p


def crane_json(*args: str) -> dict:
    p = retry_quota(["crane", *args])
    if p.returncode != 0:
        raise RuntimeError(p.stderr[-500:])
    return json.loads(p.stdout)


def survey_one(img: dict, fd: feedmod.Feeds) -> dict:
    name = img["name"]
    repo = f"library/{name}"
    tok = token(repo)
    index_digest = hub_head(repo, "latest", tok)
    rec = {**img, "tag": "latest"}
    if not index_digest:
        rec["skipped"] = "no latest tag on Docker Hub"
        return rec
    rec["index_digest"] = index_digest
    idx = crane_json("manifest", f"{MIRROR}/{repo}@{index_digest}")
    manifests = idx.get("manifests")
    if manifests is None:  # single-platform image
        amd64 = index_digest
        att = None
    else:
        amd64 = next((m["digest"] for m in manifests if m.get("platform", {}).get("os") == "linux"
                      and m["platform"].get("architecture") == "amd64"), None)
        att = next((m for m in manifests if m.get("annotations", {}).get("vnd.docker.reference.type") == "attestation-manifest"
                    and m["annotations"].get("vnd.docker.reference.digest") == amd64), None)
    if not amd64:
        rec["skipped"] = "no linux/amd64 image"
        return rec
    rec["amd64_digest"] = amd64
    # Signatures: cosign's tag convention, for the index and the platform image, and Sigstore bundles via referrers.
    rec["signature"] = signatures(repo, index_digest, amd64, tok)
    # BuildKit attestations
    prov, sbom, signed = [], [], False
    if att:
        am = crane_json("manifest", f"{MIRROR}/{repo}@{att['digest']}")
        for layer in am.get("layers", []):
            pt = layer.get("annotations", {}).get("in-toto.io/predicate-type", "")
            if "slsa.dev/provenance" in pt:
                prov.append(pt)
            if "spdx.dev" in pt or "cyclonedx" in pt:
                sbom.append(pt)
            if layer.get("mediaType", "").endswith("dsse.envelope.v1+json") or "dsse" in layer.get("mediaType", ""):
                signed = True
    rec["provenance"] = {"present": bool(prov), "types": sorted(set(prov)), "signed": signed and bool(prov)}
    rec["sbom"] = {"present": bool(sbom), "types": sorted(set(sbom))}
    conf = crane_json("config", f"{MIRROR}/{repo}@{amd64}")
    rec["created"] = conf.get("created")
    # Vulnerabilities
    r = retry_quota(["trivy", "image", "--quiet", "--format", "json", "--scanners", "vuln", "--image-src", "remote", "--skip-db-update",
            "--skip-java-db-update", "--offline-scan", "--timeout", "20m", f"{MIRROR}/{repo}@{amd64}"])
    if r.returncode != 0:
        rec["scan"] = {"scanned": False, "error": r.stderr.strip().splitlines()[-1][:300] if r.stderr.strip() else "trivy failed"}
    else:
        v = parse_trivy(json.loads(r.stdout), fd)
        kev = [f for f in v["findings"] if f["kev"]]
        rec["scan"] = {"scanned": True, "os": v["os"], "findings": len(v["findings"]),
                       "critical": sum(f["severity"] == "CRITICAL" for f in v["findings"]),
                       "kev": [{k: f[k] for k in ("id", "pkg", "version", "fixed", "path")} for f in kev]}
    sh(["trivy", "clean", "--scan-cache"], check=False)
    return rec


def main() -> int:
    os.chdir(ROOT)
    OUT.mkdir(parents=True, exist_ok=True)
    fd = feedmod.load({"feeds": {"kev": "feeds/kev.json", "epss": None}})
    path = OUT / "images.json"
    data = read_json(path, None) or {"run_started": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                     "kev_catalog": fd.kev_version, "images": []}
    if "top" not in data:
        data["top"] = top_images()
    done = {i["name"] for i in data["images"]}
    for img in data["top"]:
        if sum("skipped" not in i for i in data["images"]) >= TOP:
            break  # the 50 most-pulled images that publish a linux/amd64 :latest
        if img["name"] in done:
            continue
        rec = survey_one(img, fd)
        data["images"].append(rec)
        write_json(path, data)
        s = rec.get("scan", {})
        print(f"{img['name']:<16} sig={rec.get('signature', {}).get('present')!s:<5} prov={rec.get('provenance', {}).get('present')!s:<5} "
              f"sbom={rec.get('sbom', {}).get('present')!s:<5} kev={len(s.get('kev', []))} eosl={s.get('os', {}).get('eosl')} "
              f"{rec.get('skipped', '')}", flush=True)
    recheck_signatures(data, path)
    data["run_finished"] = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    write_json(path, data)
    return 0


if __name__ == "__main__":
    sys.exit(main())

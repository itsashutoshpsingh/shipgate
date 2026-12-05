import base64
import json
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "eval"))

from shipgate.tools import Result, Runner  # noqa: E402

DIGEST = "sha256:" + "ab" * 32
BUILDER = "https://github.com/acme/app/.github/workflows/release.yml@refs/heads/main"


def envelope(predicate_type: str, predicate: dict, digest: str = DIGEST) -> str:
    stmt = {"_type": "https://in-toto.io/Statement/v1", "predicateType": predicate_type,
            "subject": [{"name": "registry.example/app", "digest": {"sha256": digest.split(":")[1]}}], "predicate": predicate}
    return json.dumps({"payloadType": "application/vnd.in-toto+json", "payload": base64.b64encode(json.dumps(stmt).encode()).decode(),
                       "signatures": [{"sig": "x"}]})


def trivy_report(findings: list[tuple[str, str, str]], eosl: bool = False) -> str:
    vulns = [{"VulnerabilityID": cve, "PkgName": pkg, "InstalledVersion": "1.0", "FixedVersion": "1.1", "Severity": sev}
             for cve, pkg, sev in findings]
    return json.dumps({"Metadata": {"OS": {"Family": "alpine", "Name": "3.22.2", "EOSL": eosl}},
                       "Results": [{"Target": "app", "Vulnerabilities": vulns}, {"Target": "dup", "Vulnerabilities": vulns}]})


class FakeRunner(Runner):
    """Recorded tool output. `image` describes what the registry holds for the one test image."""

    def __init__(self, signed=True, provenance=BUILDER, sbom=True, findings=(), eosl=False, scan_ok=True):
        super().__init__()
        self.signed, self.provenance, self.sbom = signed, provenance, sbom
        self.findings, self.eosl, self.scan_ok = list(findings), eosl, scan_ok
        self.calls: list[list[str]] = []

    def run(self, argv, stdin=None, env=None):
        self.calls.append(argv)
        tool = argv[0]
        if tool == "crane" and argv[1] == "digest":
            return Result(0, DIGEST + "\n", "")
        if tool == "crane" and argv[1] == "config":
            return Result(0, json.dumps({"created": "2026-12-01T00:00:00Z"}), "")
        if tool == "cosign" and argv[1] == "verify":
            return Result(0, "[]", "") if self.signed else Result(1, "", "Error: no signatures found\nmain.go:74: error during command execution")
        if tool == "cosign" and argv[1] == "verify-attestation":
            t = argv[argv.index("--type") + 1]
            if t == "slsaprovenance1" and self.provenance:
                pred = {"runDetails": {"builder": {"id": self.provenance}},
                        "buildDefinition": {"externalParameters": {"workflow": {"repository": "https://github.com/acme/app"}}}}
                return Result(0, envelope("https://slsa.dev/provenance/v1", pred) + "\n", "")
            if t == "cyclonedx" and self.sbom:
                return Result(0, envelope("https://cyclonedx.org/bom", {"components": [{"name": "musl"}, {"name": "busybox"}]}) + "\n", "")
            return Result(1, "", "Error: no matching attestations")
        if tool == "trivy":
            if not self.scan_ok:
                return Result(1, "", "FATAL image scan error: timeout")
            return Result(0, trivy_report(self.findings, self.eosl), "")
        if tool == "opa":
            return super().run(argv, stdin, env)
        raise AssertionError(f"unexpected call {argv}")


@pytest.fixture
def kev_file(tmp_path):
    p = tmp_path / "kev.json"
    p.write_text(json.dumps({"catalogVersion": "2026.12.04", "vulnerabilities": [{"cveID": "CVE-2021-44228"}]}))
    return p


@pytest.fixture
def config_file(tmp_path, kev_file):
    p = tmp_path / "shipgate.yaml"
    p.write_text(f"signature:\n  key: cosign.pub\nprovenance:\n  builders: ['{BUILDER}']\nfeeds:\n  kev: {kev_file}\n")
    return p


needs_opa = pytest.mark.skipif(shutil.which("opa") is None, reason="opa not installed")

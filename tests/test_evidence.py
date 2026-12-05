import json

from conftest import BUILDER, DIGEST, FakeRunner, envelope, trivy_report
from shipgate import config, evidence, feeds


def cfg(config_file):
    return config.load(config_file)


def test_repository_parsing():
    assert evidence.repository("localhost:5000/corpus/app:1") == "localhost:5000/corpus/app"
    assert evidence.repository("ghcr.io/a/b@sha256:" + "0" * 64) == "ghcr.io/a/b"
    assert evidence.repository("nginx") == "nginx"
    assert evidence.repository("registry:5000/app") == "registry:5000/app"


def test_everything_checked_against_digest(config_file):
    c = cfg(config_file)
    r = FakeRunner()
    ev = evidence.collect(r, "registry.example/app:1", c, feeds.load(c))
    assert ev["pinned"] == f"registry.example/app@{DIGEST}"
    for call in r.calls[1:]:
        assert call[-1] == ev["pinned"], call
    assert ev["signature"]["verified"] and ev["provenance"]["builder_id"] == BUILDER
    assert ev["sbom"]["components"] == 2


def test_attestation_for_another_digest_is_ignored():
    other = "sha256:" + "cd" * 32
    out = envelope("https://slsa.dev/provenance/v1", {}, digest=other)
    stmt = evidence._statements(out)[0]
    assert not evidence._subject_matches(stmt, DIGEST)


def test_trivy_parsing_joins_kev_and_dedupes(kev_file):
    fd = feeds.Feeds()
    fd.kev, fd.kev_version = feeds.load_kev(kev_file)
    rep = json.loads(trivy_report([("CVE-2021-44228", "log4j-core", "CRITICAL"), ("CVE-2020-9548", "jackson-databind", "CRITICAL")],
                                  eosl=True))
    v = evidence.parse_trivy(rep, fd)
    assert len(v["findings"]) == 2  # the duplicate Result is collapsed
    assert v["findings"][0]["id"] == "CVE-2021-44228" and v["findings"][0]["kev"]
    assert not v["findings"][1]["kev"]
    assert v["os"]["eosl"]


def test_unsigned_image_reports_cosign_error(config_file):
    c = cfg(config_file)
    ev = evidence.collect(FakeRunner(signed=False), "registry.example/app:1", c, feeds.load(c))
    assert not ev["signature"]["verified"]
    assert "error during command execution" in ev["signature"]["error"]


def test_epss_file(tmp_path):
    p = tmp_path / "epss.csv"
    p.write_text("#model_version:v2025.03.14,score_date:2026-12-04T00:00:00+0000\ncve,epss,percentile\nCVE-2021-44228,0.94,0.99\n")
    scores, date = feeds.load_epss(p)
    assert scores["CVE-2021-44228"] == 0.94 and date == "2026-12-04"

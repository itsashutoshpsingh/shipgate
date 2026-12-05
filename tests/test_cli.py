import json

import pytest

from conftest import BUILDER, FakeRunner, needs_opa
from shipgate import cli


def run(config_file, tmp_path, runner, capsys):
    out = tmp_path / "out.json"
    args = cli.argparse.Namespace(images=["registry.example/app:1"], config=str(config_file), json=str(out),
                                  attest=False, attest_key=None, insecure=False)
    code = cli.check(args, runner)
    return code, json.loads(out.read_text()), capsys.readouterr().out


@needs_opa
def test_good_image_allowed(config_file, tmp_path, capsys):
    code, res, text = run(config_file, tmp_path, FakeRunner(), capsys)
    assert code == 0 and res[0]["decision"]["allow"]
    assert text.startswith("ALLOW")


@needs_opa
@pytest.mark.parametrize("kw, rule", [
    ({"signed": False}, "signature"),
    ({"provenance": None}, "provenance"),
    ({"provenance": "https://ci.example.invalid/x"}, "provenance"),
    ({"sbom": False}, "sbom"),
    ({"findings": [("CVE-2021-44228", "log4j-core", "CRITICAL")]}, "kev"),
    ({"eosl": True}, "eosl"),
    ({"scan_ok": False}, "scan"),
])
def test_each_rule_blocks(config_file, tmp_path, capsys, kw, rule):
    code, res, _ = run(config_file, tmp_path, FakeRunner(**kw), capsys)
    assert code == 1
    assert {d["rule"] for d in res[0]["decision"]["deny"]} == {rule}


@needs_opa
def test_critical_not_kev_is_a_warning(config_file, tmp_path, capsys):
    code, res, text = run(config_file, tmp_path, FakeRunner(findings=[("CVE-2020-9548", "jackson-databind", "CRITICAL")]), capsys)
    assert code == 0
    assert [w["rule"] for w in res[0]["decision"]["warn"]] == ["severity"]
    assert "not known exploited" in text


@needs_opa
def test_job_summary_written(config_file, tmp_path, capsys, monkeypatch):
    summary = tmp_path / "summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    run(config_file, tmp_path, FakeRunner(signed=False), capsys)
    assert "blocked" in summary.read_text()
    assert BUILDER in summary.read_text()

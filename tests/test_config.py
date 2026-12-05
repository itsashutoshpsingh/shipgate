import pytest

from shipgate import config


def test_defaults_fail_closed(tmp_path):
    p = tmp_path / "c.yaml"
    p.write_text("signature: {key: k.pub}\n")
    c = config.load(p)
    assert c["provenance"]["required"] and c["sbom"]["required"]
    assert c["vulnerabilities"]["deny_kev"] and c["base"]["deny_eosl"]


def test_needs_exactly_one_signer(tmp_path):
    p = tmp_path / "c.yaml"
    p.write_text("signature: {key: k.pub, identity: x, issuer: y}\n")
    with pytest.raises(config.ConfigError):
        config.load(p)
    with pytest.raises(config.ConfigError):
        config.load(None)


def test_keyless_needs_issuer(tmp_path):
    p = tmp_path / "c.yaml"
    p.write_text("signature: {identity: https://github.com/a/b/.github/workflows/x.yml@refs/heads/main}\n")
    with pytest.raises(config.ConfigError, match="issuer"):
        config.load(p)


def test_unknown_setting_rejected(tmp_path):
    p = tmp_path / "c.yaml"
    p.write_text("signature: {key: k.pub}\nvulnerabilities: {deny_kevv: true}\n")
    with pytest.raises(config.ConfigError, match="deny_kevv"):
        config.load(p)

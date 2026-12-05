"""Gate settings (shipgate.yaml) with defaults that fail closed."""

from __future__ import annotations

import copy
from pathlib import Path

import yaml

DEFAULTS: dict = {
    # Exactly one of key, or identity + issuer (keyless Sigstore), must be set.
    "signature": {"key": None, "identity": None, "identity_regexp": None, "issuer": None, "tlog": True},
    "provenance": {"required": True, "builders": [], "source_repos": []},
    "sbom": {"required": True},
    "vulnerabilities": {
        "deny_kev": True,
        "deny_epss_above": None,
        "warn_severity": ["CRITICAL"],
        "accepted": [],  # CVE ids accepted by a written exception
    },
    "base": {"deny_eosl": True, "warn_age_days": 90},
    "feeds": {"kev": "feeds/kev.json", "epss": None},
    "registry": {"insecure": False},
}


class ConfigError(ValueError):
    pass


def _merge(base: dict, over: dict) -> dict:
    out = copy.deepcopy(base)
    for k, v in (over or {}).items():
        if k not in out:
            raise ConfigError(f"unknown setting: {k}")
        if isinstance(out[k], dict) and isinstance(v, dict):
            for kk in v:
                if kk not in out[k]:
                    raise ConfigError(f"unknown setting: {k}.{kk}")
            out[k] = {**out[k], **v}
        else:
            out[k] = v
    return out


def load(path: str | Path | None, overrides: dict | None = None) -> dict:
    data = {}
    if path:
        data = yaml.safe_load(Path(path).read_text()) or {}
    cfg = _merge(DEFAULTS, data)
    if overrides:
        cfg = _merge(cfg, overrides)
    sig = cfg["signature"]
    keyless = bool(sig["identity"] or sig["identity_regexp"])
    if bool(sig["key"]) == keyless:
        raise ConfigError("set either signature.key or signature.identity/identity_regexp + issuer")
    if keyless and not sig["issuer"]:
        raise ConfigError("keyless signatures need signature.issuer")
    return cfg

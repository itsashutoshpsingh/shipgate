"""CISA KEV catalogue and (optional) FIRST EPSS scores, read from local pinned files."""

from __future__ import annotations

import csv
import gzip
import json
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class Feeds:
    kev: dict[str, dict] = field(default_factory=dict)  # CVE id -> KEV record
    kev_version: str = ""
    epss: dict[str, float] = field(default_factory=dict)
    epss_date: str = ""

    def is_kev(self, cve: str) -> bool:
        return cve in self.kev


def load_kev(path: str | Path) -> tuple[dict[str, dict], str]:
    data = json.loads(Path(path).read_text())
    vulns = {v["cveID"]: v for v in data["vulnerabilities"]}
    return vulns, data.get("catalogVersion", "")


def load_epss(path: str | Path) -> tuple[dict[str, float], str]:
    p = Path(path)
    opener = gzip.open if p.suffix == ".gz" else open
    scores: dict[str, float] = {}
    date = ""
    with opener(p, "rt") as fh:
        first = fh.readline()
        if first.startswith("#"):
            # "#model_version:v2025.03.14,score_date:2026-12-04T00:00:00+0000"
            for part in first.lstrip("#").strip().split(","):
                if part.startswith("score_date:"):
                    date = part.split(":", 1)[1][:10]
        else:
            fh.seek(0)
        for row in csv.DictReader(fh):
            scores[row["cve"]] = float(row["epss"])
    return scores, date


def load(cfg: dict) -> Feeds:
    f = Feeds()
    f.kev, f.kev_version = load_kev(cfg["feeds"]["kev"])
    if cfg["feeds"].get("epss"):
        f.epss, f.epss_date = load_epss(cfg["feeds"]["epss"])
    return f

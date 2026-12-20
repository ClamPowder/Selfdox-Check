from __future__ import annotations

from dataclasses import asdict, dataclass

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}


@dataclass(frozen=True)
class Finding:
    severity: str      # high | medium | low
    kind: str          # commit-identity | your-identifier | home-path | email | exif-gps | exif-device | doc-author | github
    where: str         # "commit 1a2b3c4 (author)", "README.md @ 1a2b3c4", "repo ClamPowder/x"
    value: str         # the leaked value (shown masked unless --show)
    fix: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def mask(v: str) -> str:
    if "@" in v:
        local, dom = v.split("@", 1)
        return local[:2] + "•" * max(1, len(local) - 2) + "@" + dom
    if len(v) <= 4:
        return "•" * len(v)
    return v[:2] + "•" * (len(v) - 4) + v[-2:]


def sort_key(f: Finding):
    return (SEVERITY_ORDER.get(f.severity, 9), f.kind, f.where, f.value)

"""selfdox-check: find where your identity leaks from git history, files and your GitHub account.

  selfdox-check [PATH ...]              scan repos or folders (default: current directory)
  selfdox-check --github USER           scan a GitHub account's public footprint
  selfdox-check --me "Jane Doe" --me jane@gmail.com --me 613-555-0100 ...
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import __version__, github, gitscan
from .findings import SEVERITY_ORDER, Finding, mask, sort_key

COLORS = {"high": "\033[31m", "medium": "\033[33m", "low": "\033[2m"}
RESET = "\033[0m"


def load_me(args) -> list[str]:
    mine = list(args.me or [])
    path = args.me_file or (Path(os.environ["SELFDOX_ME"]) if os.environ.get("SELFDOX_ME") else None)
    if path is None:
        default = Path.home() / ".config" / "selfdox" / "me.txt"
        path = default if default.exists() else None
    if path:
        mine += [ln.strip() for ln in Path(path).read_text(encoding="utf-8").splitlines()
                 if ln.strip() and not ln.lstrip().startswith("#")]
    return [m for m in dict.fromkeys(mine) if len(m) >= 3]


def dedupe(findings: list[Finding]) -> list[Finding]:
    """One line per (kind, value, file path); keep the most severe."""
    best: dict[tuple, Finding] = {}
    for f in findings:
        path = f.where.split(" (blob ")[0]
        key = (f.kind, f.value.lower(), path)
        if key not in best or SEVERITY_ORDER[f.severity] < SEVERITY_ORDER[best[key].severity]:
            best[key] = f
    return sorted(best.values(), key=sort_key)


def render(findings: list[Finding], show: bool, color: bool) -> str:
    if not findings:
        return "No leaks found."
    lines = []
    fixes: dict[str, str] = {}
    for f in findings:
        tag = f.severity.upper().ljust(6)
        if color:
            tag = COLORS[f.severity] + tag + RESET
        lines.append(f"{tag} {f.kind:<16} {f.value if show else mask_value(f)}  —  {f.where}")
        fixes.setdefault(f.kind, f.fix)
    lines.append("")
    lines += [f"How to fix {k}: {v}" for k, v in fixes.items() if v]
    counts = {s: sum(f.severity == s for f in findings) for s in SEVERITY_ORDER}
    lines.append("")
    lines.append(" · ".join(f"{n} {s}" for s, n in counts.items() if n))
    return "\n".join(lines)


def mask_value(f: Finding) -> str:
    v = f.value
    if "<" in v and v.endswith(">"):                    # "Name <email>"
        name, _, email = v[:-1].rpartition("<")
        return f"{mask(name.strip())} <{mask(email)}>"
    if ": " in v and f.kind in ("exif-device", "github"):
        label, _, rest = v.partition(": ")
        return f"{label}: {mask(rest)}"
    if f.kind in ("exif-gps",):
        return v
    if f.kind == "home-path":
        head, sep, user = v.replace("\\", "/").rpartition("/")
        return v[: len(v) - len(user)] + mask(user)
    return mask(v)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="selfdox-check", description=__doc__.split("\n")[0],
                                 formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__.split("\n", 2)[2])
    ap.add_argument("paths", nargs="*", type=Path, help="git repos or folders to scan")
    ap.add_argument("--github", metavar="USER", help="also scan this GitHub account's public footprint")
    ap.add_argument("--me", action="append", metavar="VALUE", help="your name, email, phone, handle (repeatable)")
    ap.add_argument("--me-file", type=Path, help="file of identifiers, one per line (default ~/.config/selfdox/me.txt)")
    ap.add_argument("--exclude", action="append", default=[], metavar="GLOB",
                    help="skip file contents matching this path glob, e.g. 'tests/*' (repeatable; also read from .selfdoxignore)")
    ap.add_argument("--head-only", action="store_true", help="scan only current files, not every version in history")
    ap.add_argument("--no-emails", action="store_true", help="don't report other email addresses found in files")
    ap.add_argument("--commit-pages", type=int, default=3, help="GitHub: pages of 100 commits per repo (default 3)")
    ap.add_argument("--min-severity", choices=list(SEVERITY_ORDER), default="low")
    ap.add_argument("--show", action="store_true", help="print leaked values in full (masked by default)")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("--version", action="version", version=__version__)
    a = ap.parse_args(argv)

    try:
        mine = load_me(a)
    except OSError as e:
        print(f"error: can't read identifiers: {e}", file=sys.stderr)
        return 2
    paths = a.paths or ([] if a.github else [Path.cwd()])
    findings: list[Finding] = []
    notes: list[str] = []
    for p in paths:
        if not p.exists():
            print(f"error: {p} doesn't exist", file=sys.stderr)
            return 2
        if gitscan.is_repo(p):
            findings += gitscan.scan_repo(p, mine, not a.no_emails, history=not a.head_only, exclude=a.exclude)
            notes.append(f"{p}: {'current files' if a.head_only else 'all commits and every file version'} scanned")
        else:
            findings += gitscan.scan_dir(p, mine, not a.no_emails, exclude=a.exclude)
            notes.append(f"{p}: folder scanned (not a git repo)")
    if a.github:
        try:
            gh, gh_notes = github.scan_account(a.github, mine, max_commit_pages=a.commit_pages)
        except github.RateLimited as e:
            print(f"error: {e}", file=sys.stderr)
            return 2
        except OSError as e:
            print(f"error: couldn't reach GitHub: {e}", file=sys.stderr)
            return 2
        findings += gh
        notes += gh_notes

    cutoff = SEVERITY_ORDER[a.min_severity]
    findings = [f for f in dedupe(findings) if SEVERITY_ORDER[f.severity] <= cutoff]
    if a.json:
        rows = [f.to_dict() if a.show else {**f.to_dict(), "value": mask_value(f)} for f in findings]
        print(json.dumps({"findings": rows, "notes": notes}, indent=1))
    else:
        if not mine:
            print("Tip: add --me with your real name, personal emails and phone to catch exact matches.\n", file=sys.stderr)
        print(render(findings, a.show, sys.stdout.isatty() and not os.environ.get("NO_COLOR")))
        for n in notes:
            print(f"  {n}", file=sys.stderr)
    worst = min((SEVERITY_ORDER[f.severity] for f in findings), default=None)
    return 0 if worst is None else (1 if worst <= SEVERITY_ORDER["medium"] else 0)

"""Scan a local git repository: every commit's identities and every file version ever committed."""
from __future__ import annotations

import subprocess  # nosec B404: git is called with argument lists, never a shell
import fnmatch
from pathlib import Path

from . import detectors as d
from .findings import Finding

MAX_BLOB = 20 * 1024 * 1024
NOREPLY = ("@users.noreply.github.com", "@noreply.github.com", "@users.noreply.gitlab.com")
SAFE_IDENTITY_EMAILS = ("noreply@github.com", "action@github.com", "actions@github.com",
                        "41898282+github-actions[bot]@users.noreply.github.com")

FIX_IDENTITY = ("Rewrite with git filter-repo --mailmap, force-push, then set "
                "`git config user.email <id>+<user>@users.noreply.github.com` in this repo and turn on "
                "GitHub → Settings → Emails → 'Block command line pushes that expose my email'.")
FIX_CONTENT = ("Remove it from the file, then purge old versions with "
               "git filter-repo --replace-text (or --invert-paths for whole files) and force-push.")
FIX_EXIF = "Strip metadata (exiftool -all= FILE), commit, then purge the old version from history."


def git(repo: Path, *args: str, input: bytes | None = None) -> bytes:
    return subprocess.run(["git", "-C", str(repo), *args], input=input, capture_output=True, check=True).stdout  # nosec B603 B607


def is_repo(path: Path) -> bool:
    try:
        return git(path, "rev-parse", "--is-inside-work-tree").strip() == b"true"
    except (subprocess.CalledProcessError, FileNotFoundError):
        return False


def scan_identities(repo: Path, mine: list[str]) -> list[Finding]:
    out: dict[tuple, Finding] = {}
    log = git(repo, "log", "--all", "--format=%h%x00%an%x00%ae%x00%cn%x00%ce%x00%(trailers:key=Co-authored-by,valueonly,separator=%x01)")
    for line in log.decode("utf-8", "replace").splitlines():
        parts = line.split("\x00")
        if len(parts) < 5:
            continue
        sha, an, ae, cn, ce = parts[:5]
        coauthors = [c for c in (parts[5].split("\x01") if len(parts) > 5 else []) if c.strip()]
        people = [("author", an, ae), ("committer", cn, ce)]
        for c in coauthors:
            name, _, email = c.strip().rpartition("<")
            people.append(("co-author", name.strip(), email.rstrip(">")))
        for role, name, email in people:
            low = email.lower()
            if not low or low.endswith(NOREPLY) or low in SAFE_IDENTITY_EMAILS:
                hit_name = name and any(m.lower() == name.lower() for m in mine)
                if hit_name:
                    key = ("name", name)
                    out.setdefault(key, Finding("high", "your-identifier", f"commit {sha} ({role} name)", name, FIX_IDENTITY))
                continue
            sev = "high" if any(m.lower() in (low, name.lower()) for m in mine) else "medium"
            key = ("email", low)
            prev = out.get(key)
            if prev is None or (sev == "high" and prev.severity != "high"):
                out[key] = Finding(sev, "commit-identity", f"commit {sha} ({role})", f"{name} <{email}>", FIX_IDENTITY)
    return list(out.values())


def iter_blobs(repo: Path):
    """Yield (path, first_commit_short_sha, bytes) for every distinct file version in all history."""
    objs = git(repo, "rev-list", "--all", "--objects").decode("utf-8", "replace").splitlines()
    candidates = [(o.split(" ", 1)[0], o.split(" ", 1)[1]) for o in objs if " " in o]
    if not candidates:
        return
    check = git(repo, "cat-file", "--batch-check=%(objectname) %(objecttype) %(objectsize)",
                input="\n".join(c[0] for c in candidates).encode())
    meta = {}
    for row in check.decode().splitlines():
        oid, typ, size = row.split(" ")
        meta[oid] = (typ, int(size))
    blobs = [(oid, path) for oid, path in candidates if meta.get(oid, ("", 0))[0] == "blob" and meta[oid][1] <= MAX_BLOB]
    unique = list(dict((oid, path) for oid, path in reversed(blobs)).items())[::-1]   # first path seen per blob
    if not unique:
        return
    with subprocess.Popen(["git", "-C", str(repo), "cat-file", "--batch"], stdin=subprocess.PIPE,  # nosec B603 B607
                          stdout=subprocess.PIPE) as proc:
        if proc.stdin is None or proc.stdout is None:
            raise RuntimeError("git cat-file didn't start")
        for oid, path in unique:
            proc.stdin.write(oid.encode() + b"\n")
            proc.stdin.flush()
            header = proc.stdout.readline().split()
            size = int(header[2])
            data = proc.stdout.read(size)
            proc.stdout.read(1)                     # trailing newline
            yield path, oid[:7], data
        proc.stdin.close()


def scan_content(path: str, data: bytes, where: str, mine: list[str], all_emails: bool) -> list[Finding]:
    out: list[Finding] = []
    low = path.lower()
    for hit in d.identifiers(data, mine):
        out.append(Finding("high", "your-identifier", where, hit, FIX_CONTENT))
    info = d.exif(data) if low.endswith((".jpg", ".jpeg", ".tif", ".tiff", ".png", ".heic", ".dng")) else {}
    if info.get("GPS"):
        out.append(Finding("high", "exif-gps", where, "GPS coordinates", FIX_EXIF))
    for k in ("BodySerialNumber", "CameraSerialNumber", "LensSerialNumber", "Artist", "CameraOwnerName", "XPAuthor", "Copyright"):
        if info.get(k):
            out.append(Finding("medium", "exif-device", where, f"{k}: {info[k]}", FIX_EXIF))
    if low.endswith((".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp")):
        out += [Finding("medium", "doc-author", where, a, FIX_CONTENT) for a in d.office_authors(data)]
    elif low.endswith(".pdf"):
        out += [Finding("medium", "doc-author", where, a, FIX_CONTENT) for a in d.pdf_authors(data)]
    if not low.endswith(d.TEXT_SKIP_EXT):
        # .pyc and other compiled files embed absolute build paths, so check binaries for home paths too
        out += [Finding("medium", "home-path", where, p, FIX_CONTENT) for p in d.home_paths(data)]
        if all_emails and not d.is_binary(data):
            out += [Finding("low", "email", where, e, FIX_CONTENT) for e in d.emails(data)]
    return out


def excluded(path: str, patterns: list[str]) -> bool:
    path = path.replace("\\", "/")
    return any(fnmatch.fnmatch(path, p) or fnmatch.fnmatch(path, p.rstrip("/") + "/*") for p in patterns)


def load_ignore(root: Path) -> list[str]:
    """Patterns from .selfdoxignore at the repo or folder root (gitignore-style globs, # comments)."""
    f = root / ".selfdoxignore"
    if not f.is_file():
        return []
    return [ln.strip() for ln in f.read_text(encoding="utf-8").splitlines() if ln.strip() and not ln.startswith("#")]


def scan_repo(repo: Path, mine: list[str], all_emails: bool = True, history: bool = True,
              exclude: list[str] | None = None) -> list[Finding]:
    exclude = [*(exclude or []), *load_ignore(repo)]
    findings = scan_identities(repo, mine)        # commit identities are never excluded
    if history:
        for path, oid, data in iter_blobs(repo):
            if not excluded(path, exclude):
                findings += scan_content(path, data, f"{path} (blob {oid})", mine, all_emails)
    else:
        for rel in git(repo, "ls-files", "-z").split(b"\0"):
            if rel:
                p = repo / rel.decode("utf-8", "replace")
                if excluded(rel.decode("utf-8", "replace"), exclude):
                    continue
                if p.is_file() and p.stat().st_size <= MAX_BLOB:
                    findings += scan_content(str(rel.decode()), p.read_bytes(), str(rel.decode()), mine, all_emails)
    return findings


def scan_dir(root: Path, mine: list[str], all_emails: bool = True, exclude: list[str] | None = None) -> list[Finding]:
    """Plain folder (not a repo): scan files on disk, skipping .git."""
    exclude = [*(exclude or []), *load_ignore(root)]
    out: list[Finding] = []
    for p in sorted(root.rglob("*")):
        if ".git" in p.parts or not p.is_file() or p.is_symlink() or p.stat().st_size > MAX_BLOB:
            continue
        rel = p.relative_to(root).as_posix()
        if excluded(rel, exclude):
            continue
        out += scan_content(rel, p.read_bytes(), rel, mine, all_emails)
    return out

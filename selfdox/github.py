"""Scan what a GitHub account shows the public: profile, commit emails, push events, gists and GPG keys.

Uses the public REST API with the standard library. Set GITHUB_TOKEN to raise the rate limit from 60 to 5,000
requests an hour (a token with no scopes is enough, and it never leaves api.github.com).
"""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from typing import Callable

from . import gitscan
from .findings import Finding

API = "https://api.github.com"
ALLOWED = ("https://api.github.com/", "https://gist.githubusercontent.com/")


class _GitHubOnlyRedirects(urllib.request.HTTPRedirectHandler):
    """Follow redirects (renamed repos) but never off GitHub."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.startswith(ALLOWED):
            raise urllib.error.HTTPError(newurl, code, f"refusing redirect to {newurl}", headers, fp)
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None and not newurl.startswith(API):
            new.remove_header("Authorization")               # the token only ever goes to api.github.com
        return new


_OPENER = urllib.request.build_opener(_GitHubOnlyRedirects)
Fetch = Callable[[str], object]

FIX_PROFILE = "Edit or clear it at github.com/settings/profile."
FIX_GPG = "A GPG key's user IDs are public. Make a new key whose only UID is your noreply address and delete this one."
FIX_EVENT = ("Push events are public for 90 days and copied by archives like GH Archive. "
             "Fix the commits (see commit-identity) and contact GitHub Support to purge cached views.")


class RateLimited(RuntimeError):
    pass


def default_fetch(token: str | None = None) -> Fetch:
    def fetch(url: str):
        if not url.startswith(ALLOWED):
            raise ValueError(f"refusing to fetch {url}")       # only ever talk to GitHub
        req = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json",
                                                   "User-Agent": "selfdox-check", "X-GitHub-Api-Version": "2022-11-28"})
        if token and url.startswith(API):
            req.add_header("Authorization", f"Bearer {token}")
        try:
            with _OPENER.open(req, timeout=20) as r:  # nosec B310: scheme and host checked above and on redirect
                body = r.read(20_000_000)
        except urllib.error.HTTPError as e:
            if e.code in (403, 429) and e.headers.get("X-RateLimit-Remaining") == "0":
                raise RateLimited("GitHub API rate limit reached; set GITHUB_TOKEN and try again") from None
            if e.code in (404, 409, 451):       # missing, empty repo, blocked
                return None
            raise
        if url.startswith(API):
            return json.loads(body)
        return body
    return fetch


def _pages(fetch: Fetch, url: str, max_pages: int):
    sep = "&" if "?" in url else "?"
    for page in range(1, max_pages + 1):
        rows = fetch(f"{url}{sep}per_page=100&page={page}")
        if not rows:
            return
        yield from rows
        if len(rows) < 100:
            return


def scan_account(user: str, mine: list[str], fetch: Fetch | None = None, max_commit_pages: int = 3,
                 include_forks: bool = False) -> tuple[list[Finding], list[str]]:
    """Return (findings, notes). Notes are progress/limit messages for the user."""
    fetch = fetch or default_fetch(os.environ.get("GITHUB_TOKEN"))
    findings: list[Finding] = []
    notes: list[str] = []
    mine_low = {m.lower() for m in mine if m}

    def sev(*vals: str) -> str:
        return "high" if any(v and v.lower() in mine_low for v in vals) else "medium"

    profile = fetch(f"{API}/users/{user}") or {}
    if not profile:
        return [], [f"GitHub user {user} not found"]
    for field, label in (("name", "Profile name"), ("email", "Public profile email"), ("location", "Location"),
                         ("company", "Company"), ("blog", "Website"), ("twitter_username", "Twitter/X handle")):
        v = (profile.get(field) or "").strip()
        if v:
            findings.append(Finding(sev(v) if field != "email" else "high", "github",
                                    f"profile {field}", f"{label}: {v}", FIX_PROFILE))
    if profile.get("bio"):
        for hit in gitscan.d.identifiers(profile["bio"].encode(), mine):
            findings.append(Finding("high", "your-identifier", "profile bio", hit, FIX_PROFILE))

    for key in fetch(f"{API}/users/{user}/gpg_keys") or []:
        for e in key.get("emails") or []:
            addr = e.get("email", "")
            if addr and not addr.lower().endswith(gitscan.NOREPLY):
                findings.append(Finding("high", "github", f"GPG key {key.get('key_id', '?')}", addr, FIX_GPG))

    seen: dict[str, Finding] = {}

    def commit_identity(where: str, name: str, email: str, fix: str):
        low = (email or "").lower()
        if not low or low.endswith(gitscan.NOREPLY) or low in gitscan.SAFE_IDENTITY_EMAILS:
            return
        f = Finding(sev(email, name), "commit-identity", where, f"{name} <{email}>", fix)
        prev = seen.get(low)
        if prev is None or (f.severity == "high" and prev.severity != "high"):
            seen[low] = f

    for ev in fetch(f"{API}/users/{user}/events/public?per_page=100") or []:
        if ev.get("type") == "PushEvent":
            for c in (ev.get("payload") or {}).get("commits") or []:
                a = c.get("author") or {}
                commit_identity(f"push event {ev.get('repo', {}).get('name', '?')} {c.get('sha', '')[:7]}",
                                a.get("name", ""), a.get("email", ""), FIX_EVENT)

    repos = list(_pages(fetch, f"{API}/users/{user}/repos?type=owner&sort=pushed", 10))
    for repo in repos:
        if repo.get("fork") and not include_forks:
            continue
        full = repo["full_name"]
        n = 0
        for c in _pages(fetch, f"{API}/repos/{full}/commits", max_commit_pages):
            n += 1
            commit = c.get("commit") or {}
            for role in ("author", "committer"):
                p = commit.get(role) or {}
                commit_identity(f"{full} commit {c.get('sha', '')[:7]} ({role})", p.get("name", ""), p.get("email", ""),
                                gitscan.FIX_IDENTITY)
        if n >= 100 * max_commit_pages:
            notes.append(f"{full}: checked the newest {n} commits only (--commit-pages to go deeper, or clone it and scan locally)")

    for gist in _pages(fetch, f"{API}/users/{user}/gists", 3):
        for fname, meta in (gist.get("files") or {}).items():
            raw = meta.get("raw_url")
            if not raw or (meta.get("size") or 0) > gitscan.MAX_BLOB:
                continue
            data = fetch(raw)
            if isinstance(data, bytes):
                findings += gitscan.scan_content(fname, data, f"gist {gist.get('id', '')[:8]}/{fname}", mine, True)

    findings += list(seen.values())
    notes.insert(0, f"GitHub {user}: {len(repos)} repos, public events, {'GPG keys'}, gists checked")
    return findings, notes

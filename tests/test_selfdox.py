import io
import json
import struct
import subprocess
import zipfile

import pytest

from selfdox import cli, detectors, github, gitscan
from selfdox.findings import mask

ME = ["Sample Person", "sample.person@gmail.com", "613-555-0142"]


# ---------------------------------------------------------------- fixtures
def run(repo, *args, env=None):
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, env=env)


def commit(repo, files: dict, name="Sample Person", email="sample.person@gmail.com", msg="c"):
    for path, data in files.items():
        p = repo / path
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data if isinstance(data, bytes) else data.encode())
    run(repo, "add", "-A")
    run(repo, "-c", f"user.name={name}", "-c", f"user.email={email}", "commit", "-q", "-m", msg)


@pytest.fixture
def repo(tmp_path):
    r = tmp_path / "repo"
    r.mkdir()
    run(r, "init", "-q", "-b", "main")
    return r


def tiff_with_gps(serial: str = "SN12345") -> bytes:
    e = "<"
    serial_b = serial.encode() + b"\x00"
    # IFD0 at 8: 3 entries (Make, BodySerialNumber via ExifIFD is simplified into IFD0, GPS pointer)
    entries = 3
    ifd0 = 8
    gps_ifd = ifd0 + 2 + entries * 12 + 4
    data_off = gps_ifd + 2 + 2 * 12 + 4
    buf = bytearray(b"II*\x00" + struct.pack(e + "I", ifd0))
    buf += struct.pack(e + "H", entries)
    buf += struct.pack(e + "HHII", 0x010F, 2, 4, int.from_bytes(b"Cam\x00", "little"))      # Make "Cam" inline
    buf += struct.pack(e + "HHII", 0xA431, 2, len(serial_b), data_off)                     # BodySerialNumber
    buf += struct.pack(e + "HHII", 0x8825, 4, 1, gps_ifd)                                  # GPS IFD pointer
    buf += struct.pack(e + "I", 0)
    buf += struct.pack(e + "H", 2)
    buf += struct.pack(e + "HHII", 2, 5, 3, 0)                                             # GPSLatitude
    buf += struct.pack(e + "HHII", 4, 5, 3, 0)                                             # GPSLongitude
    buf += struct.pack(e + "I", 0)
    buf += serial_b
    return bytes(buf)


def jpeg(tiff: bytes) -> bytes:
    app1 = b"Exif\x00\x00" + tiff
    return b"\xff\xd8\xff\xe1" + struct.pack(">H", len(app1) + 2) + app1 + b"\xff\xda\x00\x02\xff\xd9"


def docx(author: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("[Content_Types].xml", "<Types/>")
        z.writestr("docProps/core.xml", f'<cp:coreProperties xmlns:cp="x" xmlns:dc="y"><dc:creator>{author}</dc:creator>'
                                        f"<cp:lastModifiedBy>{author}</cp:lastModifiedBy></cp:coreProperties>")
    return buf.getvalue()


# ---------------------------------------------------------------- detectors
def test_email_detector_ignores_noreply_and_assets():
    found = detectors.emails(b"a jane.doe@gmail.com b 1+x@users.noreply.github.com c logo@2x.png d me@example.com")
    assert found == {"jane.doe@gmail.com"}


def test_home_paths_all_styles():
    data = b'C:\\Users\\jdoe\\proj  "C:\\\\Users\\\\jdoe2\\\\x"  /Users/jane/x  /home/runner/work  /home/sam/.cache'
    assert detectors.home_paths(data) == {"C:\\Users\\jdoe", "C:\\Users\\jdoe2", "/Users/jane", "/home/sam"}


def test_identifiers_exact_and_phone_formats():
    assert detectors.identifiers(b"call (613) 555 0142 now", ME) == {"613-555-0142"}
    assert detectors.identifiers(b"by SAMPLE PERSON", ME) == {"Sample Person"}
    assert detectors.identifiers(b"nothing here 613-555-0199", ME) == set()


def test_exif_gps_and_serial():
    info = detectors.exif(jpeg(tiff_with_gps()))
    assert info["GPS"] is True and info["BodySerialNumber"] == "SN12345" and info["Make"] == "Cam"
    assert detectors.exif(b"\xff\xd8\xff\xd9") == {}
    assert detectors.exif(b"\xff\xd8\xff\xe1\x00\x10Exif\x00\x00II*\x00\xff\xff\xff\x7f") == {}   # truncated, no crash


def test_office_and_pdf_authors():
    assert detectors.office_authors(docx("Sample Person")) == {"Sample Person"}
    pdf = b"%PDF-1.4 << /Author (Sample Person) /Producer (Microsoft Word for Microsoft 365) /Creator (jdoe-laptop) >>"
    assert detectors.pdf_authors(pdf) == {"Sample Person", "jdoe-laptop"}


# ---------------------------------------------------------------- git scanning
def test_repo_scan_finds_everything_including_deleted_history(repo):
    commit(repo, {"README.md": "hello", "photo.jpg": jpeg(tiff_with_gps()), "cv.docx": docx("Sample Person"),
                  "build/x.pyc": b"\x00\x00C:\\Users\\samplep\\proj\\x.py\x00", "notes.txt": "ping bob.smith@outlook.com"})
    commit(repo, {"README.md": "clean"}, name="ClamPowder", email="1+ClamPowder@users.noreply.github.com")
    run(repo, "rm", "-q", "photo.jpg", "cv.docx", "build/x.pyc", "notes.txt")
    run(repo, "-c", "user.name=ClamPowder", "-c", "user.email=1+ClamPowder@users.noreply.github.com", "commit", "-q", "-m", "rm")

    fs = gitscan.scan_repo(repo, ME)
    kinds = {(f.kind, f.severity) for f in fs}
    assert ("commit-identity", "high") in kinds                     # personal email as author
    assert ("exif-gps", "high") in kinds and ("exif-device", "medium") in kinds
    assert ("doc-author", "medium") in kinds and ("your-identifier", "high") in kinds
    assert any(f.kind == "home-path" and "samplep" in f.value for f in fs)
    assert any(f.kind == "email" and f.value == "bob.smith@outlook.com" for f in fs)
    assert not any("noreply" in f.value for f in fs)

    head = gitscan.scan_repo(repo, ME, history=False)               # deleted files are only in history
    assert not any(f.kind in ("exif-gps", "doc-author", "home-path") for f in head)


def test_coauthor_trailers(repo):
    commit(repo, {"a": "1"}, name="Bot", email="1+bot@users.noreply.github.com",
           msg="feat\n\nCo-authored-by: Sample Person <sample.person@gmail.com>")
    fs = gitscan.scan_identities(repo, ME)
    assert [(f.severity, f.where.split("(")[1]) for f in fs] == [("high", "co-author)")]


def test_clean_repo_has_no_findings(repo):
    commit(repo, {"a.py": "print('hi')\n"}, name="ClamPowder", email="1+ClamPowder@users.noreply.github.com")
    assert gitscan.scan_repo(repo, ME) == []


# ---------------------------------------------------------------- CLI
def test_cli_exit_codes_masking_and_json(repo, capsys):
    commit(repo, {"a.txt": "x"})
    assert cli.main([str(repo), "--me", "Sample Person"]) == 1
    out = capsys.readouterr().out
    assert "sample.person@gmail.com" not in out and "sa•" in out
    assert cli.main([str(repo), "--json", "--show"]) == 1
    data = json.loads(capsys.readouterr().out)
    assert any("sample.person@gmail.com" in f["value"] for f in data["findings"])


def test_cli_me_file_and_min_severity(repo, tmp_path, capsys):
    commit(repo, {"a.txt": "contact x.y@proton.me"}, name="ClamPowder", email="1+ClamPowder@users.noreply.github.com")
    me = tmp_path / "me.txt"
    me.write_text("# my identifiers\nx.y@proton.me\n")
    assert cli.main([str(repo), "--me-file", str(me), "--json"]) == 1
    assert {f["kind"] for f in json.loads(capsys.readouterr().out)["findings"]} == {"your-identifier", "email"}
    assert cli.main([str(repo), "--min-severity", "medium", "--json"]) == 0      # only a low 'email' finding


def test_plain_folder(tmp_path, capsys):
    (tmp_path / "f").mkdir()
    (tmp_path / "f" / "cfg.json").write_text('{"path": "/home/samplep/app"}')
    assert cli.main([str(tmp_path / "f"), "--json"]) == 1
    assert json.loads(capsys.readouterr().out)["findings"][0]["kind"] == "home-path"


def test_mask():
    assert mask("sample.person@gmail.com") == "sa•••••••••••@gmail.com"
    assert mask("abc") == "•••"


# ---------------------------------------------------------------- GitHub (offline, fake API)
def fake_api(responses: dict):
    calls = []

    def fetch(url):
        calls.append(url)
        for prefix, body in responses.items():
            if url.startswith(prefix):
                return body
        return []
    return fetch, calls


def test_github_account_scan():
    A = "https://api.github.com"
    fetch, calls = fake_api({
        f"{A}/users/ClamPowder/gpg_keys": [{"key_id": "ABCD", "emails": [{"email": "sample.person@gmail.com"}]}],
        f"{A}/users/ClamPowder/events": [{"type": "PushEvent", "repo": {"name": "ClamPowder/x"},
                                           "payload": {"commits": [{"sha": "1234567890", "author": {"name": "OldHandle", "email": "old@gmail.com"}}]}}],
        f"{A}/users/ClamPowder/repos": [{"full_name": "ClamPowder/x", "fork": False}, {"full_name": "ClamPowder/f", "fork": True}],
        f"{A}/repos/ClamPowder/x/commits": [{"sha": "abcdef0", "commit": {"author": {"name": "Sample Person", "email": "sample.person@gmail.com"},
                                                                          "committer": {"name": "GitHub", "email": "noreply@github.com"}}}],
        f"{A}/users/ClamPowder/gists": [{"id": "g1", "files": {"a.sh": {"raw_url": "https://gist.githubusercontent.com/x/a.sh", "size": 20}}}],
        "https://gist.githubusercontent.com/x/a.sh": b"cd /home/samplep/bin",
        f"{A}/users/ClamPowder": {"login": "ClamPowder", "name": None, "location": "Earth", "email": None},
    })
    fs, notes = github.scan_account("ClamPowder", ME, fetch)
    by = {(f.kind, f.value) for f in fs}
    assert ("github", "sample.person@gmail.com") in by                       # GPG UID
    assert ("commit-identity", "Sample Person <sample.person@gmail.com>") in by
    assert ("commit-identity", "OldHandle <old@gmail.com>") in by              # from push events
    assert ("github", "Location: Earth") in by
    assert any(f.kind == "home-path" and f.where.startswith("gist g1") for f in fs)
    assert not any("/repos/ClamPowder/f/" in c for c in calls)              # forks skipped
    assert next(f for f in fs if f.value.startswith("Sample Person")).severity == "high"


def test_github_fetch_refuses_other_hosts():
    with pytest.raises(ValueError):
        github.default_fetch()("https://evil.example/x")


def test_exclude_and_selfdoxignore(repo, capsys):
    commit(repo, {"tests/fixture.txt": "/home/samplep/x", "src/app.py": "p = '/home/realuser/app'"},
           name="ClamPowder", email="1+ClamPowder@users.noreply.github.com")
    hits = lambda **kw: {f.where.split(" (")[0] for f in gitscan.scan_repo(repo, [], **kw)}
    assert hits() == {"tests/fixture.txt", "src/app.py"}
    assert hits(exclude=["tests/"]) == {"src/app.py"}
    (repo / ".selfdoxignore").write_text("# fixtures\ntests/*\n")
    assert hits() == {"src/app.py"}
    commit(repo, {"a": "1"}, email="leak@gmail.com", name="X")
    assert any(f.kind == "commit-identity" for f in gitscan.scan_repo(repo, [], exclude=["*"]))   # identities never skipped


def test_github_redirects_stay_on_github():
    import urllib.error, urllib.request
    h = github._GitHubOnlyRedirects()
    req = urllib.request.Request("https://api.github.com/repos/a/b", headers={"Authorization": "Bearer t"})
    with pytest.raises(urllib.error.HTTPError):
        h.redirect_request(req, None, 301, "Moved", {}, "https://evil.example/x")
    ok = h.redirect_request(req, None, 301, "Moved", {}, "https://api.github.com/repositories/1")
    assert ok.full_url.startswith("https://api.github.com/") and ok.has_header("Authorization")
    gist = h.redirect_request(req, None, 302, "Found", {}, "https://gist.githubusercontent.com/x/raw")
    assert not gist.has_header("Authorization")

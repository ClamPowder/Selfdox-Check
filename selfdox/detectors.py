"""Detectors for text, images and documents. Pure functions over bytes; no I/O."""
from __future__ import annotations

import re
import struct
import zipfile
from io import BytesIO

EMAIL = re.compile(rb"(?<![\w.+-])[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,24}(?![\w-])")
# C:\Users\name, /Users/name, /home/name  (also with forward slashes on Windows, and escaped backslashes in JSON)
HOME_PATH = re.compile(
    rb"(?:(?i:\b[a-z]:(?:\\\\|\\|/)users(?:\\\\|\\|/))"         # C:\Users\  C:\\Users\\  C:/Users/
    rb"|(?:(?<=^)|(?<=[\s\"'=(:,\[`~]))(?:/Users/|/home/))"     # /Users/x, /home/x at a path start, not inside a URL
    rb"([A-Za-z0-9._-]{2,40})", re.M)
NOT_PERSONAL_USERS = {b"public", b"default", b"all users", b"runner", b"runneradmin", b"vscode", b"ubuntu", b"root",
                      b"user", b"username", b"you", b"yourname", b"me", b"name", b"example", b"admin", b"node", b"app",
                      b"appveyor", b"travis", b"circleci", b"jenkins", b"gitpod", b"codespace", b"pi", b"docker",
                      # web routes that look like /home/<x> or /Users/<x> in relative URLs
                      b"delete", b"delete-account", b"account", b"accounts", b"settings", b"profile", b"security",
                      b"login", b"logout", b"dashboard", b"index", b"myaccount", b"privacy", b"edit", b"sign_in"}
SAFE_EMAIL_DOMAINS = (b"users.noreply.github.com", b"noreply.github.com", b"example.com", b"example.org", b"example.net",
                      b"example.invalid", b"test.com", b"localhost", b"domain.com", b"email.com", b"sentry.io",
                      b"noreply.gitlab.com", b"users.noreply.gitlab.com")
CODE_SUFFIXES = (b".png", b".jpg", b".jpeg", b".gif", b".svg", b".webp", b".js", b".css", b".py", b".min")

TEXT_SKIP_EXT = (".png", ".jpg", ".jpeg", ".gif", ".webp", ".heic", ".tif", ".tiff", ".ico", ".pdf", ".zip", ".gz",
                 ".7z", ".woff", ".woff2", ".ttf", ".otf", ".mp4", ".mov", ".mp3", ".wav", ".exe", ".dll", ".so",
                 ".dylib", ".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp", ".class", ".jar", ".whl")


def is_safe_email(e: bytes) -> bool:
    low = e.lower()
    dom = low.split(b"@", 1)[1]
    return (dom.endswith(SAFE_EMAIL_DOMAINS) or dom.endswith(CODE_SUFFIXES)      # "logo@2x.png", "pkg@1.2.3.js"
            or low.startswith((b"noreply@", b"no-reply@", b"git@", b"donotreply@")))


def is_binary(data: bytes) -> bool:
    return b"\x00" in data[:8192]


def emails(data: bytes) -> set[str]:
    return {m.group(0).decode("utf-8", "replace") for m in EMAIL.finditer(data) if not is_safe_email(m.group(0))}


def home_paths(data: bytes) -> set[str]:
    out = set()
    for m in HOME_PATH.finditer(data):
        if m.group(1).lower() not in NOT_PERSONAL_USERS and not m.group(1).startswith((b".", b"-")):
            out.add(m.group(0).decode("utf-8", "replace").replace("\\\\", "\\"))
    return out


def identifiers(data: bytes, mine: list[str]) -> set[str]:
    """Exact, case-insensitive hits for identifiers the user says are theirs (name, email, phone, handle)."""
    low = data.lower()
    hits = set()
    for m in mine:
        if not m:
            continue
        if m.lower().encode() in low:
            hits.add(m)
        digits = re.sub(r"\D", "", m)
        if len(digits) >= 10 and len(digits) == len(re.sub(r"[\s().+-]", "", m)):      # it's a phone number
            pattern = rb"(?<!\d)" + rb"[^\d\n]{0,3}".join(re.escape(d.encode()) for d in digits[-10:]) + rb"(?!\d)"
            if re.search(pattern, data):
                hits.add(m)
    return hits


# ---------------------------------------------------------------- EXIF (JPEG / TIFF / PNG eXIf), no dependencies
EXIF_TAGS = {0x010F: "Make", 0x0110: "Model", 0x013B: "Artist", 0x8298: "Copyright", 0xA431: "BodySerialNumber",
             0xA435: "LensSerialNumber", 0xC62F: "CameraSerialNumber", 0x9C9D: "XPAuthor", 0xA430: "CameraOwnerName"}
GPS_IFD, EXIF_IFD = 0x8825, 0x8769


def _tiff(buf: bytes) -> dict:
    if len(buf) < 8 or buf[:2] not in (b"II", b"MM"):
        return {}
    e = "<" if buf[:2] == b"II" else ">"
    out: dict = {}

    def read_ifd(off: int, depth: int = 0):
        if depth > 3 or off <= 0 or off + 2 > len(buf):
            return
        (n,) = struct.unpack_from(e + "H", buf, off)
        for i in range(min(n, 512)):
            p = off + 2 + i * 12
            if p + 12 > len(buf):
                return
            tag, typ, count = struct.unpack_from(e + "HHI", buf, p)
            val_off = p + 8
            if tag == GPS_IFD:
                (g,) = struct.unpack_from(e + "I", buf, val_off)
                out["GPS"] = _has_gps_coords(buf, g, e)
            elif tag == EXIF_IFD:
                (x,) = struct.unpack_from(e + "I", buf, val_off)
                read_ifd(x, depth + 1)
            elif tag in EXIF_TAGS and typ in (1, 2, 7):
                size = count
                start = val_off if size <= 4 else struct.unpack_from(e + "I", buf, val_off)[0]
                raw = buf[start:start + min(size, 256)]
                text = raw.decode("utf-16-le" if tag == 0x9C9D else "utf-8", "replace").strip("\x00 ").strip()
                if text:
                    out[EXIF_TAGS[tag]] = text

    (first,) = struct.unpack_from(e + "I", buf, 4)
    read_ifd(first)
    return out


def _has_gps_coords(buf: bytes, off: int, e: str) -> bool:
    if off <= 0 or off + 2 > len(buf):
        return False
    (n,) = struct.unpack_from(e + "H", buf, off)
    tags = set()
    for i in range(min(n, 64)):
        p = off + 2 + i * 12
        if p + 12 > len(buf):
            break
        tags.add(struct.unpack_from(e + "H", buf, p)[0])
    return {2, 4} <= tags            # GPSLatitude and GPSLongitude present


def exif(data: bytes) -> dict:
    """Return {'GPS': True, 'Make': ..., 'BodySerialNumber': ...} for JPEG, TIFF or PNG files."""
    try:
        if data[:2] == b"\xff\xd8":                                   # JPEG: walk segments to APP1 "Exif"
            i = 2
            while i + 4 <= len(data) and data[i] == 0xFF:
                marker, (length,) = data[i + 1], struct.unpack_from(">H", data, i + 2)
                if marker == 0xE1 and data[i + 4:i + 10] == b"Exif\x00\x00":
                    return _tiff(data[i + 10:i + 2 + length])
                if marker in (0xDA, 0xD9):
                    break
                i += 2 + length
            return {}
        if data[:4] in (b"II*\x00", b"MM\x00*"):
            return _tiff(data)
        if data[:8] == b"\x89PNG\r\n\x1a\n":
            i = 8
            while i + 8 <= len(data):
                (length,), ctype = struct.unpack_from(">I", data, i), data[i + 4:i + 8]
                if ctype == b"eXIf":
                    return _tiff(data[i + 8:i + 8 + length])
                if ctype == b"IEND":
                    break
                i += 12 + length
    except (struct.error, IndexError):
        return {}
    return {}


# ---------------------------------------------------------------- Office / PDF author metadata
def office_authors(data: bytes) -> set[str]:
    try:
        with zipfile.ZipFile(BytesIO(data)) as z:
            names = set(z.namelist())
            found = set()
            for member, tags in (("docProps/core.xml", (b"dc:creator", b"cp:lastModifiedBy")),
                                 ("docProps/app.xml", (b"Company", b"Manager")),
                                 ("meta.xml", (b"meta:initial-creator", b"dc:creator"))):
                if member in names and z.getinfo(member).file_size < 1_000_000:
                    xml = z.read(member)
                    for t in tags:
                        for m in re.finditer(rb"<" + t + rb"[^>]*>([^<]{1,200})</" + t + rb">", xml):
                            found.add(m.group(1).decode("utf-8", "replace").strip())
            return {f for f in found if f}
    except (zipfile.BadZipFile, KeyError, OSError):
        return set()


PDF_FIELD = re.compile(rb"/(Author|Creator|Producer)\s*\(((?:\\.|[^\\)]){1,200})\)")
PDF_TOOLS = ("microsoft", "word", "acrobat", "pdf", "latex", "tex", "chrome", "skia", "quartz", "libreoffice",
             "openoffice", "ghostscript", "itext", "reportlab", "cairo", "mac os", "windows", "pages", "google")


def pdf_authors(data: bytes) -> set[str]:
    out = set()
    for m in PDF_FIELD.finditer(data[:2_000_000]):
        val = m.group(2).decode("latin-1", "replace").strip()
        if m.group(1) == b"Author" and val:
            out.add(val)
        elif val and not any(t in val.lower() for t in PDF_TOOLS):    # Creator/Producer is usually just the app
            out.add(val)
    return out

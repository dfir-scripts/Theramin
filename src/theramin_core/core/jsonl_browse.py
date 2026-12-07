"""The case server's JSONL page (/jsonl): the .jsonl files under a case's folders, opened page by page and searched
as text -- the parsers' own output and Normalized/ as written, whatever ClickHouse or DuckDB hold.

Read-only. Only a .jsonl file inside one of the case's folders is opened: the path given is resolved (symlinks too)
and must stay under that folder. A search reads lines as bytes and matches case-insensitively (ASCII letters; other
text as written) with the record search's syntax: every word, "exact text", -exclude, OR, ( ). It stops after a page of
matches or SCAN_SECONDS, whichever comes first, and hands back a cursor (file, byte offset, line number) that the
next page starts from: a Normalized/ file can be gigabytes. A .jsonl.zst (post-processing compresses the parsers'
output and Normalized/, zjsonl.py) is a .jsonl here: opened, paged and searched as its text, the cursor's offset an
offset in that text (the seek table starts a page at the frame holding it, not at the file's start).

Every other file in the case can be listed folder by folder (list_folder), found by name (find_files) and handed out
(any_file): a UTF-8 text file opens in the same line viewer, a UTF-16 one (scheduled tasks) as decoded text, any
other file as a hex preview; downloads are the server's (case_query.py). A .zip (th_artifact_copy.py's files_<HOST>.zip, or
any other) is browsed like a folder, never unpacked on disk: a member is previewed from its first bytes and streamed
out of the zip on download. Credential material (is_secret: the SAM and SECURITY hives and their logs, NTDS.dit,
secretsdump's output, th_artifact_copy.py's credentials_<HOST>.zip and registry_credentials_<HOST>.zip, or Credentials.zip and
Registry-Credentials.zip on hosts processed earlier) only when the server allows it."""
from __future__ import annotations

import fnmatch
import json
import os
import time
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from theramin_core.core import zjsonl
from theramin_core.core.clickhouse_search import parse_query, parse_text

PAGE_ROWS = 100
SCAN_SECONDS = 15.0
PREVIEW_CHARS = 400
PRETTY_CHARS = 20000


def is_jsonl(path: Path) -> bool:
    """.jsonl, or .jsonl.zst (compressed: read as its text)."""
    return zjsonl.is_jsonl_name(path.name)


def list_files(root: Path, under: str = "") -> list[dict]:
    """Every .jsonl file below root/under (not following links, hidden folders skipped), sorted by path:
    [{"path": relative to root, "size", "mtime"}]."""
    base = safe_dir(root, under)
    if base is None:
        return []
    out = []
    for folder, dirs, files in os.walk(base):
        dirs[:] = sorted(d for d in dirs if not d.startswith("."))
        for name in files:
            p = Path(folder) / name
            if is_jsonl(p) and not p.is_symlink():
                try:
                    st = p.stat()
                except OSError:
                    continue
                out.append({"path": p.relative_to(root).as_posix(), "size": st.st_size, "mtime": st.st_mtime})
    return sorted(out, key=lambda f: f["path"].lower())


def _inside(root: Path, rel: str) -> Optional[Path]:
    if rel is None or "\x00" in rel or Path(rel).is_absolute():
        return None
    try:
        real_root = root.resolve()
        p = (real_root / rel).resolve()
    except (OSError, RuntimeError, ValueError):
        return None
    return p if p == real_root or real_root in p.parents else None


def safe_file(root: Path, rel: str) -> Optional[Path]:
    """root/rel when it is a .jsonl (or .jsonl.zst) file inside root, else None."""
    p = _inside(root, rel)
    return p if p is not None and p.is_file() and is_jsonl(p) else None


def any_file(root: Path, rel: str) -> Optional[Path]:
    """root/rel when it is a regular file inside root (any type), else None."""
    p = _inside(root, rel)
    return p if p is not None and p.is_file() else None


SNIFF_BYTES = 8192
UTF16_VIEW_BYTES = 2 * 2**20
HEX_BYTES = 1024
# Never searched as text: pages (a case summary is one 20 MB script line) and the databases
NOT_SEARCHED = {".html", ".htm", ".duckdb", ".wal"}
# Credential material: hashes, LSA secrets and cached domain credentials come straight out of these
SECRET_NAMES = ("sam", "sam.log*", "security", "security.log*", "ntds.dit", "secrets_dump-*", "*credentials.zip",
                "credentials_*.zip", "registry_credentials_*.zip")


def is_secret(path: Path) -> bool:
    name = path.name.lower()
    return any(fnmatch.fnmatchcase(name, pat) for pat in SECRET_NAMES)


def kind(path: Path) -> str:
    """"text" (UTF-8 or ASCII: the line viewer and search), "utf16" (a BOM: decoded, not searched) or "binary"."""
    try:
        with open(path, "rb") as f:
            head = f.read(SNIFF_BYTES)
    except OSError:
        return "binary"
    return kind_of(head)


def kind_of(head: bytes) -> str:
    """kind() of a file's first bytes."""
    if head[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return "utf16"
    if b"\x00" in head:
        return "binary"
    try:
        head.decode("utf-8")
    except UnicodeDecodeError as exc:
        if exc.start < len(head) - 4:  # not just a character cut at the end of the sample
            return "binary"
    return "text"


def searchable(path: Path) -> bool:
    """Searched by a folder's text search: .jsonl, and other UTF-8 text files but pages."""
    return is_jsonl(path) or (path.suffix.lower() not in NOT_SEARCHED and kind(path) == "text")


def is_zip(path: Path) -> bool:
    return path.suffix.lower() == ".zip"


ZIP_VIEW_BYTES = 2 * 2**20


def open_zip(path: Path) -> Optional[zipfile.ZipFile]:
    try:
        return zipfile.ZipFile(path)
    except (OSError, zipfile.BadZipFile, ValueError):
        return None


def _zip_files(zf: zipfile.ZipFile) -> list[zipfile.ZipInfo]:
    return [i for i in zf.infolist() if not i.is_dir()]


def _zip_entry(i: zipfile.ZipInfo) -> dict:
    try:
        mtime = time.mktime(i.date_time + (0, 0, -1))
    except (OverflowError, ValueError):
        mtime = 0.0
    return {"path": i.filename, "name": i.filename.rstrip("/").rpartition("/")[2], "size": i.file_size,
            "compressed": i.compress_size, "mtime": mtime}


def zip_folder(zf: zipfile.ZipFile, under: str = "") -> dict:
    """One folder inside a zip, as list_folder: {"folders": [{"path", "name"}], "files": [...]}."""
    prefix = under.strip("/") + "/" if under.strip("/") else ""
    folders: dict[str, str] = {}
    files = []
    for i in _zip_files(zf):
        if not i.filename.startswith(prefix):
            continue
        rest = i.filename[len(prefix):]
        if "/" in rest:
            name = rest.split("/", 1)[0]
            folders.setdefault(name.lower(), name)
        elif rest:
            files.append(_zip_entry(i))
    return {"folders": [{"path": prefix + n, "name": n} for _, n in sorted(folders.items())],
            "files": sorted(files, key=lambda f: f["name"].lower())}


# At most this many files in the "every file, all folders" list of a zip folder
ZIP_ALL_LIMIT = 20000


def zip_find(zf: zipfile.ZipFile, under: str, name: str, limit: int = 2000) -> tuple[list[dict], bool]:
    prefix = under.strip("/") + "/" if under.strip("/") else ""
    want = name.lower()
    out = [_zip_entry(i) for i in _zip_files(zf) if i.filename.startswith(prefix) and want in i.filename.lower()]
    out.sort(key=lambda f: f["path"].lower())
    return out[:limit], len(out) > limit


def zip_member(zf: zipfile.ZipFile, name: str) -> Optional[zipfile.ZipInfo]:
    """The zip's file named exactly `name`, else None."""
    try:
        i = zf.getinfo(name)
    except KeyError:
        return None
    return None if i.is_dir() else i


def zip_head(zf: zipfile.ZipFile, info: zipfile.ZipInfo, n: int) -> bytes:
    with zf.open(info) as f:
        return f.read(n)


def zip_view(zf: zipfile.ZipFile, info: zipfile.ZipInfo) -> tuple[str, str, bool]:
    """(kind, what to show, cut): text and UTF-16 decoded up to ZIP_VIEW_BYTES, else a hex preview."""
    head = zip_head(zf, info, ZIP_VIEW_BYTES + 1)
    k = kind_of(head[:SNIFF_BYTES])
    cut = len(head) > ZIP_VIEW_BYTES
    head = head[:ZIP_VIEW_BYTES]
    if k == "text":
        return k, head.decode("utf-8", "replace"), cut
    if k == "utf16":
        return k, head[:len(head) - len(head) % 2].decode("utf-16", "replace"), cut
    return k, hex_dump(head[:HEX_BYTES]), False


def hex_dump(data: bytes) -> str:
    lines = []
    for off in range(0, len(data), 16):
        chunk = data[off:off + 16]
        hx = " ".join(f"{b:02x}" for b in chunk)
        lines.append(f"{off:08x}  {hx:<47}  " + "".join(chr(b) if 32 <= b < 127 else "." for b in chunk))
    return "\n".join(lines)


def read_utf16(path: Path) -> tuple[str, bool]:
    """(the text, cut) of a UTF-16 file with a BOM, up to UTF16_VIEW_BYTES."""
    with open(path, "rb") as f:
        raw = f.read(UTF16_VIEW_BYTES + 1)
    cut = len(raw) > UTF16_VIEW_BYTES
    return raw[:UTF16_VIEW_BYTES - (UTF16_VIEW_BYTES % 2)].decode("utf-16", "replace"), cut


def hex_preview(path: Path, n: int = HEX_BYTES) -> str:
    """The first n bytes as offset / hex / ASCII lines."""
    with open(path, "rb") as f:
        return hex_dump(f.read(n))


def list_folder(root: Path, under: str = "") -> Optional[dict]:
    """One folder's contents: {"folders": [{"path", "name"}], "files": [{"path", "name", "size", "mtime"}]} (links
    not followed, hidden entries skipped), or None when under isn't a folder inside root."""
    base = safe_dir(root, under)
    if base is None:
        return None
    real_root = root.resolve()
    folders, files = [], []
    try:
        entries = sorted(os.scandir(base), key=lambda e: e.name.lower())
    except OSError:
        entries = []
    for e in entries:
        if e.name.startswith(".") or e.is_symlink():
            continue
        rel = Path(e.path).relative_to(real_root).as_posix()
        try:
            if e.is_dir(follow_symlinks=False):
                folders.append({"path": rel, "name": e.name})
            elif e.is_file(follow_symlinks=False):
                st = e.stat(follow_symlinks=False)
                files.append({"path": rel, "name": e.name, "size": st.st_size, "mtime": st.st_mtime})
        except OSError:
            continue
    return {"folders": folders, "files": files}


def find_files(root: Path, under: str, name: str, limit: int = 2000, only_jsonl: bool = False) -> tuple[list[dict], bool]:
    """Files below root/under whose path (relative to root) contains name, case-insensitively: (files, cut at limit)."""
    base = safe_dir(root, under)
    if base is None:
        return [], False
    real_root = root.resolve()
    want = name.lower()
    out = []
    for folder, dirs, names in os.walk(base):
        dirs[:] = sorted(d for d in dirs if not d.startswith("."))
        for n in sorted(names, key=str.lower):
            p = Path(folder) / n
            if n.startswith(".") or p.is_symlink() or (only_jsonl and not is_jsonl(p)):
                continue
            rel = p.relative_to(real_root).as_posix()
            if want and want not in rel.lower():
                continue
            try:
                st = p.stat()
            except OSError:
                continue
            out.append({"path": rel, "size": st.st_size, "mtime": st.st_mtime})
            if len(out) >= limit:
                return out, True
    return out, False


def text_files(root: Path, under: str = "") -> list[dict]:
    """Every searchable file below root/under (see searchable), sorted by path."""
    files, _ = find_files(root, under, "", limit=10**9)
    return sorted((f for f in files if searchable(root / f["path"])), key=lambda f: f["path"].lower())


def safe_dir(root: Path, rel: str) -> Optional[Path]:
    """root/rel when it is a folder inside root (root itself for ""), else None."""
    p = _inside(root, rel or "")
    return p if p is not None and p.is_dir() else None


@dataclass
class Cursor:
    """Where a page starts: the index into the files searched, a byte offset in that file, the line number there."""
    file: int = 0
    offset: int = 0
    line: int = 1

    def text(self) -> str:
        return f"{self.file}:{self.offset}:{self.line}"

    @classmethod
    def parse(cls, text: Optional[str]) -> "Cursor":
        try:
            f, o, n = (int(x) for x in (text or "").split(":"))
            if f >= 0 and o >= 0 and n >= 1:
                return cls(f, o, n)
        except ValueError:
            pass
        return cls()


def scan(files: list[Path], q: str = "", start: Optional[Cursor] = None, rows: int = PAGE_ROWS,
         seconds: float = SCAN_SECONDS) -> dict:
    """Up to `rows` lines of `files` (in order) matching q (every line when q is empty), from `start`.
    {"matches": [{"file": index, "line": n, "text": str}], "next": Cursor or None (None: the end), "scanned": bytes,
    "stopped": True when time ran out before a page was full, "words": (want, not_want)}."""
    want, not_want = parse_text(q)
    test = _matcher(parse_query(q))
    cur = start or Cursor()
    deadline = time.monotonic() + seconds
    matches, scanned, stopped = [], 0, False
    fi, offset, line_no = cur.file, cur.offset, cur.line
    while fi < len(files):
        opened = zjsonl.open_binary(files[fi], offset)
        try:
            f = opened.__enter__()
        except zjsonl.READ_ERRORS:
            fi, offset, line_no = fi + 1, 0, 1
            continue
        try:
            for raw in f:
                here = offset
                offset += len(raw)
                scanned += len(raw)
                n = line_no
                line_no += 1
                if test is not None:
                    if not test(raw.lower()):
                        if time.monotonic() > deadline:
                            stopped = True
                            return _result(matches, Cursor(fi, offset, line_no), scanned, stopped, want, not_want)
                        continue
                text = raw.decode("utf-8", "replace").rstrip("\r\n")
                if not text.strip():
                    continue
                matches.append({"file": fi, "line": n, "offset": here, "text": text})
                if len(matches) >= rows:
                    return _result(matches, Cursor(fi, offset, line_no), scanned, False, want, not_want,
                                   at_end=_at_end(files, fi, offset))
                if time.monotonic() > deadline:
                    return _result(matches, Cursor(fi, offset, line_no), scanned, True, want, not_want)
        finally:
            opened.__exit__(None, None, None)
        fi, offset, line_no = fi + 1, 0, 1
    return _result(matches, None, scanned, False, want, not_want)


def _matcher(tree):
    """A test of a lowercased line's bytes for the search's tree (clickhouse_search.parse_query: words, phrases, -,
    OR, brackets), or None for no search: the same rules as the record search."""
    if tree is None:
        return None

    def build(node):
        kind = node[0]
        if kind == "term":
            b = node[1].lower().encode("utf-8")
            return lambda low: b in low
        if kind == "not":
            inner = build(node[1])
            return lambda low: not inner(low)
        parts = [build(n) for n in node[1]]
        if kind == "and":
            return lambda low: all(p(low) for p in parts)
        return lambda low: any(p(low) for p in parts)
    return build(tree)


def _at_end(files: list[Path], fi: int, offset: int) -> bool:
    if fi < len(files) - 1:
        return False
    try:
        return offset >= zjsonl.size(files[fi])
    except zjsonl.READ_ERRORS:
        return True


def _result(matches, nxt, scanned, stopped, want, not_want, at_end=False) -> dict:
    return {"matches": matches, "next": None if at_end else nxt, "scanned": scanned, "stopped": stopped,
            "words": (want, not_want)}


def pretty(text: str) -> str:
    """A line as indented JSON (cut at PRETTY_CHARS), or as it is when it isn't JSON."""
    try:
        out = json.dumps(json.loads(text), indent=1, ensure_ascii=False)
    except ValueError:
        out = text
    return out if len(out) <= PRETTY_CHARS else out[:PRETTY_CHARS] + "\n…"


def preview(text: str) -> str:
    return text if len(text) <= PREVIEW_CHARS else text[:PREVIEW_CHARS] + "…"


def human_size(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"

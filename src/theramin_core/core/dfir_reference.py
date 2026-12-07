"""The local copy of the dfir-scripts reference (https://windows-forensic-reference.com, from
https://github.com/dfir-scripts/dfir-scripts.github.io): reference/dfir-scripts/, refreshed with
scripts/update_dfir_reference.sh. th_case_query.py serves it at /reference/ (and /cases/<name>/reference/);
the case summary's Reference & tools lists its pages.

Served as the site is, but for two absolute links that only work on the site itself: /favicon.svg, and the
"home" link to https://windows-forensic-reference.com/, both pointed at the copy instead; and without the Google
Fonts stylesheet link (pages here fetch nothing from elsewhere; their fonts fall back to the system's)."""
from __future__ import annotations

import os
import re
from functools import lru_cache
from pathlib import Path
from typing import Optional

SITE = "https://windows-forensic-reference.com/"
DIR = Path(os.environ.get("THERAMIN_DFIR_REFERENCE") or Path(__file__).resolve().parent / "reference" / "dfir-scripts")
TYPES = {".html": "text/html; charset=utf-8", ".json": "application/json", ".svg": "image/svg+xml", ".txt": "text/plain; charset=utf-8"}
_WEB_FONTS = re.compile(rb'<link[^>]*href="https://fonts\.(googleapis|gstatic)\.com[^"]*"[^>]*>\s*', re.IGNORECASE)
_TITLE = re.compile(rb"<title>(.*?)</title>", re.IGNORECASE | re.DOTALL)


def source() -> Optional[dict]:
    """{"repository", "commit", "date"} from SOURCE.txt; None without a copy."""
    try:
        repo, line = (DIR / "SOURCE.txt").read_text(encoding="utf-8").split("\n")[:2]
    except (OSError, ValueError):
        return None
    commit, _, date = line.partition(" ")
    return {"repository": repo, "commit": commit, "date": date or None}


@lru_cache(maxsize=1)
def _pages(folder: str) -> tuple:
    out = []
    for p in sorted(Path(folder).rglob("*.html")):
        rel = p.relative_to(folder).as_posix()
        m = _TITLE.search(p.read_bytes()[:8192])
        title = " ".join(m.group(1).decode("utf-8", "replace").split()) if m else rel
        # "index.html" pages are reached by their folder, as on the site
        out.append({"path": rel[:-len("index.html")] if rel.endswith("index.html") else rel, "title": title})
    out.sort(key=lambda x: (x["path"] != "", x["path"].count("/") == 0, x["path"]))
    return tuple(out)


def pages() -> list[dict]:
    """[{"path": relative URL ("" for the home page, "registry/"), "title"}]; [] without a copy."""
    return list(_pages(str(DIR))) if DIR.is_dir() else []


def info() -> dict:
    """What the case summary needs: the site, the copy's source and its pages."""
    return {"site": SITE, "source": source(), "pages": pages()}


def serve(rel: str) -> tuple[str, object, Optional[str]]:
    """A request under /reference/ (rel: the rest, "" for the folder itself):
    ("file", bytes, content type), ("redirect", relative location, None) or ("missing", None, None)."""
    parts = [x for x in rel.split("/") if x]
    if any(x in (".", "..") or x.startswith(".") or "\\" in x for x in parts):
        return "missing", None, None
    path = DIR.joinpath(*parts) if parts else DIR
    try:
        path = path.resolve(strict=True)
        path.relative_to(DIR.resolve())
    except (OSError, ValueError):
        return "missing", None, None
    if path.is_dir():
        if rel and not rel.endswith("/"):
            return "redirect", (parts[-1] if parts else "reference") + "/", None
        path, parts = path / "index.html", parts + ["index.html"]
    ctype = TYPES.get(path.suffix.lower())
    if ctype is None or not path.is_file():
        return "missing", None, None
    body = path.read_bytes()
    if path.suffix.lower() == ".html":
        up = "../" * (len(parts) - 1)
        body = (body.replace(b'href="/favicon.svg"', f'href="{up}favicon.svg"'.encode())
                .replace(f'href="{SITE}"'.encode(), f'href="{up or "./"}"'.encode()))
        body = _WEB_FONTS.sub(b"", body)
    return "file", body, ctype

"""Each host's summary data kept beside its DuckDB file, so a case summary rebuilds only the hosts that changed.

Post-processing adds or re-runs one host and then rebuilds the whole case summary; on a 13-host case on the SMB
share that took 9 minutes (about 40 s a host, every host read again), for one host's change.

What is kept: `.<database file name>.summary-cache.json.zst` beside the database, holding for each host build_host's
result plus its keyword hits and IP addresses, the problems those reported, and `live`: the few record lists the
sections that look at files outside the database are rebuilt from on every build (LIVE_SECTIONS: secretsdump's file,
the RDP cache images, the post-processing record, the source files' links, the symbols this machine has).

Used only when everything it was built from is the same (`key`): the database file (its folder and name, size, mtime
in ns: post-processing writes a new file and renames it into place), the code and reference data that build a host
(`code_hash`: the case_report package and every module it imports, followed through -- `summary_modules` --, and
every .json/.sql/.txt under theramin_core/core but the page's own files and the dfir-scripts copy),
the duckdb module's version, the keyword lists, and the Sigma/Hayabusa rules folders (their git commit: a rule's
description is shown with its alerts). Anything else -- a new version, an edited IOC list, `hayabusa update-rules`
-- rebuilds every host once. `th_postprocess.py --rebuild-summary` ignores what is kept (and replaces it).
Until 2026-11-17 every .py under core/ was hashed, so any update (a parser, post-processing's options, the case
server) rebuilt every host of each case at its next post-processing: 8 minutes for case-a's 21 hosts on the share.

Values are written so they read back as the same Python types (datetime, date, time, Decimal, UUID, bytes, tuple,
set): the sections are recomputed from `live` exactly as from the database's records, and rdp_map reads the hosts.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import re
import sys
import uuid
from decimal import Decimal
from functools import lru_cache
from pathlib import Path
from typing import Any, Optional

VERSION = 1
SUFFIX = ".summary-cache.json.zst"
CORE = Path(__file__).resolve().parent.parent          # theramin_core/core
SKIP_DIRS = {"__pycache__", "page", "dfir-scripts"}
DATA = (".json", ".sql", ".txt")
# Not followed: the case server, whose DEFAULT_PORT/DEFAULT_WINDOW/PIVOT_SQL build.py puts on the page when it is
# written (`pivots`, on every build, never in what is kept); following it brought in the Ask panel, the LLM settings
# and every server page, so any change there rebuilt every host. Anything else the summary imports is followed.
NOT_FOLLOWED = {"case_query.py"}
# imports in a module's text, at any indent (the summary imports some inside functions)
_FROM = re.compile(r"^[ \t]*from[ \t]+(\.+|theramin_core\.core\.?)([\w.]*)[ \t]+import[ \t]+(?:\(([^)]*)\)|([\w ,\t]+))", re.M)
_IMPORT = re.compile(r"^[ \t]*import[ \t]+theramin_core\.core\.([\w.]+)", re.M)
# The record lists the live sections read (build.live_sections); kept per host, the sections rebuilt from them.
LIVE_RECORDS = ("sam:user_account", "lsa_secrets:secret", "lsa_secrets:cached_domain_credential", "pdb_symbol",
                "memory_module", "rdp_bitmap_cache:file", "_sources", "defender:mpdetection_log")


def path_for(db: Path) -> Path:
    return db.parent / f".{db.name}{SUFFIX}"


def _module_file(name: str) -> Optional[Path]:
    """core-relative dotted name -> its file (module or package), or None (a name imported from a module)."""
    p = CORE.joinpath(*name.split(".")) if name else CORE
    for c in (p.with_suffix(".py"), p / "__init__.py"):
        if c.is_file():
            return c
    return None


def _imports(path: Path) -> set[Path]:
    """The core modules a file imports: `from .x import y`, `from ..x import y`, `from theramin_core.core.x import y`,
    `import theramin_core.core.x` (y may itself be a module: `from .. import brand`)."""
    text = path.read_text(encoding="utf-8", errors="replace")
    package = path.parent.relative_to(CORE).parts
    names = set()
    for m in _FROM.finditer(text):
        dots, rest, inparens, plain = m.groups()
        imported = inparens if inparens is not None else plain
        if dots.startswith("."):
            base = list(package[:len(package) - (len(dots) - 1)])
        else:
            base = []
        module = ".".join(base + ([rest] if rest else []))
        names.add(module)
        for item in imported.split(","):
            n = item.split("#")[0].split(" as ")[0].strip()
            if n.isidentifier():
                names.add(f"{module}.{n}" if module else n)
    names.update(m[1] for m in _IMPORT.finditer(text))
    return {f for f in map(_module_file, names) if f}


@lru_cache(maxsize=1)
def summary_modules() -> tuple[Path, ...]:
    """The .py files a case summary is built with: case_report/ and what it imports, followed through."""
    todo = sorted((CORE / "case_report").glob("*.py"))
    seen: set[Path] = set()
    while todo:
        f = todo.pop()
        if f not in seen:
            seen.add(f)
            todo.extend(sorted(p for p in _imports(f) - seen if p.relative_to(CORE).as_posix() not in NOT_FOLLOWED))
    for f in list(seen):   # the packages they are in (Python runs each package's __init__.py first)
        d = f.parent
        while d != CORE.parent and (d / "__init__.py").is_file():
            seen.add(d / "__init__.py")
            d = d.parent
    return tuple(sorted(p for p in seen if CORE in p.parents or p.parent == CORE))


@lru_cache(maxsize=1)
def code_hash() -> str:
    h = hashlib.sha256()
    files = list(summary_modules())
    for root, dirs, names in os.walk(CORE):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        files.extend(Path(root) / n for n in sorted(names) if n.endswith(DATA))
    for p in files:
        h.update(str(p.relative_to(CORE)).encode() + b"\0")
        try:
            h.update(p.read_bytes())
        except OSError:
            h.update(b"unreadable")
    return h.hexdigest()


def _rules_state() -> list:
    """Each existing rules folder: its git commit, else the newest rule file's time and the file count."""
    from .overview import RULE_DIRS, _git_source
    out = []
    for root in RULE_DIRS:
        if not root.is_dir():
            continue
        source = _git_source(root)
        if source:
            out.append([str(root), source["commit"]])
            continue
        newest, count = 0, 0
        for dirpath, _, names in os.walk(root):
            for n in names:
                if n.endswith((".yml", ".yaml")):
                    try:
                        newest = max(newest, (Path(dirpath) / n).stat().st_mtime_ns)
                    except OSError:
                        pass
                    count += 1
        out.append([str(root), newest, count])
    return out


def _leads_state() -> str:
    """The leads' known patterns and event reference (case_leads.reference_state): editing either rescores each host."""
    from theramin_core.core import case_leads
    return case_leads.reference_state()


def key(db: Path, keyword_lists: Optional[list]) -> Optional[dict]:
    """What a kept summary of `db` must have been built from; None when the file can't be read."""
    try:
        st = db.stat()
    except OSError:
        return None
    try:
        import duckdb
        duckdb_version = duckdb.__version__
    except Exception:  # noqa: BLE001
        duckdb_version = None
    lists = None if keyword_lists is None else hashlib.sha256(
        json.dumps(keyword_lists, sort_keys=True, default=str).encode()).hexdigest()
    # The database by its folder and name, not its whole path: machines sharing the cases folder mount it at
    # different paths (one processor's /mnt/smb/cases, another's /mnt/usb/cases), and a case moved or imported keeps
    # its hosts' summaries. Size and time still tell a rewritten database apart.
    return {"version": VERSION, "database": f"{db.resolve().parent.name}/{db.name}", "size": st.st_size, "mtime_ns": st.st_mtime_ns,
            "code": code_hash(), "duckdb": duckdb_version, "keyword_lists": lists, "rules": _rules_state(),
            "leads": _leads_state()}


# ---------------------------------------------------------------------------
# Values that read back as the types written
# ---------------------------------------------------------------------------

_TAG = "\x00t"   # {"\x00t": type, "v": value}: no key the summary writes starts with a NUL


def encode(v: Any) -> Any:
    if v is None or isinstance(v, (str, bool, int, float)):
        return v
    if isinstance(v, dict):
        if all(type(k) is str for k in v):
            return {k: encode(x) for k, x in v.items()}
        return {_TAG: "dict", "v": [[encode(k), encode(x)] for k, x in v.items()]}
    if isinstance(v, list):
        return [encode(x) for x in v]
    if isinstance(v, tuple):
        return {_TAG: "tuple", "v": [encode(x) for x in v]}
    if isinstance(v, (set, frozenset)):
        return {_TAG: "frozenset" if isinstance(v, frozenset) else "set", "v": [encode(x) for x in v]}
    if isinstance(v, dt.datetime):
        return {_TAG: "datetime", "v": v.isoformat()}
    if isinstance(v, dt.date):
        return {_TAG: "date", "v": v.isoformat()}
    if isinstance(v, dt.time):
        return {_TAG: "time", "v": v.isoformat()}
    if isinstance(v, Decimal):
        return {_TAG: "decimal", "v": str(v)}
    if isinstance(v, uuid.UUID):
        return {_TAG: "uuid", "v": str(v)}
    if isinstance(v, (bytes, bytearray)):
        return {_TAG: "bytes", "v": bytes(v).hex()}
    if isinstance(v, Path):
        return {_TAG: "path", "v": str(v)}
    raise TypeError(f"not kept: {type(v).__name__}")


_DECODE = {"tuple": lambda v: tuple(decode(x) for x in v), "set": lambda v: {decode(x) for x in v},
           "frozenset": lambda v: frozenset(decode(x) for x in v), "datetime": dt.datetime.fromisoformat,
           "date": dt.date.fromisoformat, "time": dt.time.fromisoformat, "decimal": Decimal, "uuid": uuid.UUID,
           "bytes": bytes.fromhex, "path": Path, "dict": lambda v: {decode(k): decode(x) for k, x in v}}


def decode(v: Any) -> Any:
    if isinstance(v, list):
        return [decode(x) for x in v]
    if isinstance(v, dict):
        tag = v.get(_TAG)
        if tag is not None and len(v) == 2:
            return _DECODE[tag](v["v"])
        return {k: decode(x) for k, x in v.items()}
    return v


# ---------------------------------------------------------------------------
# Files
# ---------------------------------------------------------------------------

def load(db: Path, want: Optional[dict]) -> Optional[dict]:
    """The kept entry for `db` when it was built from `want`, else None (missing, stale, unreadable)."""
    if want is None:
        return None
    path = path_for(db)
    try:
        import zstandard
        with path.open("rb") as f:
            raw = zstandard.ZstdDecompressor().stream_reader(f).read()
        entry = json.loads(raw)
    except FileNotFoundError:
        return None
    except Exception as exc:  # noqa: BLE001 -- a damaged file is rebuilt, not an error
        print(f"case_report.py: kept summary {path} not read ({type(exc).__name__}: {exc}); building again", file=sys.stderr)
        return None
    if not isinstance(entry, dict) or entry.get("key") != want:
        return None
    try:
        return decode(entry)
    except Exception as exc:  # noqa: BLE001
        print(f"case_report.py: kept summary {path} not read ({type(exc).__name__}: {exc}); building again", file=sys.stderr)
        return None


def kept_hosts(db: Path) -> Optional[dict]:
    """{host: its part of the summary, as kept} when the kept summary of `db` is current for its leads: the same
    database file, summary code and leads' references (keyword lists and rules don't change a lead); else None."""
    try:
        st = db.stat()
        import zstandard
        with path_for(db).open("rb") as f:
            entry = json.loads(zstandard.ZstdDecompressor().stream_reader(f).read())
    except Exception:  # noqa: BLE001 -- none kept, or unreadable: scored again
        return None
    k = entry.get("key") if isinstance(entry, dict) else None
    if not isinstance(k, dict) or (k.get("version"), k.get("size"), k.get("mtime_ns"), k.get("code"), k.get("leads")) != (
            VERSION, st.st_size, st.st_mtime_ns, code_hash(), _leads_state()):
        return None
    try:
        hosts = decode(entry.get("hosts") or {})
    except Exception:  # noqa: BLE001
        return None
    return {comp: kept["host"] for comp, kept in hosts.items() if isinstance(kept.get("host"), dict)} or None


def kept_leads(db: Path) -> Optional[dict]:
    """{host: its leads, as the summary kept them} when kept_hosts is current. The Ask AI playbook explains these,
    rather than scoring the leads again (case_playbook.run_leads)."""
    out = {comp: h["leads"]["rows"] for comp, h in (kept_hosts(db) or {}).items() if isinstance(h.get("leads"), dict)}
    return out or None


def save(db: Path, entry: dict) -> None:
    """Written as .new and renamed; a failure (a read-only folder, a type not kept) is a note: nothing is lost but
    the next build's time."""
    path = path_for(db)
    tmp = path.with_name(path.name + ".new")
    try:
        import zstandard
        raw = json.dumps(encode(entry), ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        with tmp.open("wb") as f:
            f.write(zstandard.ZstdCompressor(level=3).compress(raw))
        os.replace(tmp, path)
    except Exception as exc:  # noqa: BLE001
        print(f"case_report.py: summary of {db} not kept ({type(exc).__name__}: {exc})", file=sys.stderr)
        try:
            tmp.unlink()
        except OSError:
            pass

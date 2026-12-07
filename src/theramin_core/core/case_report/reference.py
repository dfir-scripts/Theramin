"""Reference & tools: event log overview, registry reference, symbols, processing time."""
from __future__ import annotations

import json
import os
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Optional

from ._common import _event_reference, _match_event, _tie, memprocfs_install


_CRIT = {"High": 3, "Medium": 2, "Low": 1}


def event_log_section(recs: dict) -> dict:
    """Every event type present beside what the dfir-scripts.github.io reference says about it."""
    index, source = _event_reference()
    rows = []
    for t in recs.get("_event_types", []):
        e = _match_event(index, t["channel"], t["provider"], t["event_id"])
        row = {**t, "described": e is not None}
        if e:
            refs = e["references"]
            notes = []
            for r in refs:
                for k in ("investigation_notes", "forensic_value", "config_note"):
                    if r.get(k) and r[k] not in notes:
                        notes.append(r[k])
            row.update({
                "name": refs[0].get("name") or refs[0].get("description"),
                "descriptions": list(dict.fromkeys(r["description"] for r in refs if r.get("description"))),
                "notes": notes,
                "category": next((r["category"] for r in refs if r.get("category")), None),
                "criticality": max((r.get("criticality") for r in refs if r.get("criticality") in _CRIT), key=_CRIT.get, default=None),
                "appendix_l": any(r.get("appendix_l") for r in refs),
                "noise": next((r.get("noise") or r.get("noise_level") for r in refs if r.get("noise") or r.get("noise_level")), None),
                "fields": next((r.get("field_focus") or r.get("key_fields") for r in refs if r.get("field_focus") or r.get("key_fields")), None),
                "pages": sorted({r["page"] for r in refs}),
                "sigma": [{"title": s.get("title"), "level": s.get("level"),
                           "url": s["url"] if isinstance(s.get("url"), str) and s["url"].startswith("https://") else None}
                          for s in e["sigma_rules"]],
            })
            if isinstance(row["fields"], list):
                row["fields"] = ", ".join(str(x) for x in row["fields"])
        rows.append(row)
    rows.sort(key=lambda r: (-(r["described"]), -r["count"], _tie(r)))
    described = [r for r in rows if r["described"]]
    return {
        "types": rows, "source": source,
        "stats": {"types": len(rows), "described": len(described), "records": sum(r["count"] for r in rows),
                  "records_described": sum(r["count"] for r in described),
                  "appendix_l": sum(1 for r in described if r["appendix_l"]),
                  "high": sum(1 for r in described if r["criticality"] == "High")},
    }


# The dfir-scripts.github.io registry schema normalize.py tags registry_ref from (the same candidates,
# and THERAMIN_REGISTRY_REFERENCE first).
_REGISTRY_REF_CANDIDATES = [
    Path(__file__).resolve().parent.parent / "reference" / "windows_registry_artifacts_schema_v0.3.json",
    Path(sys.prefix) / "share" / "theramin" / "windows_registry_artifacts_schema_v0.3.json",
    Path(__file__).resolve().parent.parent / "th_windows_registry_artifacts_schema_v0.3.json",
]
REGISTRY_PAGE = "https://dfir-scripts.github.io/registry/"
_registry_ref: Optional[dict] = None


def _registry_reference() -> dict:
    """{entry name: [(category name, entry)]} -- empty without the file."""
    global _registry_ref
    if _registry_ref is None:
        _registry_ref = {}
        env = os.environ.get("THERAMIN_REGISTRY_REFERENCE")
        path = Path(env) if env else next((p for p in _REGISTRY_REF_CANDIDATES if p.exists()), None)
        if path and path.exists():
            for cat in json.loads(path.read_text())["categories"].values():
                for a in cat["artifacts"]:
                    _registry_ref.setdefault(a["name"], []).append((cat["name"], a))
    return _registry_ref


def registry_reference_section(recs: dict) -> dict:
    """Every registry_ref entry the host's registry records were tagged with,
    beside what the dfir-scripts.github.io registry schema says about it."""
    found = recs.get("_registry_refs") or {"registry_records": 0, "tagged": 0, "entries": []}
    index = _registry_reference()
    rows = []
    for e in found["entries"]:
        refs = index.get(e["name"], [])
        rows.append({
            **e, "category": "; ".join(dict.fromkeys(c for c, _ in refs)) or None,
            "description": next((a["description"] for _, a in refs if a.get("description")), None),
            "forensic_value": next((a["forensic_value"] for _, a in refs if a.get("forensic_value")), None),
            "hives": list(dict.fromkeys(h for _, a in refs for h in a["hive"])),
            "keys": list(dict.fromkeys(k for _, a in refs for k in a["keys"])),
            "sigma": [{"title": s.get("title"), "level": s.get("level"),
                       "url": s["github_url"] if isinstance(s.get("github_url"), str) and s["github_url"].startswith("https://") else None}
                      for _, a in refs for s in a.get("sigma_rules") or []],
        })
    rows.sort(key=lambda r: (-r["count"], _tie(r)))
    return {"entries": rows, "registry_records": found["registry_records"], "tagged": found["tagged"],
            "reference": bool(index), "page": REGISTRY_PAGE}


# The PDBs MemProcFS and Volatility 3 download (pdb_symbols_parser.py; MemProcFS 5.19's vmm/pdb.c, pdb.h, vmmwinsvc.c,
# m_sys_syscall.c; Volatility 3 2.28's pdbutil.py and plugins): what each tool uses it for.
SYMBOL_PDBS = {
    "ntkrnlmp.pdb": ("the kernel: processes, kernel objects, most of MemProcFS", "every Windows plugin"),
    "ntkrnlpa.pdb": ("the kernel (32-bit PAE)", "every Windows plugin"),
    "ntkrpamp.pdb": ("the kernel (32-bit PAE)", "every Windows plugin"),
    "ntoskrnl.pdb": ("the kernel", "every Windows plugin"),
    "ntdll.pdb": ("heaps, unloaded modules, FindEvil thread and APC checks",
                  "symbol names in windows.pe_symbols and the plugins built on it (etwpatch, unhooked_system_calls, thrdscan, ...)"),
    "wntdll.pdb": ("heaps of 32-bit (WoW64) processes", None),
    "tcpip.pdb": ("network connections", "windows.netstat"),
    "dnsrslvr.pdb": ("the DNS cache", None),
    "services.pdb": ("the service list", None),
    "win32k.pdb": ("the win32k system call table", None),
    "cryptdll.pdb": (None, "windows.malware.skeleton_key_check"),
}
SYMBOL_SERVER = "https://msdl.microsoft.com/download/symbols"


def symbols_section(recs: dict) -> dict:
    """The PDBs MemProcFS and Volatility 3 need for this host: from the disk image's binaries (pdb_symbol) and, for a
    memory image, the modules MemProcFS found in it (memory_module); each with its download URL, where each tool wants
    it, and whether this machine already has it there (or MemProcFS's info.db covers it)."""
    install = memprocfs_install()
    mp_symbols = install["symbols"] or "/usr/local/src/MemProcFS/Symbols"
    vol_symbols = install["volatility3_symbols"] or "/usr/local/src/volatility3/volatility3/symbols"
    rows: dict = {}

    def add(source: str, binary: Optional[str], pdb: Optional[str], guid: Optional[str], age) -> None:
        if not pdb or not guid or age is None:
            return
        try:
            age = int(age)
        except (TypeError, ValueError):
            return
        g = guid.replace("-", "").upper()
        pdb_id, store_id, vol_name = f"{g}{age}", f"{g}{age:X}", f"{g}-{age}"
        row = rows.get((pdb.lower(), pdb_id))
        if row is None:
            cached = in_vol = None
            if install["symbols"]:
                cached = (Path(install["symbols"]) / pdb / pdb_id / pdb).exists() or (Path("/tmp") / pdb / pdb_id / pdb).exists()
            if install["volatility3"]:
                in_vol = any((Path(base) / "windows" / pdb / f"{vol_name}{ext}").exists() for base in install["volatility3_paths"]
                             for ext in (".json", ".json.xz", ".json.gz", ".json.bz2"))
            uses = SYMBOL_PDBS.get(pdb.lower(), (None, None))
            row = rows[(pdb.lower(), pdb_id)] = {
                "pdb": pdb, "pdb_id": pdb_id, "url": f"{SYMBOL_SERVER}/{pdb}/{store_id}/{pdb}",
                "memprocfs_dest": f"{mp_symbols}/{pdb}/{pdb_id}/{pdb}",
                "volatility_dest": f"{vol_symbols}/windows/{pdb}/{vol_name}.json.xz",
                "memprocfs_use": uses[0], "volatility_use": uses[1], "sources": [], "binaries": [],
                "cached": cached, "in_volatility": in_vol,
                "infodb": (store_id in install["infodb_ids"]) if install["infodb"] else None}
        if source not in row["sources"]:
            row["sources"].append(source)
        if binary and binary not in row["binaries"]:
            row["binaries"].append(binary)

    for r in recs.get("pdb_symbol", []):
        d = r["data"]
        add("disk", d.get("binary"), d.get("pdb_name"), d.get("guid"), d.get("age"))
    for r in recs.get("memory_module", []):
        d = r["data"]
        if (d.get("pdb") or "").lower() in SYMBOL_PDBS:
            add("memory", d.get("name"), d.get("pdb"), d.get("pdb_guid"), d.get("pdb_age"))
    order = list(SYMBOL_PDBS)
    out = sorted(rows.values(), key=lambda x: (order.index(x["pdb"].lower()) if x["pdb"].lower() in order else 99, x["pdb_id"]))
    return {"pdbs": out, "disk_records": len(recs.get("pdb_symbol", [])), "memory": bool(recs.get("memory_module"))}


_TRIAGE_LINE = re.compile(r"^(?P<what>.*?)\s*(?P<kind>started|completed)!\s*(?P<at>.*)$", re.I)
_TRIAGE_ELAPSED = re.compile(r"^Elapsed time:\s*(\d+) hrs (\d+) mins (\d+) secs", re.I)
# theramin from 2026-10-31: each parser step's time, and option 3's mount of the VHD/zip
_TRIAGE_PARSER = re.compile(r"^Parser (?P<name>\S+): (?P<s>\d+(?:\.\d+)?) s$")
_TRIAGE_EXTRACTION = re.compile(r"^Extraction: (?P<s>\d+(?:\.\d+)?) s$")
_DISK_RUN = "Disk image triage"


def _host_folder(case_dir: Path, name: str) -> Optional[Path]:
    """The folder of a host's output: <case>/<HOST>, or the database's own folder when it
    is the host folder."""
    if (case_dir / f"Triage-Timestamp-{name}.txt").exists() or case_dir.name.lower() == name.lower():
        return case_dir
    try:
        return next((d for d in sorted(case_dir.iterdir()) if d.is_dir() and d.name.lower() == name.lower()), None)
    except OSError:
        return None


def _date_utc(text: str) -> Optional[str]:
    """`date`'s default output, when its zone is UTC (theramin runs on UTC); otherwise the text stays as it is."""
    try:
        return datetime.strptime(text.strip().replace(" GMT ", " UTC "), "%a %b %d %H:%M:%S UTC %Y").strftime("%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return None


def _triage_runs(path: Path) -> list[dict]:
    """theramin's Triage-Timestamp-<HOST>.txt: "Started! <date>", "Completed! <date>", "Elapsed time: HH hrs MM mins
    SS secs" per disk run; "Memory image from X started! <date>" and "IIS logs from X ..." for the other steps."""
    runs: list[dict] = []
    open_runs: dict[str, dict] = {}
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        m = _TRIAGE_PARSER.match(line) or _TRIAGE_EXTRACTION.match(line)
        if m:
            # the disk run they were written in: the open one, else the last one
            run = open_runs.get(_DISK_RUN) or next((r for r in reversed(runs) if r["step"] == _DISK_RUN), None)
            if run is not None:
                if "name" in m.groupdict():
                    run.setdefault("parsers", []).append({"parser": m["name"], "seconds": float(m["s"])})
                    run["parser_seconds"] = round(sum(p["seconds"] for p in run["parsers"]), 1)
                else:
                    run["extraction_seconds"] = float(m["s"])
            continue
        m = _TRIAGE_ELAPSED.match(line)
        if m:
            if runs and runs[-1].get("seconds") is None:
                h, mi, se = map(int, m.groups())
                runs[-1]["seconds"] = h * 3600 + mi * 60 + se
            continue
        m = _TRIAGE_LINE.match(line)
        if not m:
            continue
        # "Memory image from <path> started!" ends with "Memory image completed!": paired by the label
        what, _, src = (m["what"] or _DISK_RUN).partition(" from ")
        at = m["at"].strip()
        if m["kind"].lower() == "started":
            run = {"step": what, "detail": src or None, "started": _date_utc(at) or at, "finished": None, "seconds": None}
            open_runs[what] = run
            runs.append(run)
        else:
            run = open_runs.pop(what, None)
            if run is None:
                run = {"step": what, "detail": src or None, "started": None, "finished": None, "seconds": None}
                runs.append(run)
            run["finished"] = _date_utc(at) or at
            try:
                start = datetime.strptime(run["started"], "%Y-%m-%dT%H:%M:%SZ")
                run["seconds"] = int((datetime.strptime(run["finished"], "%Y-%m-%dT%H:%M:%SZ") - start).total_seconds())
            except (TypeError, ValueError):
                pass
    return runs


def processing_section(name: str, db: Path) -> dict:
    """How long this host took: its triage runs (Triage-Timestamp-<HOST>.txt: extraction and each parser step) and
    the last post-processing (Normalized/postprocess_summary.json), read from the host's folder beside the database."""
    out: dict = {"runs": [], "parsers": [], "postprocess": None, "folder": None}
    folder = _host_folder(db.parent, name)
    if folder is None:
        return out
    out["folder"] = str(folder)
    triage = folder / f"Triage-Timestamp-{name}.txt"
    if triage.exists():
        for r in _triage_runs(triage):
            parsers = r.pop("parsers", [])
            out["runs"].append({**r, "source": "theramin"})
            out["parsers"] += [{"run": len(out["runs"]), "started": r.get("started"), **p, "error": None} for p in parsers]
    try:
        pp = json.loads((folder / "Normalized" / "postprocess_summary.json").read_text())
    except (OSError, ValueError):
        pp = None
    if isinstance(pp, dict):
        stages = [{"stage": label, "seconds": (pp.get(key) or {}).get("seconds"), "reused": (pp.get(key) or {}).get("reused"),
                   "records": (pp.get(key) or {}).get("indexed" if key == "elastic" else "records")}
                  for key, label in (("normalize", "Normalize"), ("duckdb", "DuckDB rows"), ("clickhouse", "ClickHouse"),
                                     ("elastic", "Elasticsearch"))  # elastic: a run from before ClickHouse
                  if isinstance(pp.get(key), dict)]
        out["postprocess"] = {"started": pp.get("started"), "finished": pp.get("finished"), "status": pp.get("status"), "stages": stages}
    out["runs"].sort(key=lambda r: r.get("started") or "")
    return out


def source_files_section(db: Path, recs: dict) -> dict:
    """The JSONL files the host's records came from, for each page's "Source files": {"files": [path relative to the
    case folder], "types": {artifact_type: [[file index, records]]}}. A record's file is its Normalized/ copy; the
    parser's own .jsonl beside it is named instead when it is still there (normalize.py names the copy after the
    parser file's path under the host folder, "/" -> "__"); either may be <name>.jsonl.zst. The host folder is
    found from the database's place, not the path written in the records, so a case folder moved since still links."""
    files: list[str] = []
    index: dict[str, int] = {}
    types: dict[str, list] = {}
    for at, name, n in recs.get("_sources", []):
        p = Path(name)
        folder = p.parent.parent.name
        host_dir = db.parent if db.parent.name == folder else db.parent / folder
        rel = f"{folder}/Normalized/{p.name}"
        # Either form of either file (post-processing compresses both to .jsonl.zst, after DuckDB names them)
        plain = p.name[:-4] if p.name.lower().endswith(".zst") else p.name
        found = [n for n in (plain, plain + ".zst") if (host_dir / "Normalized" / n).is_file()]
        if found:
            rel = f"{folder}/Normalized/{found[0]}"
        original = plain.replace("__", "/")
        try:
            for name in (original, original + ".zst"):
                if original.lower().endswith(".jsonl") and (host_dir / name).is_file():
                    rel = f"{folder}/{name}"
                    break
        except OSError:
            pass
        if rel not in index:
            index[rel] = len(files)
            files.append(rel)
        types.setdefault(at, []).append([index[rel], n])
    return {"files": files, "types": types}


__all__ = [
    'REGISTRY_PAGE',
    'SYMBOL_PDBS',
    'SYMBOL_SERVER',
    '_CRIT',
    '_REGISTRY_REF_CANDIDATES',
    '_TRIAGE_ELAPSED',
    '_TRIAGE_LINE',
    '_date_utc',
    '_host_folder',
    '_registry_ref',
    '_registry_reference',
    '_triage_runs',
    'event_log_section',
    'processing_section',
    'registry_reference_section',
    'source_files_section',
    'symbols_section',
]

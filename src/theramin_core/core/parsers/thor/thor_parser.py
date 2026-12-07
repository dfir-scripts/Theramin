#!/usr/bin/env python3
r"""
thor_parser.py
==============
THOR / THOR Lite scan results (`--jsonfile NAME --jsonv2`, log_version v2.0.0) as records, one file per host.

Format read from a real THOR Lite 10.7.32 file (a scan of a folder of CyLR/KAPE collections). Every line is one
JSON object with time, hostname, level, module, message, scanid; a finding is a line with `reasons` and `score`:
  - Filescan: `file` {path, type, size, md5, sha1, sha256, imphash, modified, firstbytes, ...}, and `archive`
    {path, type, size, hashes} when the file was a member of a zip/tar.gz THOR opened.
  - LogScan: `file` a path string, `entry` the log line, `log_modified`.
  - DumpScan: `target`, `target_size`, `chunk_offset`/`chunk_end`, `modified`.
  - ProcessCheck/ProcessConnections: processes of the machine THOR ran on (`pid`, `command`, `image`).
  Each reason: name, score, signature {rulename, author, ref, ruledate, tags}, sigtype, sigclass, matched [{data,
  context, offset}].

What this does with them:
  - `hostname` is the machine THOR ran on (Lite can't override it, -j needs a Forensic Lab licence), so the system
    a finding belongs to comes from its path: below the scanned folder (--path/-p of the "Effective argument list"
    line, or --scan-root), the first folder is the collection, named after it (a zip or tar.gz collection without its
    extension). A scanned folder that is itself one system (a C/ or Windows/ in it) needs --host.
  - Findings not under the scanned folder (the scanning machine's own processes, its connections) are left out and
    counted.
  - Paths: `<collection>/C/Windows/...` -> `C:\Windows\...`; a member of an archive inside the collection keeps the
    archive's path (`archive_path`); without a drive-letter folder the path is given from the collection's root.
  - Time: the file's modified time (LogScan: the log's; DumpScan: the dump's), THOR's line time (when it was written)
    as `scan_time`; without a file time, the scan time. A zip member's time is the zip's own (zone-less, local to
    whoever made the zip) as THOR gives it, marked Z.
  - Level: from the score (THOR's own thresholds: 80 alert, 60 warning, 40 notice) as high / medium / low /
    informational, so a finding sorts beside Hayabusa's alerts; THOR's own level is kept (`thor_level`).
  - Per host also a `thor:scan` record (version, arguments, start/end, counts) and `thor:skipped` records (THOR's
    "maximum amount of nested objects" and other skips naming a path).
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Iterable, Optional

SOURCE_TOOL = "thor_parser.py"
ARCHIVE_SUFFIXES = (".tar.gz", ".tar.bz2", ".tar.xz", ".tgz", ".tar", ".zip", ".7z", ".rar", ".gz")
# Top-level names of a volume (or a KAPE container's drive folders): the scanned folder is one system.
VOLUME_TOP = {"windows", "users", "programdata", "program files", "program files (x86)", "$mft", "$extend",
              "documents and settings", "system volume information", "$recycle.bin", "recovery", "perflogs"}
SCANNER_MODULES = {"ProcessCheck", "ProcessConnections", "ProcessHandles", "Rootkit", "Autoruns", "Users",
                   "Services", "Mutex", "Events", "NetworkSessions", "NetworkShares", "Firewall", "LoggedIn",
                   "Pipes", "WMIStartup", "AtJobs", "DNSCache", "ShimCache", "SystemInfo"}


def _not_json_hint(path) -> str:
    """What the file is instead, when it is THOR's other output: its text log or HTML report."""
    try:
        with open(path, "rb") as fh:
            head = fh.read(4096).decode("utf-8", "replace").lstrip("\ufeff \r\n\t").lower()
    except OSError:
        return ""
    if head.startswith(("<!doctype html", "<html")) or "<html" in head[:512]:
        what = "THOR's HTML report"
    elif " thor: " in head or "module: " in head:
        what = "THOR's text log"
    else:
        return ""
    return (f" -- this is {what}. theramin reads THOR's JSON output: run THOR again with "
            "--jsonv2 --jsonfile <name>.json (it is written beside the text log) and give that .json file")


def level_from_score(score) -> str:
    try:
        s = float(score)
    except (TypeError, ValueError):
        return "informational"
    return "high" if s >= 80 else "medium" if s >= 60 else "low" if s >= 40 else "informational"


def _scan_paths(message: str) -> list[str]:
    """--path / -p values of THOR's 'Effective argument list: [...]' (Go's %v of the slice: values with spaces
    come joined by spaces, so a value runs to the next token starting with '-')."""
    m = re.match(r"Effective argument list: \[(.*)\]$", message or "")
    if not m:
        return []
    tokens, out, i = m.group(1).split(" "), [], 0
    while i < len(tokens):
        t = tokens[i]
        if t in ("--path", "-p") or t.startswith("--path="):
            parts = [t.split("=", 1)[1]] if "=" in t else []
            i += 1
            while i < len(tokens) and not tokens[i].startswith("-"):
                parts.append(tokens[i])
                i += 1
            if parts:
                out.append(" ".join(parts))
            continue
        i += 1
    return out


def _norm(p: str) -> str:
    p = re.sub(r"/+", "/", p.replace("\\", "/"))
    return p[:-1] if len(p) > 1 and p.endswith("/") else p


def host_name(folder: str) -> str:
    low = folder.lower()
    for s in ARCHIVE_SUFFIXES:
        if low.endswith(s) and len(folder) > len(s):
            folder = folder[: -len(s)]
            break
    return re.sub(r"[\s/\\]+", "_", folder)


def _is_volume_top(name: str) -> bool:
    return name.lower() in VOLUME_TOP or bool(re.fullmatch(r"[A-Za-z]", name))


def windows_path(rel: str) -> str:
    r"""A path inside a collection: 'C/Windows/x' -> 'C:\Windows\x'; no drive folder -> '\Windows\x'."""
    parts = [p for p in rel.split("/") if p]
    if parts and re.fullmatch(r"[A-Za-z]", parts[0]):
        return parts[0].upper() + ":\\" + "\\".join(parts[1:])
    return "\\" + "\\".join(parts)


def finding_path(d: dict) -> Optional[str]:
    f = d.get("file")
    if isinstance(f, dict):
        return f.get("path")
    if isinstance(f, str):
        return f
    if d.get("target"):
        return d["target"]
    img = d.get("image")
    return img.get("path") if isinstance(img, dict) else None


def finding_time(d: dict) -> tuple[Optional[str], str]:
    f = d.get("file")
    for v in ((f or {}).get("modified") if isinstance(f, dict) else None, d.get("log_modified"), d.get("modified")):
        if v:
            return v, "Content Modification Time"
    return d.get("time"), "THOR Scan Time"


class Splitter:
    """Which host a path belongs to, and its path inside that host's collection."""

    def __init__(self, roots: list[str], host: Optional[str]):
        self.roots = sorted({_norm(r) for r in roots if r}, key=len, reverse=True)
        self.host = host

    def place(self, path: str) -> Optional[tuple[str, str, str]]:
        """(host, collection folder, path relative to the collection) or None when not under a scanned folder."""
        p = _norm(path)
        for root in self.roots:
            if p == root or p.startswith(root.rstrip("/") + "/"):
                rel = p[len(root):].lstrip("/")
                if self.host:
                    return self.host, root, rel
                first, _, rest = rel.partition("/")
                if not first:
                    return None
                return host_name(first), root.rstrip("/") + "/" + first, rest
        return None


def _reason(r: dict) -> dict:
    sig = r.get("signature") or {}
    name = r.get("name")
    # A keyword IOC's name is only "Keyword IOC match"; the keyword is its signature's ref
    if name == "Keyword IOC match" and sig.get("ref"):
        name = f"Keyword IOC {sig['ref']}"
    return {"name": name, "score": r.get("score"), "class": r.get("sigclass"), "type": r.get("sigtype"),
            "rule": sig.get("rulename"), "author": sig.get("author"), "reference": sig.get("ref"),
            "rule_date": sig.get("ruledate"), "tags": sig.get("tags") or [],
            "matched": [{k: m.get(k) for k in ("data", "context", "offset") if m.get(k) is not None}
                        for m in (r.get("matched") or [])][:10]}


def _rec(artifact_type, data, host, ts=None, desc=None, kind="alert", source_path=None) -> dict:
    return {"timestamp": ts, "timestamp_desc": desc if ts else None, "kind": kind, "artifact_type": artifact_type,
            "computer_name": host, "user": None, "source_tool": SOURCE_TOOL, "source_path": source_path, "data": data}


def finding_record(d: dict, host: str, collection: str, rel: str) -> dict:
    reasons = sorted((_reason(r) for r in d.get("reasons") or []), key=lambda r: -(r["score"] or 0))
    top = reasons[0] if reasons else {}
    f = d.get("file") if isinstance(d.get("file"), dict) else {}
    arch = d.get("archive") if isinstance(d.get("archive"), dict) else None
    data = {
        "rule": top.get("name") or d.get("message"), "rule_description": None,
        "level": level_from_score(d.get("score")), "thor_level": d.get("level"), "score": d.get("score"),
        "module": d.get("module"), "message": d.get("message"),
        "path": windows_path(rel), "scan_path": finding_path(d), "collection": collection,
        "tags": sorted({t for r in reasons for t in r["tags"]}), "reference": top.get("reference"),
        "rules": [r["name"] for r in reasons], "reasons": reasons, "scan_time": d.get("time"),
        "scan_id": d.get("scanid"), "scanner_host": d.get("hostname"),
    }
    if arch:
        ap = _norm(arch.get("path") or "")
        coll = _norm(collection)
        inner = ap[len(coll):].lstrip("/") if ap.startswith(coll + "/") else ""
        member = _norm(finding_path(d) or "")[len(ap):].lstrip("/") if ap else ""
        if inner:  # an archive inside the collection: its path, the member's path inside it
            data["archive_path"] = windows_path(inner)
            data["path"] = windows_path(member) if re.match(r"[A-Za-z]/", member) else data["archive_path"] + "\\" + member.replace("/", "\\")
        else:  # the collection is the archive
            data["path"] = windows_path(member)
        data["archive"] = {k: arch.get(k) for k in ("path", "type", "size", "md5", "sha1", "sha256", "modified")}
    if f:
        data["file"] = {k: f.get(k) for k in ("type", "ext", "size", "md5", "sha1", "sha256", "imphash", "modified",
                                              "changed", "accessed", "firstbytes") if f.get(k) not in (None, "")}
    if d.get("module") == "LogScan":
        data["entry"] = (d.get("entry") or "").rstrip("\r\n")
    if d.get("module") == "DumpScan":
        data.update(target_size=d.get("target_size"), chunk_offset=d.get("chunk_offset"), chunk_end=d.get("chunk_end"))
    for k in ("pid", "command", "process_name"):
        if d.get(k) is not None:
            data[k] = d[k]
    parts = [f"{data['path']}"]
    if data.get("entry"):
        parts.append(data["entry"])
    parts.append("; ".join(f"{r['name']} ({r['score']})" for r in reasons))
    data["Details"] = " ¦ ".join(p for p in parts if p)
    ts, desc = finding_time(d)
    return _rec("thor:finding", data, host, ts, desc, "alert", data["path"])


def run(path: Path, host: Optional[str] = None, scan_roots: Optional[list[str]] = None) -> dict:
    """{"hosts": {host: [records]}, "stats": {...}}; raises ValueError for a scan that can't be split."""
    lines, broken = [], 0
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                d = json.loads(line)
            except json.JSONDecodeError:
                broken += 1
                continue
            if isinstance(d, dict):
                lines.append(d)
    if not lines:
        raise ValueError(f"{path}: no THOR JSON lines{_not_json_hint(path)}")
    versions = {d.get("log_version") for d in lines if d.get("log_version")}
    if not versions or not all(str(v).startswith("v2") for v in versions):
        raise ValueError(f"{path}: not THOR JSON v2 (log_version {sorted(versions) or 'missing'}): run THOR with --jsonv2")
    info = {"scan_id": lines[0].get("scanid"), "scanner_host": lines[0].get("hostname"), "arguments": None,
            "thor_version": None, "start": None, "end": None, "thor_counts": None, "platform": None,
            "signature_database": None, "max_file_size": None, "lite": False, "disabled": []}
    roots = list(scan_roots or [])
    for d in lines:
        msg = d.get("message") or ""
        if msg.startswith("Effective argument list:"):
            info["arguments"] = msg.split(":", 1)[1].strip()
            if not scan_roots:
                roots += _scan_paths(msg)
        elif msg.startswith("Thor Version:"):
            info["thor_version"] = msg.split(":", 1)[1].strip()
        elif msg.startswith("Platform:"):
            info["platform"] = msg.split(":", 1)[1].strip()
        elif msg.startswith("Signature Database:"):
            info["signature_database"] = msg.split(":", 1)[1].strip()
        elif msg.startswith("Max. file size to be scanned is"):
            info["max_file_size"] = msg[len("Max. file size to be scanned is"):].split(",")[0].strip()
        elif m := re.match(r"Disabling (?:feature|module) (\S+) due to Lite version", msg):
            info["lite"] = True
            info["disabled"].append(m.group(1))
        elif msg == "Thor Scan started":
            info["start"] = d.get("start_time") or d.get("time")
        elif msg == "Thor Scan finished":
            info["end"] = d.get("end_time") or d.get("time")
            info["thor_counts"] = {k: d.get(k) for k in ("alerts", "warnings", "notices", "errors")}
    if not roots:
        raise ValueError("THOR's argument list names no --path/-p (a whole-system scan): give --scan-root")
    split = Splitter(roots, host)
    if not host:
        firsts = set()
        for d in lines:
            p = finding_path(d) if d.get("reasons") else None
            placed = split.place(p) if p else None
            if placed:
                firsts.add(PurePosixPath(placed[1]).name)
        tops = sorted(n for n in firsts if _is_volume_top(n))
        if tops:
            raise ValueError(f"the scanned folder {', '.join(split.roots)} is one system (it holds {', '.join(tops)}): "
                             "give its host name (--host)")
    hosts: dict[str, list] = defaultdict(list)
    counts: dict[str, Counter] = defaultdict(Counter)
    collections: dict[str, set] = defaultdict(set)
    left_out: Counter = Counter()
    for d in lines:
        if d.get("reasons") is not None:
            p = finding_path(d)
            placed = split.place(p) if p else None
            # Process and system modules describe the machine THOR ran on, never the scanned collections
            if not placed or d.get("module") in SCANNER_MODULES:
                left_out[d.get("module") or "?"] += 1
                continue
            h, coll, rel = placed
            hosts[h].append(finding_record(d, h, coll, rel))
            counts[h][level_from_score(d.get("score"))] += 1
            collections[h].add(coll)
        elif d.get("path") and d.get("level") in ("Info", "Notice", "Warning", "Error") and re.search(r"[Ss]kip", d.get("message") or ""):
            placed = split.place(d["path"])
            if placed:
                h, coll, rel = placed
                data = {"message": d.get("message"), "module": d.get("module"), "path": windows_path(rel) if rel else coll,
                        "scan_path": d["path"], "count": d.get("count"), "scan_time": d.get("time"), "scan_id": d.get("scanid")}
                hosts[h].append(_rec("thor:skipped", data, h, d.get("time"), "THOR Scan Time", "config", d["path"]))
                collections[h].add(coll)
    for h in list(hosts):
        data = {**info, "host_findings": sum(counts[h].values()), "by_level": dict(counts[h]),
                "collections": sorted(collections[h]), "scan_roots": split.roots, "log_file": str(path)}
        hosts[h].append(_rec("thor:scan", data, h, info["start"], "THOR Scan Start", "config", str(path)))
    stats = {**info, "scan_roots": split.roots, "hosts": {h: sum(counts[h].values()) for h in sorted(hosts)},
             "left_out": dict(left_out), "broken_lines": broken, "lines": len(lines)}
    return {"hosts": dict(hosts), "stats": stats}


def output_name(host: str, scan_id: Optional[str]) -> str:
    sid = re.sub(r"[^A-Za-z0-9_-]", "_", scan_id or "scan")
    return f"thor_{host}_{sid}.jsonl"


def existing_host(case: Path, host: str) -> str:
    """A host folder already in the case under another case of letters is used as it is."""
    if case.is_dir():
        for p in case.iterdir():
            if p.is_dir() and p.name.lower() == host.lower():
                return p.name
    return host


def main(argv: Optional[Iterable[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="THOR / THOR Lite JSON v2 scan results as records, one file per host "
                                             "(<case>/<HOST>/Detections/THOR/thor_<HOST>_<scanid>.jsonl).")
    ap.add_argument("log", type=Path, help="THOR's --jsonfile output, written with --jsonv2")
    ap.add_argument("--case", type=Path, help="the case folder (required unless --list)")
    ap.add_argument("--host", help="every finding to this host (a scan of one system); default: split by the "
                                   "first folder below the scanned folder")
    ap.add_argument("--scan-root", action="append", help="the folder THOR scanned (default: its --path/-p)")
    ap.add_argument("--list", action="store_true", help="only say which hosts it would write (tab-separated)")
    args = ap.parse_args(list(argv) if argv is not None else None)
    if not args.log.is_file():
        ap.error(f"{args.log} is not a file")
    if args.host and re.search(r"[\s/\\]", args.host):
        ap.error("--host: a name without spaces, / or \\")
    if not args.list and not args.case:
        ap.error("--case is needed (or --list)")
    try:
        result = run(args.log, args.host, args.scan_root)
    except ValueError as e:
        print(f"{Path(sys.argv[0]).name}: {e}", file=sys.stderr)
        return 1
    st = result["stats"]
    name = Path(sys.argv[0]).name
    for h in sorted(result["hosts"]):
        target = existing_host(args.case, h) if args.case else h
        recs = result["hosts"][h]
        findings = sum(1 for r in recs if r["artifact_type"] == "thor:finding")
        if args.list:
            colls = next(r["data"]["collections"] for r in recs if r["artifact_type"] == "thor:scan")
            known = "existing host" if args.case and (args.case / target).is_dir() else "new host"
            print(f"{target}\t{findings}\t{known}\t{', '.join(colls)}")
            continue
        out = args.case / target / "Detections" / "THOR" / output_name(target, st["scan_id"])
        out.parent.mkdir(parents=True, exist_ok=True)
        tmp = out.with_name(out.name + ".new")
        with open(tmp, "w", encoding="utf-8") as fh:
            for r in recs:
                if target != h:
                    r["computer_name"] = target
                fh.write(json.dumps(r, ensure_ascii=False) + "\n")
        tmp.replace(out)
        # Post-processing takes a folder as a host by this file (theramin's options write it)
        stamp = datetime.now(timezone.utc).strftime("%a %b %d %H:%M:%S UTC %Y")
        with open(args.case / target / f"Triage-Timestamp-{target}.txt", "a", encoding="utf-8") as fh:
            fh.write(f"THOR scan {st['scan_id']} ({args.log}) imported {stamp}\n")
        print(f"{target}\t{findings}\t{out}")
    left = ", ".join(f"{n} {m}" for m, n in sorted(st["left_out"].items()))
    print(f"{name}: THOR {st['thor_version']} scan {st['scan_id']} of {', '.join(st['scan_roots'])}: "
          f"{sum(st['hosts'].values())} findings in {len(st['hosts'])} hosts"
          + (f"; left out, not under the scanned folder: {left}" if left else "")
          + (f"; {st['broken_lines']} lines that aren't JSON skipped" if st["broken_lines"] else ""), file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())

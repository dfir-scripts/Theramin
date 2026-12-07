"""The summary's first pages: Detections and Event highlights."""
from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any, Optional

from ._common import rec, ALERT_LEVELS, ALERT_LIMIT, DEFENDER_EVENTS, RULE_ALERT_HOST_LIMIT, RULE_ALERT_LIMIT, _tie


LEVEL_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}
SCRIPT_TEXT_LIMIT = 20000
SCRIPT_LIMIT = 2000


_SERVICE_MARKERS = (
    (re.compile(r"(?i)\\\\[^\\]+\\[a-z]\$|\\\\[^\\]+\\admin\$|^\\\\"), "UNC / admin share path"),
    (re.compile(r"(?i)(^|[\\\s\"'])(cmd(\.exe)?|%comspec%)(\s|$|\"|')|/c\s"), "runs cmd"),
    (re.compile(r"(?i)powershell|pwsh"), "runs PowerShell"),
    (re.compile(r"(?i)\b(rundll32|regsvr32|mshta|wscript|cscript)\b"), "script/DLL host"),
    (re.compile(r"(?i)\\(temp|tmp)\\|%temp%"), "Temp folder"),
    (re.compile(r"(?i)\\users\\|\\programdata\\|%appdata%|%localappdata%"), "Users/ProgramData folder"),
)

# The rule files alerts come from, read for each matched rule's description and notes: Hayabusa's, where
# theramin's run_hayabusa runs it (/usr/local/src/Hayabusa, where the installer puts it), or HAYABUSA_HOME's
RULE_DIRS = [Path("/usr/local/src/Hayabusa/rules")]
if os.environ.get("HAYABUSA_HOME"):
    RULE_DIRS.insert(0, Path(os.environ["HAYABUSA_HOME"]).parent / "rules")
_RULE_ID = re.compile(r"""^id:\s*['"]?([0-9A-Za-z-]+)""", re.M)
_rule_index: Optional[dict] = None


def _git_source(root: Path) -> Optional[dict]:
    """The rules folder's clone: GitHub URL and checked-out commit, read from .git without git."""
    git = root / ".git"
    try:
        url = re.search(r"^\s*url\s*=\s*(https://github\.com/\S+?)(?:\.git)?\s*$", (git / "config").read_text(), re.M)
        head = (git / "HEAD").read_text().strip()
        sha = head
        if head.startswith("ref: "):
            ref = head[5:]
            sha = ((git / ref).read_text().strip() if (git / ref).exists() else
                   next((line.split()[0] for line in (git / "packed-refs").read_text().splitlines()
                         if line.endswith(" " + ref)), ""))
    except OSError:
        return None
    if not url or not re.fullmatch(r"[0-9a-f]{40}", sha):
        return None
    return {"repo": url.group(1), "commit": sha}


def _rule_files() -> dict:
    """{rule id: (file, rules folder, its git source)} over RULE_DIRS, first folder first."""
    global _rule_index
    if _rule_index is None:
        _rule_index = {}
        for root in RULE_DIRS:
            if not root.is_dir():
                continue
            source = _git_source(root)
            for dirpath, _, names in os.walk(root):
                for name in names:
                    if not name.endswith((".yml", ".yaml")):
                        continue
                    path = Path(dirpath) / name
                    try:
                        m = _RULE_ID.search(path.read_text(errors="replace"))
                    except OSError:
                        continue
                    if m:
                        _rule_index.setdefault(m.group(1).lower(), (path, root, source))
    return _rule_index


def _texts(v: Any) -> list:
    return [" ".join(str(x).split()) for x in (v if isinstance(v, list) else [v]) if x not in (None, "")]


def _rule_about(rule_id: Optional[str]) -> Optional[dict]:
    """What the rule file says about itself: description, false positives, references, who and when."""
    if not rule_id:
        return None
    hit = _rule_files().get(str(rule_id).lower())
    if not hit:
        return None
    try:
        import yaml
        # A correlation rule's file holds it and the rules it counts, one YAML document each.
        doc = next((d for d in yaml.safe_load_all(hit[0].read_text(errors="replace"))
                    if isinstance(d, dict) and str(d.get("id", "")).lower() == str(rule_id).lower()), None)
    except Exception:  # noqa: BLE001 -- one unreadable rule leaves just its row undescribed
        return None
    if doc is None:
        return None
    path, root, source = hit
    rel = path.relative_to(root).as_posix()
    return {
        "description": " ".join(_texts(doc.get("description"))) or None,
        "falsepositives": _texts(doc.get("falsepositives")),
        "references": [r for r in _texts(doc.get("references")) if r.startswith("https://")],
        "author": " ".join(_texts(doc.get("author"))) or None,
        "status": doc.get("status") if isinstance(doc.get("status"), str) else None,
        "date": str(doc["date"]) if doc.get("date") else None,
        "modified": str(doc["modified"]) if doc.get("modified") else None,
        "file": rel,
        "url": f"{source['repo']}/blob/{source['commit']}/{rel}" if source else None,
        "rules": f"{source['repo'].rsplit('/', 1)[-1]} @ {source['commit'][:7]}" if source else str(root),
    }


def highlights_section(recs: dict, resolve) -> dict:
    import hashlib
    services = []
    for e in recs.get("_service_installs", []):
        image = e.get("image") or ""
        e["notes"] = [label for rx, label in _SERVICE_MARKERS if rx.search(image)]
        services.append(e)
    services.sort(key=lambda x: x["time"] or "", reverse=True)
    clears = sorted(recs.get("_log_clears", []), key=lambda x: x["time"] or "", reverse=True)
    defender = []
    for e in recs.get("_defender", []):
        f = e["fields"]
        new, old = f.get("New Value"), f.get("Old Value")
        notable = e["event_id"] != 5007 or bool(re.search(r"(?i)exclusions|tamperprotection|disable\w*\s*=\s*0x1\b", f"{old} {new}"))
        defender.append({**rec(e), 
            "time": e["time"], "event_id": e["event_id"], "event": DEFENDER_EVENTS.get(e["event_id"]),
            "threat": f.get("Threat Name"), "severity": f.get("Severity Name"), "category": f.get("Category Name"),
            "path": f.get("Path"), "process": f.get("Process Name"), "user": f.get("Detection User"),
            "action": f.get("Action Name"), "error": f.get("Error Description"),
            "change": f"{old} -> {new}" if (old or new) else None, "notable": notable,
            "detection": e["event_id"] in (1006, 1007, 1008, 1015, 1116, 1117, 1118, 1119)})
    defender.sort(key=lambda x: x["time"] or "", reverse=True)
    # 4104: a long script is split over MessageTotal events sharing a ScriptBlockId; joined in MessageNumber
    # order, then identical scripts merged. Level 3 (Warning) is PowerShell's own suspicious-content logging.
    blocks: dict[tuple, dict] = {}
    for part in recs.get("_script_parts", []):
        b = blocks.setdefault(part["block"] or id(part), {"parts": {}, "total": part["total"], "times": [], "levels": set(),
                                                          "path": part["path"], "user": part["user"]})
        b["parts"][int(part["number"]) if str(part["number"] or "").isdigit() else len(b["parts"]) + 1] = part["text"] or ""
        b["times"].append(part["time"])
        b["levels"].add(part["level"])
    scripts: dict[str, dict] = {}
    for b in blocks.values():
        text = "".join(b["parts"][k] for k in sorted(b["parts"]))
        key = hashlib.sha1(text.encode("utf-8", "replace")).hexdigest()
        sc = scripts.setdefault(key, {"text": text[:SCRIPT_TEXT_LIMIT], "length": len(text), "truncated": len(text) > SCRIPT_TEXT_LIMIT,
                                      "runs": 0, "first": None, "last": None, "warning": False, "complete": True, "paths": set(), "users": set()})
        sc["runs"] += 1
        times = [t for t in b["times"] if t]
        if times:
            sc["first"] = min([sc["first"]] + times if sc["first"] else times)
            sc["last"] = max([sc["last"]] + times if sc["last"] else times)
        sc["warning"] |= "3" in b["levels"]
        if str(b["total"] or "").isdigit() and len(b["parts"]) < int(b["total"]):
            sc["complete"] = False
        if b["path"]:
            sc["paths"].add(b["path"])
        if b["user"]:
            sc["users"].add(resolve(b["user"])["name"] or b["user"])
    script_rows = sorted(({**v, "paths": sorted(v["paths"]), "users": sorted(v["users"])} for v in scripts.values()),
                         key=lambda x: x["last"] or "", reverse=True)
    return {"services": services, "log_clears": clears, "defender": defender, "scripts": script_rows[:SCRIPT_LIMIT],
            "script_total": len(script_rows), "script_limit": SCRIPT_LIMIT}


def detections_section(recs: dict) -> dict:
    det = recs.get("_detections") or {"rules": [], "alerts": [], "alert_total": {}}
    rules = sorted(det["rules"], key=lambda r: (LEVEL_ORDER.get(r["level"], 9), -r["count"], _tie(r)))
    room = RULE_ALERT_HOST_LIMIT  # the rules' own alerts: the most severe rules' first
    for r in rules:
        r["samples"] = r.get("samples", [])[:max(room, 0)]
        room -= len(r["samples"])
        r["about"] = _rule_about(r.get("rule_id"))
    alerts = sorted(det["alerts"], key=lambda a: (a["time"] or "", _tie(a)), reverse=True)
    capped = {e: sum(v for lvl, v in t.items() if lvl in ALERT_LEVELS) for e, t in det["alert_total"].items()}
    return {"rules": rules, "alerts": alerts, "alert_total": det["alert_total"], "listed_limit": ALERT_LIMIT,
            "listed_total": capped,
            "rule_alert_limit": RULE_ALERT_LIMIT, "rule_alert_host_limit": RULE_ALERT_HOST_LIMIT,
            "mpdetection": mpdetection_rows(recs)}


def mpdetection_rows(recs: dict) -> list[dict]:
    """Defender's own detection log (mpdetection_parser.py): one row per threat and resource, newest first."""
    rows = []
    for r in recs.get("defender:mpdetection", []):
        d = r["data"]
        rows.append({"time": r["timestamp"], "threat": d.get("threat"), "action": d.get("action"),
                     "resource_type": d.get("resource_type"), "resource": d.get("resource"), "pid": d.get("pid"),
                     "process_start": d.get("process_start"), "log_file": d.get("log_file"), "doc_id": r.get("_doc"),
                     "data": d})
    return sorted(rows, key=lambda x: (x["time"] or "", x["resource"] or ""), reverse=True)


__all__ = [
    'LEVEL_ORDER',
    'RULE_DIRS',
    'SCRIPT_LIMIT',
    'SCRIPT_TEXT_LIMIT',
    '_RULE_ID',
    '_SERVICE_MARKERS',
    '_git_source',
    '_rule_about',
    '_rule_files',
    '_rule_index',
    '_texts',
    'detections_section',
    'highlights_section',
]


_MPDETECTION_LOG = re.compile(r"(^|/)(windows defender|microsoft antimalware)/support/mpdetection[^/]*\.log$", re.I)


def mpdetection_logs_section(db: Path, recs: dict) -> list[dict]:
    """Every MPDetection log of the host, for the Detections page: each one its evidence zip holds (its manifest,
    files_<HOST>-manifest.jsonl or the older Files-manifest.jsonl: the zip and member to link), with what
    mpdetection_parser.py read in it (entries, first and last, detections; "read": False for a host processed before
    the parser). Reads files beside the database: a live section. [{"log_file", "zip" (relative to the case folder),
    "member", "size", "read", "entries", "first_entry", "last_entry", "detections"}], by name."""
    read = {(r["data"].get("log_file") or "").lower(): r["data"] for r in recs.get("defender:mpdetection_log", [])}
    rows: dict[str, dict] = {}
    art = db.parent / "Artifact"
    for man in sorted(art.glob("*-manifest.jsonl")) if art.is_dir() else []:
        try:
            lines = man.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for line in lines:
            if "mpdetection" not in line.lower():
                continue
            try:
                e = json.loads(line)
            except ValueError:
                continue
            path = e.get("path") or ""
            if not _MPDETECTION_LOG.search(path) or "sha256" not in e:
                continue
            name = path.rsplit("/", 1)[-1]
            rows.setdefault(name.lower(), {"log_file": name, "zip": f"{db.parent.name}/Artifact/{e.get('zip')}",
                                           "member": path, "size": e.get("size")})
    for key, d in read.items():
        rows.setdefault(key, {"log_file": d.get("log_file"), "zip": None, "member": None, "size": d.get("size")})
    out = []
    for key, row in sorted(rows.items()):
        d = read.get(key)
        out.append({**row, "read": d is not None, "entries": d and d.get("entries"),
                    "first_entry": d and d.get("first_entry"), "last_entry": d and d.get("last_entry"),
                    "detections": d and d.get("detections")})
    return out


def evtx_archives_section(db: Path, name: str) -> Optional[dict]:
    """The archived event logs (Archive-<log>-<date>.evtx) the host's run left out (theramin without --evtx-archives
    writes <HOST>/WindowsEventLogs/evtx_archives_<HOST>.json), each with its place in the evidence zip, and the
    command that processes the host again with them. Reads files beside the database: a live section. None when
    nothing was left out. {"files": [{"name", "channel", "archived", "size", "zip", "member"}], "bytes", "source",
    "command"}."""
    import shlex
    from .reference import _host_folder
    folder = _host_folder(db.parent, name)
    if folder is None:
        return None
    try:
        got = json.loads((folder / "WindowsEventLogs" / f"evtx_archives_{name}.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(got, dict) or not got.get("files"):
        return None
    wanted = {str(f.get("name") or "").lower() for f in got["files"]}
    found: dict[str, tuple[str, str]] = {}
    art = folder / "Artifact"
    for man in sorted(art.glob("*-manifest.jsonl")) if art.is_dir() else []:
        try:
            lines = man.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for line in lines:
            if "archive-" not in line.lower():
                continue
            try:
                e = json.loads(line)
            except ValueError:
                continue
            path = e.get("path") or ""
            base = path.rsplit("/", 1)[-1].lower()
            if base in wanted and "sha256" in e and e.get("zip"):
                found.setdefault(base, (f"{folder.name}/Artifact/{e['zip']}", path))
    files = []
    for f in got["files"]:
        zip_, member = found.get(str(f.get("name") or "").lower(), (None, None))
        files.append({"name": f.get("name"), "channel": f.get("channel"), "archived": f.get("archived"),
                      "size": f.get("size"), "zip": zip_, "member": member})
    command = ["sudo", "theramin", "process", "--source", str(got.get("source") or "SOURCE"),
               "--case", str(folder.parent), "--host", folder.name, "--overwrite", "--evtx-archives"]
    if got.get("partition"):
        command += ["--partition", str(got["partition"])]
    if got.get("bitlocker_key"):
        command += ["--bitlocker-key", "KEY"]
    return {"files": files, "bytes": got.get("bytes"), "source": got.get("source"),
            "command": " ".join(shlex.quote(c) for c in command).replace("'KEY'", "KEY")}

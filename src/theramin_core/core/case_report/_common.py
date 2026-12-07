"""Helpers and constants the case summary's readers and sections share."""
from __future__ import annotations

import json
import os
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Optional


LSM = "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational"
RCM = "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational"
RDPCORE = "Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational"
RDPCLIENT = "Microsoft-Windows-TerminalServices-RDPClient/Operational"

# Sigma-rule alerts are counted per rule; only these levels are listed one by
# one, newest first, up to ALERT_LIMIT per host (TESTRD-01 has 673,273
# Hayabusa alerts, 157 of them critical or high).
ALERT_LEVELS = ("critical", "high")
ALERT_LIMIT = 500
# Each rule's newest alerts, kept whole (the Detections page's alert list and
# its JSON dialog): RULE_ALERT_LIMIT per rule, at most RULE_ALERT_HOST_LIMIT
# per host, critical rules first (TESTFS01: 190,464 alerts, 119 rules ->
# 1,615 kept, 2.7 MB).
RULE_ALERT_LIMIT = 25
RULE_ALERT_HOST_LIMIT = 3000
# Microsoft, "Security identifiers" (learn.microsoft.com/windows-server/identity/ad-ds/manage/
# understand-security-identifiers), well-known SID tables, display names as written there.
WELL_KNOWN_SIDS = {
    "S-1-0-0": "Null SID", "S-1-1-0": "World (Everyone)", "S-1-2-0": "Local", "S-1-2-1": "Console Logon",
    "S-1-3-0": "Creator Owner ID", "S-1-3-1": "Creator Group ID", "S-1-3-4": "Owner Rights",
    "S-1-5-1": "Dialup", "S-1-5-2": "Network", "S-1-5-3": "Batch", "S-1-5-4": "Interactive", "S-1-5-6": "Service",
    "S-1-5-7": "Anonymous Logon", "S-1-5-9": "Enterprise Domain Controllers", "S-1-5-10": "Self",
    "S-1-5-11": "Authenticated Users", "S-1-5-12": "Restricted Code", "S-1-5-13": "Terminal Server User",
    "S-1-5-14": "Remote Interactive Logon", "S-1-5-15": "This Organization", "S-1-5-17": "IUSR",
    "S-1-5-18": "System (LocalSystem)", "S-1-5-19": "LocalService", "S-1-5-20": "NetworkService",
    "S-1-5-113": "Local account", "S-1-5-114": "Local account and member of Administrators group",
    "S-1-5-32-544": "Administrators", "S-1-5-32-545": "Users", "S-1-5-32-546": "Guests",
    "S-1-5-32-547": "Power Users", "S-1-5-32-548": "Account Operators", "S-1-5-32-549": "Server Operators",
    "S-1-5-32-550": "Print Operators", "S-1-5-32-551": "Backup Operators", "S-1-5-32-552": "Replicators",
    "S-1-5-32-554": "Pre-Windows 2000 Compatible Access", "S-1-5-32-555": "Remote Desktop Users",
    "S-1-5-32-556": "Network Configuration Operators", "S-1-5-32-557": "Incoming Forest Trust Builders",
    "S-1-5-32-558": "Performance Monitor Users", "S-1-5-32-559": "Performance Log Users",
    "S-1-5-32-560": "Windows Authorization Access Group", "S-1-5-32-561": "Terminal Server License Servers",
    "S-1-5-32-562": "Distributed COM Users", "S-1-5-32-568": "IIS_IUSRS", "S-1-5-32-569": "Cryptographic Operators",
    "S-1-5-32-573": "Event Log Readers", "S-1-5-32-574": "Certificate Service DCOM Access",
    "S-1-5-32-575": "RDS Remote Access Servers", "S-1-5-32-576": "RDS Endpoint Servers",
    "S-1-5-32-577": "RDS Management Servers", "S-1-5-32-578": "Hyper-V Administrators",
    "S-1-5-32-579": "Access Control Assistance Operators", "S-1-5-32-580": "Remote Management Users",
    "S-1-5-64-10": "NTLM Authentication", "S-1-5-64-14": "SChannel Authentication",
    "S-1-5-64-21": "Digest Authentication", "S-1-5-80-0": "All Services",
    "S-1-5-83-0": "NT VIRTUAL MACHINE\\Virtual Machines",
}
# The same page's domain-relative RIDs (S-1-5-<domain>-<rid>).
DOMAIN_RIDS = {
    500: "Administrator", 501: "Guest", 502: "KRBTGT", 512: "Domain Admins", 513: "Domain Users",
    514: "Domain Guests", 515: "Domain Computers", 516: "Domain Controllers", 517: "Cert Publishers",
    518: "Schema Admins", 519: "Enterprise Admins", 520: "Group Policy Creator Owners",
    521: "Read-only Domain Controllers", 522: "Clonable Controllers", 525: "Protected Users", 526: "Key Admins",
    527: "Enterprise Key Admins", 553: "RAS and IAS Servers", 571: "Allowed RODC Password Replication Group",
    572: "Denied RODC Password Replication Group",
}

DOMAIN_SID = re.compile(r"^(S-1-5-21-\d+-\d+-\d+)-(\d+)$")


# ---------------------------------------------------------------------------
# Reading
# ---------------------------------------------------------------------------

def _tie(row) -> str:
    """A row as text: the last sort key, so rows equal on the real keys keep one order in every build."""
    return json.dumps(row, sort_keys=True, default=str)


def _json(v: Any) -> Any:
    if isinstance(v, str):
        try:
            return json.loads(v)
        except json.JSONDecodeError:
            return v
    return v


def _alert_details(v: Any, limit: int = 400) -> Optional[str]:
    v = _json(v)
    if isinstance(v, dict):
        v = " ¦ ".join(f"{k}: {x}" for k, x in v.items() if k != "#attributes" and x not in (None, "", "-"))
    return None if v in (None, "") else str(v)[:limit]
SYSMON_CHANNEL = "Microsoft-Windows-Sysmon/Operational"


# Copies of the credential stores: ntds.dit, and the SAM / SECURITY / SYSTEM hives (exact names; a hive-style
# extension allowed -- reg save, ntdsutil IFM's registry\, shadow-copy pulls).
STORE_NAME = re.compile(r"(^|[\\/])(ntds\.dit|(sam|system|security)(\.(hiv|hive|save|sav|bak|old))?)$", re.I)
# Names from the dfir-scripts.github.io Defender page (the bundled event reference); 1007/1008/1118/1119/5013 after Microsoft's
# "Microsoft Defender Antivirus event IDs" page, which the reference doesn't list.
DEFENDER_EVENTS = {1006: "Malware/PUA found (older engines)", 1007: "Action taken (older engines)", 1008: "Action failed (older engines)",
                   1015: "Defender detected tampering attempt", 1116: "Malware/PUA detected", 1117: "Action taken on malware",
                   1118: "Action on malware failed", 1119: "Critical error taking action", 3002: "Real-time protection error",
                   5001: "Real-time protection disabled", 5004: "Real-time protection setting changed", 5007: "Configuration changed",
                   5008: "Antimalware engine failed", 5010: "Spyware/PUA scanning disabled", 5012: "Virus scanning disabled",
                   5013: "Tamper protection blocked a change"}


def _int(v: Any) -> Optional[int]:
    return int(v) if v is not None else None


# ---------------------------------------------------------------------------
# Sections
# ---------------------------------------------------------------------------

def _first(recs: dict, at: str) -> dict:
    items = recs.get(at) or []
    return items[0]["data"] if items else {}


def _utc_time(rec: dict, field: str) -> Optional[str]:
    for t in rec.get("times") or []:
        if t.get("field") == field and t.get("utc"):
            return t["utc"]
    return None


def _resolver(recs: dict, event_names: dict[str, str]):
    names: dict[str, tuple[str, str]] = {}
    for r in recs.get("sam:user_account", []):
        d = r["data"]
        if d.get("sid") and d.get("username"):
            names[d["sid"]] = (d["username"], "local account (SAM)")
    for r in recs.get("sam:alias", []):
        d = r["data"]
        if d.get("domain") == "Builtin" and d.get("rid") and d.get("name"):
            names.setdefault(f"S-1-5-32-{d['rid']}", (d["name"], "local group (SAM)"))
    for r in recs.get("security:user_profile", []):
        d = r["data"]
        path = d.get("profile_image_path") or ""
        if d.get("sid") and DOMAIN_SID.match(d["sid"]) and path:
            names.setdefault(d["sid"], (re.split(r"[\\/]", path.rstrip("\\/"))[-1], "profile folder"))
    for sid, name in event_names.items():
        names.setdefault(sid, (name, "event logs"))
    machine = next((m.group(1) for sid in names if (m := DOMAIN_SID.match(sid))
                    and names[sid][1] == "local account (SAM)"), None)

    def resolve(sid: Optional[str]) -> dict:
        if not sid:
            return {"sid": sid, "name": None, "how": None}
        if sid in names:
            return {"sid": sid, "name": names[sid][0], "how": names[sid][1]}
        if sid in WELL_KNOWN_SIDS:
            return {"sid": sid, "name": WELL_KNOWN_SIDS[sid], "how": "well-known SID"}
        m = DOMAIN_SID.match(sid)
        if m and int(m.group(2)) in DOMAIN_RIDS:
            where = "local" if m.group(1) == machine else "domain"
            return {"sid": sid, "name": f"{DOMAIN_RIDS[int(m.group(2))]} ({where})", "how": "well-known RID"}
        return {"sid": sid, "name": None, "how": None}
    return resolve, machine


_SERVICE_START = {0: "Boot", 1: "System", 2: "Automatic", 3: "Manual", 4: "Disabled"}
# Security-log account management events listed one by one (Microsoft's event names).
ACCOUNT_EVENTS = {4720: "User account created", 4722: "User account enabled", 4723: "Password change attempted",
                  4724: "Password reset", 4725: "User account disabled", 4726: "User account deleted",
                  4728: "Member added to global group", 4729: "Member removed from global group",
                  4732: "Member added to local group", 4733: "Member removed from local group", 4738: "User account changed",
                  4740: "User account locked out", 4756: "Member added to universal group",
                  4757: "Member removed from universal group", 4767: "User account unlocked", 4781: "Account renamed"}
_SYSTEM_ACCOUNTS = re.compile(r"(?i)^(system|local service|network service|dwm-\d+|umfd-\d+|-|)$")


def _is_system_account(user: Optional[str], domain: Optional[str]) -> bool:
    return bool(_SYSTEM_ACCOUNTS.match(user or "")) or (user or "").endswith("$") or \
        (domain or "").lower() in ("font driver host", "window manager")


_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def _dt(v: Optional[str]) -> Optional[datetime]:
    try:
        d = datetime.fromisoformat(v.replace("Z", "+00:00")) if v else None
    except ValueError:
        return None
    return d.replace(tzinfo=timezone.utc) if d and d.tzinfo is None else d


# The dfir-scripts.github.io event reference (build_event_reference.py): the repo's copy, or where
# install-forensic-tools.sh puts it beside the installed th_case_report.py.
_EVENT_REF_CANDIDATES = [
    Path(__file__).resolve().parent.parent / "reference" / "windows_event_reference.json",
    Path(sys.prefix) / "share" / "theramin" / "windows_event_reference.json",
]
_event_ref: Optional[tuple] = None


def _event_reference() -> tuple[dict, Optional[dict]]:
    """({(channel lower, event id): [entries]}, source) -- empty without the file."""
    global _event_ref
    if _event_ref is None:
        path = next((p for p in _EVENT_REF_CANDIDATES if p.exists()), None)
        index: dict = {}
        source = None
        if path:
            doc = json.loads(path.read_text())
            source = doc.get("source")
            for e in doc["events"]:
                index.setdefault((e["channel"].lower(), e["event_id"]), []).append(e)
        _event_ref = (index, source)
    return _event_ref


def _match_event(index: dict, channel: Optional[str], provider: Optional[str], event_id: int) -> Optional[dict]:
    """Channel and ID, and the provider where the reference pins one (as event_log_summary.py)."""
    candidates = index.get(((channel or "").lower(), event_id), [])
    prov = (provider or "").lower()
    return (next((e for e in candidates if e["provider"] and e["provider"].lower() == prov), None)
            or next((e for e in candidates if not e["provider"]), None))


# FindEvil types: what each flags and how often MemProcFS's wiki (FS_FindEvil.md) says it is a false positive.
FINDEVIL_TYPES = {
    "YR_": ("YARA rule match (MemProcFS's built-in rules, mostly Elastic's)", "medium"),
    "YR_VULNDRIVER": ("known vulnerable driver: often used for evil, not malicious in itself", "medium"),
    "YR_HACKTOOL": ("tool often used offensively, sometimes in security audits", "medium"),
    "YR_BACKDOOR": ("often legitimate remote management software, often used for evil", "medium"),
    "AV_DETECT": ("malware the system's own anti-virus detected", "low"),
    "PE_INJECT": ("a valid DLL/EXE with executable pages in private (non-image) memory", "low"),
    "PEB_MASQ": ("PEB masquerading", "low"),
    "PE_HDR_SPOOF": ("module PE header uses a known spoofing technique", "low"),
    "PEB_BAD_LDR": ("no modules found from the PEB loader lists", "high"),
    "PROC_BAD_DTB": ("active process with an invalid DirectoryTableBase", "high"),
    "PROC_BASEADDR": ("PEB image base differs from the EPROCESS section base (process hollowing)", "medium"),
    "PROC_NOLINK": ("process not in the kernel's EPROCESS list (unlinked)", "medium"),
    "PROC_PARENT": ("well-known process with a wrong parent", "medium"),
    "PROC_USER": ("well-known process running as an unusual user", "medium"),
    "PROC_DEBUG": ("non-SYSTEM process holding SeDebugPrivilege", "medium"),
    "THREAD": ("thread started outside image memory, impersonating SYSTEM, or the like", "high"),
    "TIME_CHANGE": ("system time set back before the boot time", "low"),
    "PE_NOLINK": ("image memory not linked from the process's PEB/Ldr lists", "high"),
    "PE_PATCHED": ("executable image pages that differ from the file's (patched module)", "high"),
    "DRIVER_PATH": ("kernel driver loaded from a non-standard path, or with no module", "medium"),
    "PRIVATE_RWX": ("read/write/execute pages in private memory", "medium"),
    "NOIMAGE_RWX": ("read/write/execute pages outside any module", "medium"),
    "PRIVATE_RX": ("read/execute pages in private memory", "medium"),
    "NOIMAGE_RX": ("read/execute pages outside any module", "medium"),
    "UM_APC": ("user-mode APC hook, commonly used to hide execution", "low"),
    "HIGH_ENTROPY": ("high-entropy (encrypted or packed) memory region", "medium"),
}
_USER_FOLDER = re.compile(r"\\(users|windows\\temp|perflogs|\$recycle\.bin)\\", re.I)


def _evil_type(finding: str) -> tuple:
    return FINDEVIL_TYPES.get(finding) or (FINDEVIL_TYPES["YR_"] if finding.startswith("YR_") else (None, None))


def _memory_processes(recs: dict) -> dict:
    """{pid: process} with its FindEvil counts, connections, parent's name and what stands out."""
    procs = {}
    for r in recs.get("memory_process", []):
        d = r["data"]
        procs[d.get("pid")] = {k: d.get(k) for k in ("pid", "ppid", "name", "kernel_path", "image_path", "command_line", "user",
                                                       "created", "exited", "integrity", "wow64", "unlinked", "terminated",
                                                       "user_account", "eprocess", "truncated")}
    conns: dict = defaultdict(int)
    for r in recs.get("memory_network", []):
        if r["data"].get("pid"):
            conns[r["data"]["pid"]] += 1
    by_pid: dict = defaultdict(lambda: defaultdict(int))
    for r in recs.get("memory_findevil", []):
        if r["data"].get("pid") is not None:
            by_pid[r["data"]["pid"]][r["data"].get("finding")] += 1
    for p in procs.values():
        found = by_pid.get(p["pid"], {})
        p["findevil"] = dict(found)
        p["connections"] = conns.get(p["pid"], 0)
        path = p["image_path"] or p["kernel_path"] or ""
        notes = []
        if p["unlinked"]:
            notes.append("unlinked")
        if _USER_FOLDER.search(path):
            notes.append("runs from a user or temp folder")
        yara = sorted(k for k in found if k.startswith("YR_"))
        if yara:
            notes.append("YARA: " + ", ".join(yara))
        other = sorted(k for k in found if not k.startswith("YR_") and _evil_type(k)[1] == "low")
        if other:
            notes.append(", ".join(other))
        p["notes"] = notes
        parent = procs.get(p["ppid"])
        p["parent"] = parent["name"] if parent else None
    return procs
# theramin's install-forensic-tools.sh puts them here; THERAMIN_MEMPROCFS / THERAMIN_VOLATILITY3 name other folders.
MEMPROCFS_DIRS = [Path("/usr/local/src/MemProcFS")]
VOLATILITY3_DIRS = [Path("/usr/local/src/volatility3")]
_memprocfs_cache: dict = {}


def memprocfs_install() -> dict:
    """Where MemProcFS and Volatility 3 are on this machine. MemProcFS: its Symbols folder (beside vmm.so; /tmp when
    that isn't writable, pdb.c) and the pdb IDs its info.db has offline offsets for (infodb.c: GUID + age in hex).
    Volatility 3: its symbol folders (constants SYMBOL_BASEPATHS: volatility3/symbols, volatility3/framework/symbols,
    ~/.cache/volatility3/symbols); converted files go in the first."""
    if "info" in _memprocfs_cache:
        return _memprocfs_cache["info"]
    env = os.environ.get("THERAMIN_MEMPROCFS")
    folder = next((d for d in ([Path(env)] if env else []) + MEMPROCFS_DIRS if (d / "vmm.so").exists() or (d / "memprocfs").exists()), None)
    info = {"dir": str(folder) if folder else None, "symbols": None, "symbols_writable": None, "infodb": None, "infodb_ids": set(),
            "volatility3": None, "volatility3_symbols": None, "volatility3_paths": []}
    if folder:
        info["symbols"] = str(folder / "Symbols")
        info["symbols_writable"] = os.access(folder / "Symbols", os.W_OK)
        db = folder / "info.db"
        if db.exists():
            import sqlite3
            try:
                con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
                try:
                    info["infodb_ids"] = {r[0] for r in con.execute("select guidage from pdb")}
                finally:
                    con.close()
                info["infodb"] = str(db)
            except sqlite3.Error:
                pass
    env = os.environ.get("THERAMIN_VOLATILITY3")
    vol = next((d for d in ([Path(env)] if env else []) + VOLATILITY3_DIRS if (d / "vol.py").exists()), None)
    if vol:
        info["volatility3"] = str(vol)
        info["volatility3_symbols"] = str(vol / "volatility3" / "symbols")
        cache = Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "volatility3" / "symbols"
        info["volatility3_paths"] = [info["volatility3_symbols"], str(vol / "volatility3" / "framework" / "symbols"), str(cache)]
    _memprocfs_cache["info"] = info
    return info


REC_LIMIT = 10  # record IDs kept per row (the newest, where a row stands for many)


def rec(*records) -> dict:
    """{"_rec": [doc_id, ...]} of the records a summary row was built from (a record from read.py has "_doc", an event
    "doc_id"), or {} when none has one. The page opens them in the record dialog (served: fetched from /record); it
    leaves "_rec" out of a row's flag ID and its search text, so flags made before stay valid."""
    ids = []
    for r in records:
        if isinstance(r, dict):
            for d in [r.get("_doc") or r.get("doc_id")] + list(r.get("_rec") or []):  # a bulk row's own _rec too
                if isinstance(d, str) and d and d not in ids:
                    ids.append(d)
    return {"_rec": ids[:REC_LIMIT]} if ids else {}


__all__ = [
    'REC_LIMIT',
    'rec',
    'ACCOUNT_EVENTS',
    'ALERT_LEVELS',
    'ALERT_LIMIT',
    'RULE_ALERT_HOST_LIMIT',
    'RULE_ALERT_LIMIT',
    'DEFENDER_EVENTS',
    'DOMAIN_RIDS',
    'DOMAIN_SID',
    'FINDEVIL_TYPES',
    'LSM',
    'MEMPROCFS_DIRS',
    'RCM',
    'RDPCLIENT',
    'RDPCORE',
    'STORE_NAME',
    'SYSMON_CHANNEL',
    'VOLATILITY3_DIRS',
    'WELL_KNOWN_SIDS',
    '_EPOCH',
    '_EVENT_REF_CANDIDATES',
    '_SERVICE_START',
    '_SYSTEM_ACCOUNTS',
    '_USER_FOLDER',
    '_alert_details',
    '_dt',
    '_event_ref',
    '_event_reference',
    '_evil_type',
    '_first',
    '_int',
    '_is_system_account',
    '_json',
    '_match_event',
    '_memory_processes',
    '_memprocfs_cache',
    '_resolver',
    '_tie',
    '_utc_time',
    'memprocfs_install',
]

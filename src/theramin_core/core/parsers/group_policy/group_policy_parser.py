#!/usr/bin/env python3
r"""
group_policy_parser.py
========================
Group Policy files, from three places:

  - SYSVOL (domain controllers): %windir%\SYSVOL\domain -- Policies\{GUID}
    for every GPO, and everything else in the share (NETLOGON scripts,
    tools staged for deployment). SYSVOL\sysvol\<domain> is a junction to
    SYSVOL\domain and is not read twice.
  - The Group Policy history cache (every domain member):
    %ProgramData%\Microsoft\Group Policy\History\{GUID}\<Machine|SID>,
    the preference files the machine applied (KAPE's GroupPolicy target).
  - Local Group Policy: %windir%\System32\GroupPolicy.

Read from each:
  - GPT.INI: version, displayName.
  - Group Policy Preferences XML (Groups, ScheduledTasks, Services, Drives,
    DataSources, Printers, Files, Registry, Shortcuts, ...): one record per
    item with its Properties attributes; cpassword decrypted with the AES-256
    key Microsoft published in MS-GPPREF 2.2.1.1.4 (as Impacket's
    Get-GPPPassword.py does: CBC, zero IV, PKCS#7, UTF-16LE).
  - scripts.ini / psscripts.ini: startup, shutdown, logon, logoff scripts.
  - Registry.pol: the PReg format (Microsoft, "Registry Policy File Format"):
    "PReg", version 1, then [key;value;type;size;data] with UTF-16LE text.
  - GptTmpl.inf (security template) and audit.csv (advanced audit policy).
  - Every other file: path, size, modified time; text of scripts.
"""
from __future__ import annotations

import argparse
import base64
import csv
import io
import json
import logging
import re
import struct
import sys
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

log = logging.getLogger("group_policy_parser")
SOURCE_TOOL = "group_policy_parser.py"

# MS-GPPREF 2.2.1.1.4 (the key Impacket's Get-GPPPassword.py carries).
_GPP_KEY = bytes.fromhex("4e9906e8fcb66cc9faf49310620ffee8f496e806cc057990209b09a433b66c1b")
_SCRIPT_EXT = {".bat", ".cmd", ".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".kix", ".sh", ".py"}
_SCRIPT_TEXT_LIMIT = 64 * 1024
_MAX_FILE_BYTES = 32 * 1024 * 1024
_MAX_FILES = 50_000
_PARSED = {"gpt.ini", "scripts.ini", "psscripts.ini", "registry.pol", "gpttmpl.inf", "audit.csv"}
_REG_TYPES = {0: "REG_NONE", 1: "REG_SZ", 2: "REG_EXPAND_SZ", 3: "REG_BINARY", 4: "REG_DWORD", 5: "REG_DWORD_BIG_ENDIAN",
              6: "REG_LINK", 7: "REG_MULTI_SZ", 11: "REG_QWORD"}
_GUID = re.compile(r"^\{[0-9A-Fa-f-]{36}\}$")


def decrypt_cpassword(cpassword: Optional[str]) -> Optional[str]:
    """The plaintext of a GPP cpassword; None when empty or not decryptable."""
    if not cpassword:
        return None
    try:
        from cryptography.hazmat.primitives import padding
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        data = base64.b64decode(cpassword + "=" * (-len(cpassword) % 4))
        decryptor = Cipher(algorithms.AES(_GPP_KEY), modes.CBC(b"\x00" * 16)).decryptor()
        raw = decryptor.update(data) + decryptor.finalize()
        unpadder = padding.PKCS7(128).unpadder()
        return (unpadder.update(raw) + unpadder.finalize()).decode("utf-16-le")
    except Exception as exc:  # noqa: BLE001 -- a damaged value is reported as not decryptable
        log.debug("cpassword not decryptable: %s", exc)
        return None


def _text(raw: bytes) -> str:
    """UTF-16 (with BOM, as GptTmpl.inf and scripts.ini are), else UTF-8, else CP-1252."""
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return raw.decode("utf-16", errors="replace")
    if raw[:3] == b"\xef\xbb\xbf":
        return raw[3:].decode("utf-8", errors="replace")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("cp1252", errors="replace")


def parse_ini(text: str) -> list[tuple[str, str, str]]:
    """(section, key, value) for every key line; keys may repeat."""
    out, section = [], ""
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1]
            continue
        key, sep, value = line.partition("=")
        out.append((section, key.strip(), value.strip() if sep else ""))
    return out


def _utf16z(data: bytes, pos: int) -> tuple[str, int]:
    """A NUL-terminated UTF-16LE string at pos; returns it and the position after the NUL."""
    end = pos
    while end + 1 < len(data) and data[end:end + 2] != b"\x00\x00":
        end += 2
    return data[pos:end].decode("utf-16-le", errors="replace"), end + 2


def parse_registry_pol(data: bytes) -> Optional[list[dict]]:
    """Entries of a PReg file read field by field (data may hold any bytes); None if not PReg."""
    if len(data) < 8 or data[:4] != b"PReg":
        return None
    out, pos = [], 8
    try:
        while pos + 2 <= len(data):
            if data[pos:pos + 2] != b"[\x00":
                break
            key, pos = _utf16z(data, pos + 2)
            pos += 2  # ;
            value, pos = _utf16z(data, pos)
            pos += 2
            vtype = struct.unpack_from("<I", data, pos)[0]
            pos += 6
            size = struct.unpack_from("<I", data, pos)[0]
            pos += 6
            raw = data[pos:pos + size]
            pos += size + 2  # data, ]
            out.append({"key": key, "value": value, "type": _REG_TYPES.get(vtype, vtype), "size": size,
                        "data": _reg_data(vtype, raw)})
    except struct.error:
        log.debug("Registry.pol ends inside an entry")
    return out


def _reg_data(vtype: int, raw: bytes):
    if vtype in (1, 2, 6):
        return raw.decode("utf-16-le", errors="replace").rstrip("\x00")
    if vtype == 7:
        return [s for s in raw.decode("utf-16-le", errors="replace").split("\x00") if s]
    if vtype == 4 and len(raw) >= 4:
        return struct.unpack_from("<I", raw)[0]
    if vtype == 5 and len(raw) >= 4:
        return struct.unpack_from(">I", raw)[0]
    if vtype == 11 and len(raw) >= 8:
        return struct.unpack_from("<Q", raw)[0]
    return raw.hex() if raw else None


def parse_preferences(raw: bytes) -> tuple[Optional[str], list[dict]]:
    """(root element name, items) of a Group Policy Preferences XML file: every element
    holding a Properties child, with its attributes, members and task commands."""
    try:
        root = ET.fromstring(raw)
    except ET.ParseError as exc:
        log.debug("Not XML: %s", exc)
        return None, []
    items = []
    for el in root.iter():
        props = el.find("Properties")
        if props is None:
            continue
        p = dict(props.attrib)
        cpassword = p.pop("cpassword", None)
        members = [dict(m.attrib) for m in props.iter("Member")]
        commands = [{"command": (e.findtext("Command") or "").strip(), "arguments": (e.findtext("Arguments") or "").strip()}
                    for e in props.iter("Exec")]
        if p.get("appName"):  # Task (Task Scheduler 1.0 form)
            commands.insert(0, {"command": p.get("appName", ""), "arguments": p.get("args", "")})
        items.append({
            "kind": el.tag, "name": el.get("name"), "changed": el.get("changed"), "uid": el.get("uid"),
            "disabled": el.get("disabled") == "1", "removed": el.get("removePolicy") == "1",
            "user_context": el.get("userContext"), "properties": p, "members": members, "commands": commands,
            "account": p.get("userName") or p.get("runAs") or p.get("accountName") or p.get("username"),
            "cpassword": cpassword, "password": decrypt_cpassword(cpassword),
        })
    return root.tag, items


def _modified(path, macb_lookup: Optional[dict] = None) -> Optional[str]:
    """The evidence file's modified time: from a caller's lookup of source-volume times when given (copies don't
    keep it), else the file's own."""
    macb = (macb_lookup or {}).get(str(path))
    if macb is not None:
        return getattr(macb, "modified", None)
    try:
        return datetime.fromtimestamp(path.stat().st_mtime, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OSError, ValueError, OverflowError):
        return None


def _record(at: str, data: dict, computer_name, source_path: str, modified: Optional[str]) -> dict:
    return {
        "timestamp": modified, "timestamp_desc": "Content Modification Time" if modified else None, "kind": "config",
        "artifact_type": f"group_policy:{at}", "computer_name": computer_name, "user": None,
        "source_tool": SOURCE_TOOL, "source_path": source_path, "data": data,
    }


def _walk(root, stats: dict):
    """Every file under root (dissect or real path), skipping SYSVOL's junction back to itself."""
    stack = [root]
    while stack:
        d = stack.pop()
        try:
            children = sorted(d.iterdir(), key=lambda c: c.name.lower())
        except (OSError, ValueError) as exc:  # ValueError: a damaged directory entry dissect can't decode
            log.warning("Could not list %s: %s: %s", d, type(exc).__name__, exc)
            stats["folders_failed"] = stats.get("folders_failed", 0) + 1
            continue
        for c in children:
            try:
                if c.is_symlink():
                    continue
                if c.is_dir():
                    stack.append(c)
                    continue
            except OSError:
                continue
            stats["files_seen"] += 1
            if stats["files_seen"] > _MAX_FILES:
                stats["file_limit_hit"] = True
                return
            yield c


def _gpo_of(rel_parts: list[str], source: str) -> tuple[Optional[str], Optional[str], Optional[str]]:
    """(GPO GUID, scope: Machine / User / a SID, path inside the GPO)."""
    low = [p.lower() for p in rel_parts]
    if source == "sysvol":
        if "policies" in low:
            i = low.index("policies")
            if i + 1 < len(rel_parts) and _GUID.match(rel_parts[i + 1]):
                inner = rel_parts[i + 2:]
                scope = inner[0] if inner and low[i + 2] in ("machine", "user") else None
                return rel_parts[i + 1], scope.title() if scope else None, "\\".join(inner)
        return None, None, None
    if source == "history":
        if rel_parts and _GUID.match(rel_parts[0]):
            inner = rel_parts[1:]
            scope = inner[0] if inner else None
            return rel_parts[0], (scope.title() if scope and scope.lower() == "machine" else scope), "\\".join(inner)
        return None, None, None
    inner = rel_parts
    scope = inner[0] if inner and low[0] in ("machine", "user") else None
    return "local", scope.title() if scope else None, "\\".join(inner)


def parse_tree(root, source: str, computer_name=None, evidence_paths: Optional[dict] = None,
               source_macb_lookup: Optional[dict] = None) -> tuple[list[dict], dict]:
    """Records for one of the three places ("sysvol", "history", "local")."""
    stats = {"files_seen": 0, "files_failed": 0}
    records: list[dict] = []
    if root is None:
        return records, stats
    root_str = str(root)
    for f in _walk(root, stats):
        rel = str(f)[len(root_str):].strip("/\\").replace("/", "\\")
        parts = rel.split("\\")
        name = f.name.lower()
        gpo, scope, inner = _gpo_of(parts, source)
        src = (evidence_paths or {}).get(str(f), str(f))
        modified = _modified(f, source_macb_lookup)
        base = {"source": source, "path": rel, "gpo_guid": gpo, "scope": scope}
        try:
            size = f.stat().st_size
        except OSError:
            size = None
        is_xml = name.endswith(".xml") and gpo is not None and "preferences" in [p.lower() for p in parts]
        wanted = name in _PARSED or is_xml or (f.suffix.lower() in _SCRIPT_EXT)
        raw = b""
        if wanted and (size or 0) <= _MAX_FILE_BYTES:
            try:
                with f.open("rb") as fh:
                    raw = fh.read(_MAX_FILE_BYTES + 1)
            except OSError as exc:
                stats["files_failed"] += 1
                log.warning("Could not read %s: %s", f, exc)
                continue
        if name == "gpt.ini" and gpo is not None:
            ini = {k.lower(): v for s, k, v in parse_ini(_text(raw)) if s.lower() == "general"}
            records.append(_record("gpo", {**base, "display_name": ini.get("displayname"), "version": ini.get("version"),
                                           "folder": "\\".join(parts[:-1])}, computer_name, src, modified))
        elif is_xml:
            kind, items = parse_preferences(raw)
            for item in items:
                records.append(_record("preference", {**base, "file": kind, **item}, computer_name, src, modified))
        elif name in ("scripts.ini", "psscripts.ini"):
            by = {}
            for section, key, value in parse_ini(_text(raw)):
                m = re.match(r"^(\d+)(CmdLine|Parameters)$", key, re.I)
                if m:
                    by.setdefault((section, int(m.group(1))), {})[m.group(2).lower()] = value
            for (section, order), v in sorted(by.items()):
                records.append(_record("script", {**base, "kind": "PowerShell" if name == "psscripts.ini" else "script",
                                                  "phase": section, "order": order, "cmdline": v.get("cmdline"),
                                                  "parameters": v.get("parameters")}, computer_name, src, modified))
        elif name == "registry.pol":
            entries = parse_registry_pol(raw)
            if entries is None:
                stats["files_failed"] += 1
                log.warning("%s is not a PReg file", f)
            for e in entries or []:
                records.append(_record("registry_policy", {**base, **e}, computer_name, src, modified))
        elif name == "gpttmpl.inf":
            for section, key, value in parse_ini(_text(raw)):
                if section.lower() not in ("unicode", "version"):
                    records.append(_record("security_template", {**base, "section": section, "key": key, "value": value},
                                           computer_name, src, modified))
        elif name == "audit.csv":
            for row in csv.DictReader(io.StringIO(_text(raw))):
                records.append(_record("audit_policy", {**base, "subcategory": row.get("Subcategory"),
                                                        "subcategory_guid": row.get("Subcategory GUID"),
                                                        "inclusion_setting": row.get("Inclusion Setting"),
                                                        "exclusion_setting": row.get("Exclusion Setting"),
                                                        "setting_value": row.get("Setting Value")}, computer_name, src, modified))
        else:
            text = None
            if f.suffix.lower() in _SCRIPT_EXT and raw:
                text = _text(raw[:_SCRIPT_TEXT_LIMIT])
            records.append(_record("file", {**base, "name": f.name, "extension": f.suffix.lower() or None, "size": size,
                                            "in_gpo": inner, "text": text, "text_truncated": bool(raw) and len(raw) > _SCRIPT_TEXT_LIMIT},
                                   computer_name, src, modified))
    return records, stats


def sysvol_domain(sysvol_dir):
    """SYSVOL\\domain, or (a collection of the share alone) SYSVOL\\sysvol\\<domain>; a folder
    holding Policies is taken as the domain folder itself."""
    if sysvol_dir is None:
        return None
    if any(c.name.lower() == "policies" for c in sysvol_dir.iterdir()):
        return sysvol_dir
    for child in sysvol_dir.iterdir():
        if child.name.lower() == "domain" and child.is_dir():
            return child
    for child in sysvol_dir.iterdir():
        if child.name.lower() == "sysvol" and child.is_dir():
            domains = [d for d in child.iterdir() if d.is_dir()]
            if len(domains) == 1:
                return domains[0]
    return None


def run(sysvol_dir=None, history_dir=None, local_dir=None, computer_name: Optional[str] = None,
        evidence_paths: Optional[dict] = None, source_macb_lookup: Optional[dict] = None) -> tuple[list[dict], dict]:
    records: list[dict] = []
    stats: dict = {"ok": True, "sysvol_found": False, "history_found": False, "local_found": False}
    try:
        domain = sysvol_domain(sysvol_dir)
    except OSError:
        domain = None
    for source, root in (("sysvol", domain), ("history", history_dir), ("local", local_dir)):
        if root is None:
            continue
        stats[f"{source}_found"] = True
        recs, st = parse_tree(root, source, computer_name=computer_name, evidence_paths=evidence_paths,
                              source_macb_lookup=source_macb_lookup)
        records += recs
        for k, v in st.items():
            stats[f"{source}_{k}"] = v
    stats["records"] = len(records)
    stats["gpp_passwords"] = sum(1 for r in records if r["data"].get("cpassword"))
    return records, stats


def _summarize(count: int, problems: list[str], *outputs) -> None:
    """Completion line on stderr; real problems as WARNING lines."""
    for problem in problems:
        log.warning("%s", problem)
    where = ", ".join(str(o) for o in outputs if o)
    name = Path(sys.argv[0]).name
    print(f"{name}: {count} record{'' if count == 1 else 's'} -> {where}" if count else f"{name}: nothing found -> {where}", file=sys.stderr)


def main() -> None:
    parser = argparse.ArgumentParser(description="Group Policy files: SYSVOL, the Group Policy history cache, local policy.")
    parser.add_argument("--sysvol", type=Path, default=None, help="Windows/SYSVOL (domain controllers)")
    parser.add_argument("--history", type=Path, default=None, help="ProgramData/Microsoft/Group Policy/History")
    parser.add_argument("--local", type=Path, default=None, help="Windows/System32/GroupPolicy")
    parser.add_argument("-o", "--output", type=Path, default=None)
    parser.add_argument("--comp-name", default=None)
    args = parser.parse_args()

    logging.basicConfig(level=logging.WARNING, format="%(levelname)s: %(message)s", stream=sys.stderr)
    dirs = {k: (v if v is not None and v.is_dir() else None) for k, v in (("sysvol", args.sysvol), ("history", args.history), ("local", args.local))}
    records, stats = run(dirs["sysvol"], dirs["history"], dirs["local"], computer_name=args.comp_name)

    out = open(args.output, "w") if args.output else sys.stdout
    try:
        for rec in records:
            out.write(json.dumps(rec) + "\n")
    finally:
        if args.output:
            out.close()

    problems = []
    if dirs["sysvol"] is not None and not stats["sysvol_found"]:
        problems.append(f"no SYSVOL\\domain (or sysvol\\<domain>) under {args.sysvol}")
    for source in ("sysvol", "history", "local"):
        if stats.get(f"{source}_files_failed"):
            problems.append(f"{stats[source + '_files_failed']} {source} files could not be read")
        if stats.get(f"{source}_file_limit_hit"):
            problems.append(f"{source}: stopped after {_MAX_FILES} files")
    _summarize(len(records), problems, args.output or "stdout")


if __name__ == "__main__":
    main()

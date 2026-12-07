#!/usr/bin/env python3
r"""
web_roots_parser.py
=====================
Where a server's web content lives, on whichever drive it is:

  - IIS sites: every virtual directory of every application in
    %windir%\System32\inetsrv\config\applicationHost.config
    (<site><application><virtualDirectory physicalPath=...>).
  - IIS install key: SOFTWARE\Microsoft\InetStp PathWWWRoot, the default
    site's folder, for when applicationHost.config wasn't collected (KAPE's
    IISConfiguration target collects it; !SANS_Triage doesn't).
  - Exchange: SOFTWARE\Microsoft\ExchangeServer\v14|v15\Setup MsiInstallPath
    (as Microsoft CSS-Exchange's Get-ExchangeInstallDirectory.ps1 reads it),
    and its FrontEnd\HttpProxy and ClientAccess web folders.
  - SharePoint: SOFTWARE\Microsoft\Shared Tools\Web Server Extensions\<N>.0
    (as AutoSPInstaller reads it), and TEMPLATE\LAYOUTS under
    <CommonFilesDir>\Microsoft Shared\Web Server Extensions\<N>.

And where each writes its logs (web_log:<source> records):

  - IIS sites: <logFile> in <siteDefaults> and in each <site>, over
    IIS_schema.xml's defaults (directory %SystemDrive%\inetpub\logs\LogFiles,
    W3C, daily, enabled, written to File); a site's logs are in
    <directory>\W3SVC<site id>. <log centralLogFileMode="CentralW3C">: one
    log for every site, in <centralW3CLogFile directory>.
  - HTTP.sys errors: %SystemRoot%\System32\LogFiles\HTTPERR (its default;
    SYSTEM's HTTP\Parameters ErrorLoggingDir isn't read), when IIS is installed.
  - Exchange: <MsiInstallPath>\Logging.

%SystemDrive%, %windir%/%SystemRoot%, %ProgramFiles% and
%CommonProgramFiles% are expanded from SOFTWARE's own values; each root
keeps its path as written beside the expanded one and its drive letter.
"""
from __future__ import annotations

import argparse
import json
import logging
import re
import sys
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

try:
    from Registry import Registry
except ImportError:
    sys.exit("Missing dependency: python-registry. Install with:\n    pip install python-registry --break-system-packages")

log = logging.getLogger("web_roots_parser")
SOURCE_TOOL = "web_roots_parser.py"

_CURRENT_VERSION = r"Microsoft\Windows NT\CurrentVersion"
_WINDOWS_CURRENT_VERSION = r"Microsoft\Windows\CurrentVersion"
_INETSTP = r"Microsoft\InetStp"
_EXCHANGE_SETUP = [r"Microsoft\ExchangeServer\v15\Setup", r"Microsoft\ExchangeServer\v14\Setup"]
_EXCHANGE_WEB = ["FrontEnd\\HttpProxy", "ClientAccess"]
_SHAREPOINT = r"Microsoft\Shared Tools\Web Server Extensions"
_SHAREPOINT_VERSION = re.compile(r"^(\d+)\.0$")
_MAX_CONFIG_BYTES = 64 * 1024 * 1024
_ENV = re.compile(r"%([A-Za-z0-9_()]+)%")
# IIS_schema.xml's system.applicationHost/sites <logFile> and system.applicationHost/log defaults (read on a real image).
_LOG_FILE_DEFAULTS = {"directory": "%SystemDrive%\\inetpub\\logs\\LogFiles", "logFormat": "W3C", "period": "Daily",
                      "enabled": "true", "logTargetW3C": "File", "localTimeRollover": "false"}
_HTTPERR_DIR = "%SystemRoot%\\System32\\LogFiles\\HTTPERR"


def _open_key(registry, key_path: str):
    try:
        return registry.open(key_path)
    except Registry.RegistryKeyNotFoundException:
        return None
    except Exception as exc:  # noqa: BLE001
        log.warning("Unexpected error opening %s: %s: %s", key_path, type(exc).__name__, exc)
        return None


def _value(key, name: str):
    try:
        return key.value(name).value()
    except Exception:  # noqa: BLE001 -- absent or unreadable value
        return None


def _key_time(key) -> Optional[str]:
    try:
        return key.timestamp().strftime("%Y-%m-%dT%H:%M:%SZ")
    except Exception:  # noqa: BLE001
        return None


def _environment(registry) -> dict:
    """The few variables web roots are written with, from SOFTWARE itself."""
    env: dict = {}
    cv = _open_key(registry, _CURRENT_VERSION)
    system_root = _value(cv, "SystemRoot") if cv is not None else None
    if isinstance(system_root, str) and re.match(r"^[A-Za-z]:\\", system_root):
        env["systemroot"] = env["windir"] = system_root.rstrip("\\")
        env["systemdrive"] = system_root[:2].upper()
    wcv = _open_key(registry, _WINDOWS_CURRENT_VERSION)
    for var, name in (("programfiles", "ProgramFilesDir"), ("commonprogramfiles", "CommonFilesDir")):
        v = _value(wcv, name) if wcv is not None else None
        if isinstance(v, str) and v:
            env[var] = v.rstrip("\\")
    return env


def expand(path: Optional[str], env: dict) -> tuple[Optional[str], bool]:
    """(path with known %VARS% expanded, every variable known)."""
    if not isinstance(path, str) or not path:
        return None, False
    complete = True

    def sub(m):
        nonlocal complete
        v = env.get(m.group(1).lower())
        if v is None:
            complete = False
            return m.group(0)
        return v

    return _ENV.sub(sub, path).strip(), complete


def split_drive(path: Optional[str]) -> tuple[Optional[str], Optional[str]]:
    """("E:", "Program Files\\x") for "E:\\Program Files\\x\\"; (None, None) when not a drive path."""
    if not path:
        return None, None
    m = re.match(r"^([A-Za-z]):\\?(.*)$", path.replace("/", "\\"))
    if not m:
        return None, None
    return m.group(1).upper() + ":", m.group(2).strip("\\")


def _root(source: str, name: str, written: Optional[str], env: dict, extra: dict) -> dict:
    path, complete = expand(written, env)
    drive, on_volume = split_drive(path) if complete else (None, None)
    return {"source": source, "name": name, "path_as_written": written, "path": path, "drive": drive,
            "volume_path": on_volume, "system_drive": env.get("systemdrive"), **extra}


def _record(data: dict, computer_name, source_path: str, timestamp: Optional[str], desc: str, prefix: str = "web_root") -> dict:
    return {
        "timestamp": timestamp,
        "timestamp_desc": desc if timestamp else None,
        "kind": "config",
        "artifact_type": f"{prefix}:{data['source']}",
        "computer_name": computer_name,
        "user": None,
        "source_tool": SOURCE_TOOL,
        "source_path": source_path,
        "data": data,
    }


def parse_iis_config(config_path, env: dict, computer_name=None, evidence_paths: Optional[dict] = None,
                     source_macb_lookup: Optional[dict] = None) -> tuple[list[dict], dict]:
    """One record per virtual directory in applicationHost.config, timed by the
    file's modified time (the evidence's own, when a caller passes it)."""
    stats = {"ok": False}
    source_path = (evidence_paths or {}).get(str(config_path), str(config_path))
    try:
        with config_path.open("rb") as fh:
            raw = fh.read(_MAX_CONFIG_BYTES + 1)
        if len(raw) > _MAX_CONFIG_BYTES:
            log.warning("%s is over %d bytes: not read", config_path, _MAX_CONFIG_BYTES)
            return [], stats
        root = ET.fromstring(raw)
    except (OSError, ET.ParseError) as exc:
        log.warning("Could not read %s: %s: %s", config_path, type(exc).__name__, exc)
        return [], stats
    macb = (source_macb_lookup or {}).get(str(config_path))
    modified = getattr(macb, "modified", None)
    if macb is None:
        try:
            modified = datetime.fromtimestamp(config_path.stat().st_mtime, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        except (OSError, ValueError, OverflowError):
            modified = None
    records = []
    for site in root.iter("site"):
        for app in site.findall("application"):
            for vdir in app.findall("virtualDirectory"):
                records.append(_record(_root("iis_site", site.get("name") or "", vdir.get("physicalPath"), env, {
                    "site_id": site.get("id"), "application_path": app.get("path"),
                    "virtual_directory_path": vdir.get("path"), "application_pool": app.get("applicationPool"),
                    "config_path": source_path}), computer_name, source_path, modified, "Content Modification Time"))
    vdirs = len(records)
    defaults = root.find("./system.applicationHost/sites/siteDefaults/logFile")
    base = {**_LOG_FILE_DEFAULTS, **(defaults.attrib if defaults is not None else {})}
    central = root.find("./system.applicationHost/log")
    mode = central.get("centralLogFileMode", "Site") if central is not None else "Site"
    for site in root.iter("site"):
        own = site.find("logFile")
        attrs = {**base, **(own.attrib if own is not None else {})}
        written = attrs["directory"].rstrip("\\") + f"\\W3SVC{site.get('id')}"
        records.append(_record(_root("iis_site", site.get("name") or "", written, env, {
            "site_id": site.get("id"), "directory_as_written": attrs["directory"], "log_format": attrs["logFormat"],
            "period": attrs["period"], "enabled": attrs["enabled"].lower() == "true", "log_target": attrs["logTargetW3C"],
            "local_time_rollover": attrs["localTimeRollover"].lower() == "true", "central_log_file_mode": mode,
            "config_path": source_path}), computer_name, source_path, modified, "Content Modification Time", prefix="web_log"))
    if mode == "CentralW3C":
        c = central.find("centralW3CLogFile")
        attrs = {**_LOG_FILE_DEFAULTS, **(c.attrib if c is not None else {})}
        records.append(_record(_root("iis_central", "IIS central W3C log", attrs["directory"], env, {
            "directory_as_written": attrs["directory"], "period": attrs["period"], "enabled": attrs["enabled"].lower() == "true",
            "central_log_file_mode": mode, "config_path": source_path}),
            computer_name, source_path, modified, "Content Modification Time", prefix="web_log"))
    stats.update(ok=True, virtual_directories=vdirs, log_folders=len(records) - vdirs)
    return records, stats


def parse_software(software_hive, env: Optional[dict] = None, computer_name=None,
                   evidence_paths: Optional[dict] = None) -> tuple[list[dict], dict, dict]:
    """IIS default root, Exchange and SharePoint folders from SOFTWARE; also returns its environment."""
    stats = {"ok": False}
    source_path = (evidence_paths or {}).get(str(software_hive), str(software_hive))
    try:
        registry = Registry.Registry(software_hive.open("rb"))
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not open %s: %s: %s", software_hive, type(exc).__name__, exc)
        return [], stats, env or {}
    env = env or _environment(registry)
    records = []

    def add(source, name, written, key, key_path, extra=None, prefix="web_root"):
        t = _key_time(key)
        records.append(_record(_root(source, name, written, env, {"key_path": key_path, "key_last_write_time": t, **(extra or {})}),
                               computer_name, source_path, t, "Key Last Written", prefix=prefix))

    inetstp = _open_key(registry, _INETSTP)
    if inetstp is not None and _value(inetstp, "PathWWWRoot"):
        add("iis_default", "IIS default web root", _value(inetstp, "PathWWWRoot"), inetstp, _INETSTP,
            {"iis_version": _value(inetstp, "VersionString")})
    if inetstp is not None:
        add("httperr", "HTTP.sys error log", _HTTPERR_DIR, inetstp, _INETSTP, prefix="web_log")
    for key_path in _EXCHANGE_SETUP:
        key = _open_key(registry, key_path)
        install = _value(key, "MsiInstallPath") if key is not None else None
        if isinstance(install, str) and install:
            for sub in _EXCHANGE_WEB:
                add("exchange", f"Exchange {key_path.split(chr(92))[2]} {sub}", install.rstrip("\\") + "\\" + sub, key, key_path,
                    {"install_path": install})
            add("exchange", f"Exchange {key_path.split(chr(92))[2]} logs", install.rstrip("\\") + "\\Logging", key, key_path,
                {"install_path": install}, prefix="web_log")
    sp = _open_key(registry, _SHAREPOINT)
    if sp is not None:
        for sub in sp.subkeys():
            m = _SHAREPOINT_VERSION.match(sub.name())
            if m:
                add("sharepoint", f"SharePoint {m.group(1)} LAYOUTS",
                    f"%CommonProgramFiles%\\Microsoft Shared\\Web Server Extensions\\{m.group(1)}\\TEMPLATE\\LAYOUTS",
                    sub, f"{_SHAREPOINT}\\{sub.name()}", {"version": _value(sub, "Version")})
    stats.update(ok=True, system_drive=env.get("systemdrive"))
    return records, stats, env


def run(software_hive=None, iis_config=None, computer_name: Optional[str] = None,
        evidence_paths: Optional[dict] = None, source_macb_lookup: Optional[dict] = None) -> tuple[list[dict], dict]:
    records: list[dict] = []
    stats: dict = {"ok": False, "software_read": False, "iis_config_read": False}
    env: dict = {}
    if software_hive is not None:
        sw_records, sw_stats, env = parse_software(software_hive, computer_name=computer_name, evidence_paths=evidence_paths)
        records += sw_records
        stats["software_read"] = sw_stats["ok"]
        stats["system_drive"] = sw_stats.get("system_drive")
    if iis_config is not None:
        iis_records, iis_stats = parse_iis_config(iis_config, env, computer_name=computer_name, evidence_paths=evidence_paths,
                                                  source_macb_lookup=source_macb_lookup)
        records += iis_records
        stats["iis_config_read"] = iis_stats["ok"]
    stats["ok"] = stats["software_read"] or stats["iis_config_read"]
    stats["roots"] = sum(1 for r in records if r["artifact_type"].startswith("web_root:"))
    stats["log_folders"] = len(records) - stats["roots"]
    return records, stats


def _summarize(count: int, problems: list[str], *outputs) -> None:
    """Completion line on stderr; real problems as WARNING lines."""
    for problem in problems:
        log.warning("%s", problem)
    where = ", ".join(str(o) for o in outputs if o)
    name = Path(sys.argv[0]).name
    print(f"{name}: {count} record{'' if count == 1 else 's'} -> {where}" if count else f"{name}: nothing found -> {where}", file=sys.stderr)


def main() -> None:
    parser = argparse.ArgumentParser(description="Where IIS sites, Exchange and SharePoint keep their web content and logs, on any drive.")
    parser.add_argument("--software-hive", type=Path, default=None)
    parser.add_argument("--iis-config", type=Path, default=None, help="Windows/System32/inetsrv/config/applicationHost.config")
    parser.add_argument("-o", "--output", type=Path, default=None)
    parser.add_argument("--comp-name", default=None)
    args = parser.parse_args()
    if args.software_hive is None and args.iis_config is None:
        parser.error("give --software-hive and/or --iis-config")

    logging.basicConfig(level=logging.WARNING, format="%(levelname)s: %(message)s", stream=sys.stderr)
    iis_config = args.iis_config if args.iis_config is None or args.iis_config.is_file() else None
    records, stats = run(args.software_hive, iis_config, computer_name=args.comp_name)

    out = open(args.output, "w") if args.output else sys.stdout
    try:
        for rec in records:
            out.write(json.dumps(rec) + "\n")
    finally:
        if args.output:
            out.close()

    problems = []
    if args.software_hive is not None and not stats["software_read"]:
        problems.append(f"SOFTWARE hive could not be parsed: {args.software_hive}")
    if iis_config is not None and not stats["iis_config_read"]:
        problems.append(f"applicationHost.config could not be parsed: {iis_config}")
    _summarize(len(records), problems, args.output or "stdout")
    if not stats["ok"]:
        sys.exit(1)


if __name__ == "__main__":
    main()

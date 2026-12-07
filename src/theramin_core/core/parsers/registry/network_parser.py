#!/usr/bin/env python3
r"""
network_parser.py
====================
Extracts the "network_and_remote_access" registry entries from this
project's bundled registry artifact reference (theramin_core/core/reference/
windows_registry_artifacts_schema_v0.3.json) -- used as a coverage
checklist, not an extraction spec, same discipline as every other
category pass so far. No overlap with any existing parser was found
for this category (sysinfo_parser.py also reads network interfaces
and computer name, but for the unrelated case-identification wizard
subsystem -- same non-issue as every other cross-subsystem overlap
noted elsewhere in this project).

Spans all three hive kinds -- per-user remote-access tool artifacts
(NTUSER.DAT), and machine-wide network configuration split across
SOFTWARE and SYSTEM.

DELIBERATELY RAW FACTS ONLY -- same extraction/interpretation split as
every other parser here. Computer Name & Hostname reports BOTH
ComputerName and Tcpip\\Parameters\\Hostname side by side without
computing a "mismatched" boolean -- the reference's own forensic_value
note wants that comparison, but computing it is a judgment layered on
two raw facts; the reader can compare the two reported values
themselves, same reasoning autostart_parser.py's docstring already
laid out for not computing "shell_is_default."

SCOPE DECISIONS, made independently of the reference:

  - VNC: reported as raw config/value dumps only -- NOT decrypting the
    classic VNC server password value (a real, non-trivial DES-based
    obfuscation scheme, its own verification task on the order of
    BITS/Winsock LSP, not attempted here).
  - PuTTY/WinSCP saved-session passwords: WinSCP encrypts session
    passwords with its own scheme; neither tool's password field is
    decrypted here -- host/user/port only, which is already the
    reference's own stated high-value signal (connection destinations).
  - "RDP / Terminal Server Client History" cites a third key,
    ControlSet001\\Services\\TermService\\Parameters -- that's RDP
    SERVICE configuration on THIS machine, a different concept from
    the client connection history the other two keys under this same
    entry are about (and conceptually adjacent to autostart_parser.py's
    already-built Terminal Services entry, fDenyTSConnections/
    RDP-Tcp\\PortNumber). Not read here -- no confidently-documented
    value-name structure was found for it, and it doesn't belong with
    client-history extraction anyway.
  - "Network Adapter Configuration" bundles 6 keys of wildly different
    vintages. Only Tcpip\\Parameters\\Interfaces (IP config, well
    documented) and NetworkCards (adapter-GUID-to-friendly-name
    mapping, well documented) are read with named fields; NetworkSetup2
    \\Interfaces is read as networksetup2.pl does (alias, description,
    IfType, current/permanent MAC), plus the other Kernel values. The XP-era wireless keys
    WZCSVC\\Parameters\\Interfaces (Static# values: MAC at 0x08, SSID
    length at 0x10, SSID at 0x14, a FILETIME at 0x2B8) and EAPOL\\
    Parameters\\Interfaces (SSID length at 0x10, SSID at 0x14) are read
    as RegRipper's ssid.pl reads them.
  - PortProxy (portproxy.pl): every listen -> connect mapping in the
    v4tov4/v4tov6/v6tov4/v6tov6 tcp tables, one record each.
  - Skype and WorkgroupCrawler: minimal, low-confidence internal
    structure (Skype moved most of its own data out of the registry
    into SQLite files years ago) -- reported via a generic value dump,
    not asserted fields.
"""
from __future__ import annotations

import argparse
import json
import logging
import struct
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional
from urllib.parse import unquote

try:
    from Registry import Registry
except ImportError:
    sys.exit("Missing dependency: python-registry. Install with:\n    pip install python-registry --break-system-packages")

log = logging.getLogger("network_parser")
SOURCE_TOOL = "network_parser.py"

# --- NTUSER.DAT (per-user) ---
_VNC_PATHS = [
    r"Software\ORL\WinVNC3", r"Software\ORL\WinVNC3\Default", r"Software\ORL\WinVNC\Default",
    r"Software\RealVNC\Default", r"Software\RealVNC\WinVNC4",
    r"Software\ORL\VNCviewer\MRU", r"Software\RealVNC\VNCViewer4\MRU", r"Software\ORL\VNCHooks\Application_Prefs",
]
_PUTTY_SESSIONS_PATH = r"Software\SimonTatham\PuTTY\Sessions"
_PUTTY_HOST_KEYS_PATH = r"Software\SimonTatham\PuTTY\SshHostKeys"  # key lookups are case-insensitive
_WINSCP_PATH = r"Software\Martin Prikryl\WinSCP 2"
_WINSCP_SESSIONS_PATH = _WINSCP_PATH + r"\Sessions"
_WINSCP_HOST_KEYS_PATH = _WINSCP_PATH + r"\SshHostKeys"
_WINSCP_CDCACHE_PATH = _WINSCP_PATH + r"\Configuration\CDCache"
_WINSCP_HISTORY_PATHS = [("remote", _WINSCP_PATH + r"\Configuration\History\RemoteTarget"),
                         ("local", _WINSCP_PATH + r"\Configuration\History\LocalTarget")]
_WINSCP_PANEL_PATHS = [("local", _WINSCP_PATH + r"\Configuration\Interface\Commander\LocalPanel"),
                       ("remote", _WINSCP_PATH + r"\Configuration\Interface\Commander\RemotePanel")]
_WORKGROUP_CRAWLER_PATH = r"Software\Microsoft\Windows\CurrentVersion\Explorer\WorkgroupCrawler\Shares"
_RDP_MRU_PATH = r"Software\Microsoft\Terminal Server Client\Default"
_COMPUTER_DESCRIPTIONS_PATH = r"Software\Microsoft\Windows\CurrentVersion\Explorer\ComputerDescriptions"  # NTUSER, compdesc.pl
_RDP_SERVERS_PATH = r"Software\Microsoft\Terminal Server Client\Servers"
_SKYPE_PATH = r"Software\Skype"

# --- SOFTWARE hive ---
_NETWORK_PROFILES_PATH = r"Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles"
_NETWORK_SIGNATURES_MANAGED_PATH = r"Microsoft\Windows NT\CurrentVersion\NetworkList\Signatures\Managed"
_NETWORK_SIGNATURES_UNMANAGED_PATH = r"Microsoft\Windows NT\CurrentVersion\NetworkList\Signatures\Unmanaged"
_NLA_INTRANET_PATH = r"Microsoft\Windows NT\CurrentVersion\NetworkList\Nla\Cache\Intranet"
_NLA_WIRELESS_PATH = r"Microsoft\Windows NT\CurrentVersion\NetworkList\Nla\Wireless"
# NetworkList Profiles NameType, as RegRipper's networklist.pl maps it.
_NAME_TYPES = {0x47: "wireless", 0x06: "wired", 0x17: "broadband (3g)"}
_FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)

# --- SYSTEM hive (under a resolved ControlSet) ---
_TCPIP_INTERFACES_PATH = r"Services\Tcpip\Parameters\Interfaces"
_NETWORK_CARDS_PATH = "Microsoft\\Windows NT\\CurrentVersion\\NetworkCards"  # SOFTWARE hive
_WZCSVC_INTERFACES_PATH = r"Microsoft\WZCSVC\Parameters\Interfaces"  # SOFTWARE hive
_EAPOL_INTERFACES_PATH = r"Microsoft\EAPOL\Parameters\Interfaces"  # SOFTWARE hive
_COMPUTER_NAME_PATH = r"Control\ComputerName\ComputerName"
_TCPIP_PARAMETERS_PATH = r"Services\Tcpip\Parameters"
_PERSISTENT_ROUTES_PATH = r"Services\Tcpip\Parameters\PersistentRoutes"
_SMB_SHARES_PATH = r"Services\LanmanServer\Shares"
_PORTPROXY_PATH = r"Services\PortProxy"
_NETWORK_SETUP2_PATH = r"Control\NetworkSetup2\Interfaces"
_NET_CLASS_PATH = r"Control\Class\{4D36E972-E325-11CE-BFC1-08002bE10318}"
_WGA_PATH = r"Microsoft\Windows Genuine Advantage"
# IANA ifType-MIB names for the IfType values seen here (RegRipper's
# networksetup2.pl labels 6 "wired", 71 "wireless", 23 "broadband (3g)").
_IANA_IF_TYPES = {6: "ethernetCsmacd", 23: "ppp", 24: "softwareLoopback", 53: "propVirtual",
                  71: "ieee80211", 131: "tunnel", 243: "wwanPP", 244: "wwanPP2"}
_PORTPROXY_TABLES = ["v4tov4", "v4tov6", "v6tov4", "v6tov6"]


def _open_hive(hive_path: Path) -> Optional[Registry.Registry]:
    try:
        fh = hive_path.open("rb")
        return Registry.Registry(fh)
    except Exception as exc:  # noqa: BLE001 -- a missing/corrupted hive means "skip
        # this data source," not a crash, matching every other parser here.
        log.warning("Could not open %s: %s: %s", hive_path, type(exc).__name__, exc)
        return None


def _open_key(registry, key_path: str):
    try:
        return registry.open(key_path)
    except Registry.RegistryKeyNotFoundException:
        return None
    except Exception as exc:  # noqa: BLE001
        log.warning("Unexpected error opening %s: %s: %s", key_path, type(exc).__name__, exc)
        return None


def _json_safe_data(data):
    """Recursively converts any raw bytes/bytearray found anywhere inside
    a record's `data` payload (dict values, list items, nested dicts) into
    a hex string, so json.dumps() never chokes on a REG_BINARY value that
    slipped through a generic dump. Applied once, at _record()'s single
    choke point, rather than at every individual .value() call site --
    several of THOSE sites (e.g. TrustRecords' 24-byte structure decode,
    MountedDevices' UTF-16LE device-path decode) genuinely need the raw
    bytes themselves first and do their own explicit .hex() conversion
    for what they emit, so sanitizing earlier would break them; sanitizing
    here catches everything else without disturbing that."""
    if isinstance(data, (bytes, bytearray)):
        return data.hex()
    if isinstance(data, dict):
        return {k: _json_safe_data(v) for k, v in data.items()}
    if isinstance(data, list):
        return [_json_safe_data(v) for v in data]
    if isinstance(data, tuple):
        return [_json_safe_data(v) for v in data]
    return data


def _dump_key_values(key) -> list[dict]:
    """Generic 'every value under this key, verbatim' dump -- duplicated
    in every parser here (no cross-parser utils module)."""
    out: list[dict] = []
    try:
        values = list(key.values())
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not enumerate values under %s: %s", key.path(), exc)
        return out
    for v in values:
        try:
            out.append({"name": v.name(), "value": v.value(), "value_type": v.value_type_str()})
        except Exception as exc:  # noqa: BLE001 -- one malformed value
            # shouldn't lose every other value under the same key.
            log.warning("Could not read a value under %s: %s", key.path(), exc)
    return out


def _get_current_control_set(registry) -> Optional[int]:
    """Same Select\\Current -> ControlSet00N resolution duplicated in
    every SYSTEM-hive parser here."""
    try:
        select = registry.open("Select")
        return select.value("Current").value()
    except (Registry.RegistryKeyNotFoundException, Registry.RegistryValueNotFoundException) as exc:
        log.warning("Could not read Select\\Current: %s", exc)
        return None


def _safe_timestamp(key) -> Optional[str]:
    """Key LastWriteTime -- same convention as services_parser.py/
    execution_artifacts_parser.py/user_activity_parser.py: no more
    specific per-value timestamp exists for most of these artifacts, so
    the key's own LastWrite is the closest real timestamp available."""
    try:
        return key.timestamp().strftime("%Y-%m-%dT%H:%M:%SZ")
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not read timestamp for %s: %s", key.path(), exc)
        return None


# Records of something that happened (a connection, a visit, a host key
# accepted); everything else here is configuration (see
# docs/REFERENCE.md, "A record's shape").
_EVENT_TYPES = {
    "network:profile", "network:rdp_client_mru", "network:rdp_client_server",
    "network:putty_ssh_host_key", "network:winscp_ssh_host_key", "network:winscp_history",
    "network:winscp_last_path", "network:winscp_cdcache", "network:workgroup_crawler_share",
}


def _record(artifact_type: str, computer_name, user, source_path: str, data: dict, timestamp=None,
            timestamp_desc: Optional[str] = "Key Last Written") -> dict:
    """Every timestamp passed here is the key's last write unless a
    timestamp_desc says otherwise."""
    return {
        "timestamp": timestamp,
        "timestamp_desc": timestamp_desc if timestamp else None,
        "kind": "event" if artifact_type in _EVENT_TYPES else "config",
        "artifact_type": artifact_type,
        "computer_name": computer_name,
        "user": user,
        "source_tool": SOURCE_TOOL,
        "source_path": source_path,
        "data": _json_safe_data(data),
    }


def _named_values(key, names: list[str]) -> dict:
    data: dict = {}
    for name in names:
        try:
            value = key.value(name).value()
        except (Registry.RegistryValueNotFoundException, Registry.RegistryKeyNotFoundException):
            value = None
        if isinstance(value, list):  # REG_MULTI_SZ: drop the empty terminator strings
            value = [v for v in value if v != ""]
        data[name] = value
    return data


def _systemtime_local(raw) -> Optional[str]:
    """NetworkList DateCreated/DateLastConnected: a 16-byte SYSTEMTIME in
    local time (RegRipper networklist.pl parseDate128), so no "Z"."""
    if not isinstance(raw, (bytes, bytearray)) or len(raw) != 16:
        return None
    yr, mon, _dow, dom, hr, minute, sec, _ms = struct.unpack("<8H", raw)
    return f"{yr:04d}-{mon:02d}-{dom:02d}T{hr:02d}:{minute:02d}:{sec:02d}"


def _filetime_to_iso(raw) -> Optional[str]:
    if not isinstance(raw, (bytes, bytearray)) or len(raw) < 8:
        return None
    value = struct.unpack("<Q", raw[:8])[0]
    if not value:
        return None
    try:
        return (_FILETIME_EPOCH + timedelta(microseconds=value / 10)).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, ValueError):
        return None


def _mac(raw) -> Optional[str]:
    if not isinstance(raw, (bytes, bytearray)) or len(raw) < 6:
        return None
    return "-".join(f"{b:02X}" for b in raw[:6])


def _subkeys(key, what: str) -> list:
    try:
        return list(key.subkeys())
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not enumerate %s: %s", what, exc)
        return []


def _dump_subkey_tree(key, prefix: str = "") -> dict:
    """Shallow recursive dump: this key's own values, plus one level of
    subkeys (each with ITS own values) -- used only for the small,
    low-confidence keys (VNC, Skype) where reporting the whole local
    shape verbatim is safer than asserting which specific fields
    matter."""
    result: dict = {"values": _dump_key_values(key), "subkeys": {}}
    try:
        subkeys = list(key.subkeys())
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not enumerate subkeys under %s%s: %s", prefix, key.path(), exc)
        return result
    for sub in subkeys:
        try:
            name = sub.name()
        except Exception as exc:  # noqa: BLE001
            log.warning("Could not read a subkey name: %s", exc)
            continue
        result["subkeys"][name] = _dump_key_values(sub)
    return result


# ---------------------------------------------------------------------------
# NTUSER.DAT (per-user)
# ---------------------------------------------------------------------------

def _parse_vnc(registry, computer_name, user, source_path: str) -> list[dict]:
    records: list[dict] = []
    for key_path in _VNC_PATHS:
        key = _open_key(registry, key_path)
        if key is None:
            continue
        dump = _dump_subkey_tree(key)
        if not dump["values"] and not dump["subkeys"]:
            continue
        timestamp = _safe_timestamp(key)
        records.append(_record("network:vnc_config", computer_name, user, source_path, {"key_path": key_path, "key_last_write_time": timestamp, **dump}, timestamp=timestamp))
    return records


def _parse_putty(registry, computer_name, user, source_path: str) -> list[dict]:
    records: list[dict] = []
    sessions_key = _open_key(registry, _PUTTY_SESSIONS_PATH)
    if sessions_key is not None:
        try:
            session_subkeys = list(sessions_key.subkeys())
        except Exception as exc:  # noqa: BLE001
            log.warning("Could not enumerate PuTTY sessions: %s", exc)
            session_subkeys = []
        for sub in session_subkeys:
            try:
                session_name = sub.name()
            except Exception as exc:  # noqa: BLE001
                log.warning("Could not read a PuTTY session subkey: %s", exc)
                continue
            data = _named_values(sub, ["HostName", "PortNumber", "UserName"])
            timestamp = _safe_timestamp(sub)
            records.append(_record(
                "network:putty_session", computer_name, user, source_path,
                {"key_path": f"{_PUTTY_SESSIONS_PATH}\\{session_name}", "session_name": session_name, "key_last_write_time": timestamp, **data},
                timestamp=timestamp,
            ))

    key = _open_key(registry, _PUTTY_HOST_KEYS_PATH)
    if key is not None:
        timestamp = _safe_timestamp(key)
        for v in _dump_key_values(key):
            records.append(_record(
                "network:putty_ssh_host_key", computer_name, user, source_path,
                {"key_path": _PUTTY_HOST_KEYS_PATH, "key_entry": v["name"], "fingerprint": v["value"], "key_last_write_time": timestamp},
                timestamp=timestamp,
            ))
    return records


def _parse_winscp(registry, computer_name, user, source_path: str) -> list[dict]:
    records: list[dict] = []
    sessions_key = _open_key(registry, _WINSCP_SESSIONS_PATH)
    if sessions_key is not None:
        try:
            session_subkeys = list(sessions_key.subkeys())
        except Exception as exc:  # noqa: BLE001
            log.warning("Could not enumerate WinSCP sessions: %s", exc)
            session_subkeys = []
        for sub in session_subkeys:
            try:
                session_name = sub.name()
            except Exception as exc:  # noqa: BLE001
                log.warning("Could not read a WinSCP session subkey: %s", exc)
                continue
            data = _named_values(sub, ["HostName", "PortNumber", "UserName"])
            timestamp = _safe_timestamp(sub)
            records.append(_record(
                "network:winscp_session", computer_name, user, source_path,
                {"key_path": f"{_WINSCP_SESSIONS_PATH}\\{session_name}", "session_name": session_name, "key_last_write_time": timestamp, **data},
                timestamp=timestamp,
            ))

    host_keys = _open_key(registry, _WINSCP_HOST_KEYS_PATH)
    if host_keys is not None:
        timestamp = _safe_timestamp(host_keys)
        for v in _dump_key_values(host_keys):
            records.append(_record(
                "network:winscp_ssh_host_key", computer_name, user, source_path,
                {"key_path": _WINSCP_HOST_KEYS_PATH, "key_entry": v["name"], "fingerprint": v["value"], "key_last_write_time": timestamp},
                timestamp=timestamp,
            ))

    # Configuration\CDCache, History and Commander panel paths, as read by
    # RegRipper's winscp.pl; history/panel strings are URI-encoded.
    cdcache = _open_key(registry, _WINSCP_CDCACHE_PATH)
    if cdcache is not None:
        timestamp = _safe_timestamp(cdcache)
        for v in _dump_key_values(cdcache):
            records.append(_record(
                "network:winscp_cdcache", computer_name, user, source_path,
                {"key_path": _WINSCP_CDCACHE_PATH, "value_name": v["name"], "data": v["value"],
                 "key_last_write_time": timestamp},
                timestamp=timestamp,
            ))
    for target, key_path in _WINSCP_HISTORY_PATHS:
        key = _open_key(registry, key_path)
        if key is None:
            continue
        timestamp = _safe_timestamp(key)
        for v in _dump_key_values(key):
            raw = v["value"]
            records.append(_record(
                "network:winscp_history", computer_name, user, source_path,
                {"key_path": key_path, "target": target, "value_name": v["name"], "raw": raw,
                 "decoded": unquote(raw) if isinstance(raw, str) else None, "key_last_write_time": timestamp},
                timestamp=timestamp,
            ))
    for panel, key_path in _WINSCP_PANEL_PATHS:
        key = _open_key(registry, key_path)
        if key is None:
            continue
        raw = _named_values(key, ["LastPath"])["LastPath"]
        if raw is None:
            continue
        timestamp = _safe_timestamp(key)
        records.append(_record(
            "network:winscp_last_path", computer_name, user, source_path,
            {"key_path": key_path, "panel": panel, "raw": raw, "decoded": unquote(raw) if isinstance(raw, str) else None,
             "key_last_write_time": timestamp},
            timestamp=timestamp,
        ))
    return records


def _parse_rdp_client_history(registry, computer_name, user, source_path: str) -> list[dict]:
    records: list[dict] = []
    mru_key = _open_key(registry, _RDP_MRU_PATH)
    if mru_key is not None:
        timestamp = _safe_timestamp(mru_key)
        for v in _dump_key_values(mru_key):
            if v["name"] == "MRUList":
                continue
            records.append(_record(
                "network:rdp_client_mru", computer_name, user, source_path,
                {"key_path": _RDP_MRU_PATH, "entry_name": v["name"], "server": v["value"],
                 "key_last_write_time": timestamp},
                timestamp=timestamp,
            ))

    servers_key = _open_key(registry, _RDP_SERVERS_PATH)
    if servers_key is not None:
        try:
            server_subkeys = list(servers_key.subkeys())
        except Exception as exc:  # noqa: BLE001
            log.warning("Could not enumerate RDP Servers subkeys: %s", exc)
            server_subkeys = []
        for sub in server_subkeys:
            try:
                hostname = sub.name()
            except Exception as exc:  # noqa: BLE001
                log.warning("Could not read an RDP Servers subkey: %s", exc)
                continue
            data = _named_values(sub, ["UsernameHint"])
            timestamp = _safe_timestamp(sub)
            records.append(_record(
                "network:rdp_client_server", computer_name, user, source_path,
                {"key_path": f"{_RDP_SERVERS_PATH}\\{hostname}", "hostname": hostname,
                 "key_last_write_time": timestamp, **data},
                timestamp=timestamp,
            ))
    return records


def _parse_skype(registry, computer_name, user, source_path: str) -> list[dict]:
    key = _open_key(registry, _SKYPE_PATH)
    if key is None:
        return []
    dump = _dump_subkey_tree(key)
    if not dump["values"] and not dump["subkeys"]:
        return []
    timestamp = _safe_timestamp(key)
    dump = {"key_path": _SKYPE_PATH, **dump, "key_last_write_time": timestamp}
    return [_record("network:skype_config", computer_name, user, source_path, dump, timestamp=timestamp)]


def _parse_workgroup_crawler(registry, computer_name, user, source_path: str) -> list[dict]:
    r"""HKCU WorkgroupCrawler\Shares: one subkey per share, with Filename
    and a DateLastVisited FILETIME (RegRipper wc_shares.pl)."""
    key = _open_key(registry, _WORKGROUP_CRAWLER_PATH)
    if key is None:
        return []
    records: list[dict] = []
    for sub in _subkeys(key, "WorkgroupCrawler\\Shares"):
        data = _named_values(sub, ["Filename", "DateLastVisited"])
        data["DateLastVisited"] = _filetime_to_iso(data["DateLastVisited"])
        timestamp = _safe_timestamp(sub)
        records.append(_record(
            "network:workgroup_crawler_share", computer_name, user, source_path,
            {"key_path": f"{_WORKGROUP_CRAWLER_PATH}\\{sub.name()}", "share": sub.name(),
             "key_last_write_time": timestamp, **data},
            timestamp=data["DateLastVisited"] or timestamp,
            timestamp_desc="Last Visited" if data["DateLastVisited"] else "Key Last Written",
        ))
    return records


def run_ntuser(
    ntuser_hive_path: Path, computer_name: Optional[str] = None, user: Optional[str] = None,
    evidence_paths: Optional[dict] = None,
) -> tuple[list[dict], dict]:
    """Parses the per-user (NTUSER.DAT) artifacts in this category. Never raises."""
    stats: dict = {"ok": False}
    registry = _open_hive(ntuser_hive_path)
    if registry is None:
        return [], stats

    source_path = (evidence_paths or {}).get(str(ntuser_hive_path), str(ntuser_hive_path))
    records: list[dict] = []
    records += _parse_vnc(registry, computer_name, user, source_path)
    records += _parse_putty(registry, computer_name, user, source_path)
    records += _parse_winscp(registry, computer_name, user, source_path)
    records += _parse_rdp_client_history(registry, computer_name, user, source_path)
    records += _parse_skype(registry, computer_name, user, source_path)
    records += _parse_workgroup_crawler(registry, computer_name, user, source_path)
    records += _parse_computer_descriptions(registry, computer_name, user, source_path)

    stats = {"ok": True, "total_records": len(records)}
    for r in records:
        key = r["artifact_type"].split(":", 1)[-1] + "_records"
        stats[key] = stats.get(key, 0) + 1
    return records, stats


# ---------------------------------------------------------------------------
# SOFTWARE hive
# ---------------------------------------------------------------------------

def _parse_network_profiles(registry, computer_name, source_path: str) -> list[dict]:
    records: list[dict] = []
    gateway_by_profile: dict = {}
    for key_path in (_NETWORK_SIGNATURES_MANAGED_PATH, _NETWORK_SIGNATURES_UNMANAGED_PATH):
        sig_key = _open_key(registry, key_path)
        for sub in _subkeys(sig_key, key_path) if sig_key is not None else []:
            vals = _named_values(sub, ["ProfileGuid", "DefaultGatewayMac"])
            if vals["ProfileGuid"]:
                gateway_by_profile[vals["ProfileGuid"].upper()] = _mac(vals["DefaultGatewayMac"])
    profiles_key = _open_key(registry, _NETWORK_PROFILES_PATH)
    if profiles_key is not None:
        try:
            profile_subkeys = list(profiles_key.subkeys())
        except Exception as exc:  # noqa: BLE001
            log.warning("Could not enumerate NetworkList Profiles: %s", exc)
            profile_subkeys = []
        for sub in profile_subkeys:
            try:
                profile_guid = sub.name()
            except Exception as exc:  # noqa: BLE001
                log.warning("Could not read a network profile subkey: %s", exc)
                continue
            data = _named_values(sub, ["ProfileName", "Description", "Managed", "DateCreated", "DateLastConnected", "NameType", "Category"])
            data["DateCreated"] = _systemtime_local(data["DateCreated"])
            data["DateLastConnected"] = _systemtime_local(data["DateLastConnected"])
            data["type"] = _NAME_TYPES.get(data["NameType"], data["NameType"])
            data["DefaultGatewayMac"] = gateway_by_profile.get(profile_guid.upper())
            timestamp = _safe_timestamp(sub)
            records.append(_record(
                "network:profile", computer_name, None, source_path,
                {"key_path": f"{_NETWORK_PROFILES_PATH}\\{profile_guid}", "profile_guid": profile_guid,
                 "key_last_write_time": timestamp, **data},
                timestamp=timestamp,
            ))

    for label, key_path in [("managed", _NETWORK_SIGNATURES_MANAGED_PATH), ("unmanaged", _NETWORK_SIGNATURES_UNMANAGED_PATH)]:
        sig_key = _open_key(registry, key_path)
        if sig_key is None:
            continue
        try:
            sig_subkeys = list(sig_key.subkeys())
        except Exception as exc:  # noqa: BLE001
            log.warning("Could not enumerate NetworkList Signatures\\%s: %s", label, exc)
            continue
        for sub in sig_subkeys:
            try:
                signature_guid = sub.name()
            except Exception as exc:  # noqa: BLE001
                log.warning("Could not read a network signature subkey: %s", exc)
                continue
            data = _named_values(sub, ["ProfileGuid", "FirstNetwork", "Description", "DnsSuffix", "DefaultGatewayMac"])
            data["DefaultGatewayMac"] = _mac(data["DefaultGatewayMac"])
            timestamp = _safe_timestamp(sub)
            records.append(_record(
                "network:signature", computer_name, None, source_path,
                {"key_path": f"{key_path}\\{signature_guid}", "signature_guid": signature_guid,
                 "managed": label == "managed", "key_last_write_time": timestamp, **data},
                timestamp=timestamp,
            ))
    return records


def _parse_nla(registry, computer_name, source_path: str) -> list[dict]:
    r"""Nla\Cache\Intranet subkey names (domains/IPs) and Nla\Wireless
    SSIDs, stored hex-encoded in each subkey's default value (RegRipper
    networklist.pl)."""
    records: list[dict] = []
    key = _open_key(registry, _NLA_INTRANET_PATH)
    for sub in _subkeys(key, "Nla\\Cache\\Intranet") if key is not None else []:
        timestamp = _safe_timestamp(sub)
        records.append(_record(
            "network:nla_intranet", computer_name, None, source_path,
            {"key_path": f"{_NLA_INTRANET_PATH}\\{sub.name()}", "name": sub.name(), "key_last_write_time": timestamp},
            timestamp=timestamp,
        ))
    key = _open_key(registry, _NLA_WIRELESS_PATH)
    for sub in _subkeys(key, "Nla\\Wireless") if key is not None else []:
        raw = _named_values(sub, ["(default)"])["(default)"]
        ssid = None
        if isinstance(raw, str):
            try:
                ssid = bytes.fromhex(raw).decode("utf-8", errors="replace")
            except ValueError:
                ssid = None
        timestamp = _safe_timestamp(sub)
        records.append(_record(
            "network:nla_wireless", computer_name, None, source_path,
            {"key_path": f"{_NLA_WIRELESS_PATH}\\{sub.name()}", "subkey": sub.name(), "raw": raw, "ssid": ssid, "key_last_write_time": timestamp}, timestamp=timestamp,
        ))
    return records


def _parse_wga_mac(registry, computer_name, source_path: str) -> list[dict]:
    """RegRipper macaddr.pl, SOFTWARE side: the Windows Genuine Advantage MAC value."""
    key = _open_key(registry, _WGA_PATH)
    if key is None:
        return []
    data = _named_values(key, ["MAC"])
    if data["MAC"] is None:
        return []
    timestamp = _safe_timestamp(key)
    return [_record("network:wga_mac_addresses", computer_name, None, source_path, {
        "key_path": _WGA_PATH, "mac": data["MAC"], "key_last_write_time": timestamp,
    }, timestamp=timestamp)]


def parse_software(
    software_hive_path: Path, computer_name: Optional[str] = None, evidence_paths: Optional[dict] = None,
) -> tuple[list[dict], dict]:
    """Parses the SOFTWARE-hive artifacts in this category. Never raises."""
    stats: dict = {"ok": False}
    registry = _open_hive(software_hive_path)
    if registry is None:
        return [], stats

    source_path = (evidence_paths or {}).get(str(software_hive_path), str(software_hive_path))
    records: list[dict] = []
    records += _parse_network_profiles(registry, computer_name, source_path)
    records += _parse_nla(registry, computer_name, source_path)
    records += _parse_network_cards(registry, computer_name, source_path)
    records += _parse_legacy_wireless(registry, computer_name, source_path)
    records += _parse_wga_mac(registry, computer_name, source_path)

    stats = {"ok": True, "total_records": len(records)}
    for r in records:
        key = r["artifact_type"].split(":", 1)[-1] + "_records"
        stats[key] = stats.get(key, 0) + 1
    return records, stats


# ---------------------------------------------------------------------------
# SYSTEM hive
# ---------------------------------------------------------------------------

_TCPIP_FIELDS = [
    "IPAddress", "SubnetMask", "DefaultGateway", "EnableDHCP", "DhcpIPAddress", "DhcpSubnetMask",
    "DhcpServer", "DhcpDefaultGateway", "NameServer", "DhcpNameServer", "Domain", "DhcpDomain",
    "DhcpNetworkHint", "LeaseObtainedTime", "LeaseTerminatesTime",
]


def _nibble_ssid(text) -> Optional[str]:
    """DhcpNetworkHint and per-network subkey names hold an SSID as hex with
    nibbles reversed; RegRipper nic2.pl decodes it as pack("h*", reverse $x)."""
    if not isinstance(text, str) or not text or len(text) % 2:
        return None
    rev = text[::-1]
    try:
        raw = bytes(int(rev[i + 1] + rev[i], 16) for i in range(0, len(rev), 2))
    except ValueError:
        return None
    return raw.decode("utf-8", errors="replace")


def _unix_time(value) -> Optional[str]:
    if not isinstance(value, int) or value <= 0:
        return None
    try:
        return datetime.fromtimestamp(value, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return None


def _parse_tcpip_interfaces(registry, cs: str, computer_name, source_path: str) -> list[dict]:
    key = _open_key(registry, f"{cs}\\{_TCPIP_INTERFACES_PATH}")
    if key is None:
        return []
    try:
        subkeys = list(key.subkeys())
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not enumerate Tcpip Interfaces: %s", exc)
        return []

    records: list[dict] = []
    for sub in subkeys:
        try:
            interface_guid = sub.name()
        except Exception as exc:  # noqa: BLE001
            log.warning("Could not read a Tcpip interface subkey: %s", exc)
            continue
        # Each interface GUID can have subkeys of its own (one per network
        # the interface joined); RegRipper's ips.pl and nic2.pl read both.
        for child, parent in [(sub, None)] + [(c, interface_guid) for c in _subkeys(sub, interface_guid)]:
            data = _named_values(child, _TCPIP_FIELDS)
            values = _dump_key_values(child)
            if not values:
                continue
            # Lease times are Unix epoch seconds (RegRipper nic2.pl: T1, T2, *Time).
            for v in values:
                if v["name"] in ("T1", "T2") or v["name"].endswith("Time"):
                    data[v["name"]] = _unix_time(v["value"])
            data["dhcp_network_hint_ssid"] = _nibble_ssid(data["DhcpNetworkHint"])
            if parent:
                data["subkey_ssid"] = _nibble_ssid(child.name())
            timestamp = _safe_timestamp(child)
            records.append(_record(
                "network:tcpip_interface", computer_name, None, source_path,
                {"key_path": f"{cs}\\{_TCPIP_INTERFACES_PATH}\\{interface_guid}" + (f"\\{child.name()}" if parent else ""),
                 "interface_guid": parent or interface_guid, "subkey": child.name() if parent else None,
                 "key_last_write_time": timestamp, **data, "values": values},
                timestamp=timestamp,
            ))
    return records


def _parse_network_cards(registry, computer_name, source_path: str) -> list[dict]:
    key = _open_key(registry, _NETWORK_CARDS_PATH)
    if key is None:
        return []
    try:
        subkeys = list(key.subkeys())
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not enumerate NetworkCards: %s", exc)
        return []

    records: list[dict] = []
    for sub in subkeys:
        try:
            index = sub.name()
        except Exception as exc:  # noqa: BLE001
            log.warning("Could not read a NetworkCards subkey: %s", exc)
            continue
        data = _named_values(sub, ["Description", "ServiceName"])
        if not any(v is not None for v in data.values()):
            continue
        timestamp = _safe_timestamp(sub)
        records.append(_record("network:network_card", computer_name, None, source_path, {"key_path": f"{_NETWORK_CARDS_PATH}\\{index}", "index": index, "key_last_write_time": timestamp, **data},
                               timestamp=timestamp))
    return records


def _parse_computer_descriptions(registry, computer_name, user, source_path: str) -> list[dict]:
    """Descriptions of remote computers seen in Explorer, one record per
    computer, timed by the key's last write (compdesc.pl)."""
    key = _open_key(registry, _COMPUTER_DESCRIPTIONS_PATH)
    if key is None:
        return []
    key_time = _safe_timestamp(key)
    return [_record("network:computer_description", computer_name, user, source_path, {
        "key_path": _COMPUTER_DESCRIPTIONS_PATH, "computer": v.name(), "description": v.value(),
        "key_last_write_time": key_time,
    }, timestamp=key_time) for v in key.values()]


def _nic_descriptions(registry) -> dict:
    """NetworkCards ServiceName (the adapter GUID) -> Description."""
    key = _open_key(registry, _NETWORK_CARDS_PATH)
    out: dict = {}
    for sub in (key.subkeys() if key is not None else []):
        data = _named_values(sub, ["Description", "ServiceName"])
        if data["ServiceName"]:
            out[data["ServiceName"]] = data["Description"]
    return out


def _ssid_at_0x10(data: bytes) -> Optional[str]:
    """Length (DWORD) at 0x10, SSID bytes at 0x14 (RegRipper ssid.pl)."""
    if len(data) < 0x14:
        return None
    length = struct.unpack_from("<I", data, 0x10)[0]
    return data[0x14:0x14 + length].decode("latin-1")


def _parse_legacy_wireless(registry, computer_name, source_path: str) -> list[dict]:
    records: list[dict] = []
    nics = None
    for artifact_type, key_path in (("network:wzc_ssid", _WZCSVC_INTERFACES_PATH),
                                    ("network:eapol_ssid", _EAPOL_INTERFACES_PATH)):
        key = _open_key(registry, key_path)
        if key is None:
            continue
        if nics is None:
            nics = _nic_descriptions(registry)
        for interface in key.subkeys():
            key_time = _safe_timestamp(interface)
            for v in interface.values():
                name, data = v.name(), v.value()
                if not isinstance(data, (bytes, bytearray)):
                    continue
                if artifact_type == "network:wzc_ssid" and not name.startswith("Static#"):
                    continue
                entry = {"key_path": f"{key_path}\\{interface.name()}", "interface": interface.name(),
                         "nic": nics.get(interface.name()), "value_name": name,
                         "ssid": _ssid_at_0x10(bytes(data)), "key_last_write_time": key_time}
                if artifact_type == "network:wzc_ssid":
                    entry["mac"] = "-".join(f"{b:02X}" for b in data[0x08:0x0E]) if len(data) >= 0x0E else None
                    entry["filetime_0x2b8"] = _filetime_to_iso(bytes(data[0x2B8:0x2C0])) if len(data) >= 0x2C0 else None
                records.append(_record(artifact_type, computer_name, None, source_path, entry, timestamp=key_time))
    return records


def _parse_computer_name(registry, cs: str, computer_name, source_path: str) -> list[dict]:
    cn_key = _open_key(registry, f"{cs}\\{_COMPUTER_NAME_PATH}")
    tcpip_key = _open_key(registry, f"{cs}\\{_TCPIP_PARAMETERS_PATH}")
    if cn_key is None and tcpip_key is None:
        return []

    data: dict = {}
    if cn_key is not None:
        data.update(_named_values(cn_key, ["ComputerName"]))
    if tcpip_key is not None:
        data.update(_named_values(tcpip_key, ["Hostname", "NV Hostname", "Domain"]))
    if not any(v is not None for v in data.values()):
        return []
    # ComputerName is the primary field this record is named for -- use its
    # own key's LastWrite when present, falling back to Tcpip\Parameters'.
    timestamp = _safe_timestamp(cn_key) if cn_key is not None else _safe_timestamp(tcpip_key)
    data["key_path"] = f"{cs}\\{_COMPUTER_NAME_PATH if cn_key is not None else _TCPIP_PARAMETERS_PATH}"
    data["key_last_write_time"] = timestamp
    return [_record("network:computer_name", computer_name, None, source_path, data, timestamp=timestamp)]


def _parse_persistent_routes(registry, cs: str, computer_name, source_path: str) -> list[dict]:
    # Each route is a value NAME "destination,netmask,gateway,metric" under
    # the PersistentRoutes key (RegRipper routes.pl).
    key = _open_key(registry, f"{cs}\\{_PERSISTENT_ROUTES_PATH}")
    if key is None:
        return []
    timestamp = _safe_timestamp(key)
    records: list[dict] = []
    for entry in (v["name"] for v in _dump_key_values(key)):
        # Documented comma-separated format: destination,netmask,gateway,metric.
        parts = entry.split(",")
        records.append(_record(
            "network:persistent_route", computer_name, None, source_path,
            {
                "key_path": f"{cs}\\{_PERSISTENT_ROUTES_PATH}",
                "raw": entry,
                "destination": parts[0] if len(parts) > 0 else None,
                "netmask": parts[1] if len(parts) > 1 else None,
                "gateway": parts[2] if len(parts) > 2 else None,
                "metric": parts[3] if len(parts) > 3 else None,
                "key_last_write_time": timestamp,
            },
            timestamp=timestamp,
        ))
    return records


def _parse_smb_shares(registry, cs: str, computer_name, source_path: str) -> list[dict]:
    key = _open_key(registry, f"{cs}\\{_SMB_SHARES_PATH}")
    if key is None:
        return []
    timestamp = _safe_timestamp(key)
    records: list[dict] = []
    for v in _dump_key_values(key):
        # Each value's data is a REG_MULTI_SZ of "Key=Value" lines
        # (Path=, Type=, Remark=, Permissions=, ...) -- split generically
        # rather than asserting which lines are always present.
        raw = v["value"]
        fields: dict = {}
        if isinstance(raw, list):
            for line in raw:
                if "=" in line:
                    k, _, val = line.partition("=")
                    fields[k] = val
        records.append(_record(
            "network:smb_share", computer_name, None, source_path,
            {"key_path": f"{cs}\\{_SMB_SHARES_PATH}", "share_name": v["name"], "fields": fields, "raw": raw,
             "key_last_write_time": timestamp},
            timestamp=timestamp,
        ))
    return records


def _parse_portproxy(registry, cs: str, computer_name, source_path: str) -> list[dict]:
    # portproxy.pl reads ControlSet001\Services\PortProxy\v4tov4\tcp: each
    # value name is "listen address/port", its data "connect address/port".
    # netsh interface portproxy writes the other three tables beside it.
    records: list[dict] = []
    for table in _PORTPROXY_TABLES:
        key_path = f"{cs}\\{_PORTPROXY_PATH}\\{table}\\tcp"
        key = _open_key(registry, key_path)
        if key is None:
            continue
        timestamp = _safe_timestamp(key)
        for v in _dump_key_values(key):
            listen, connect = str(v["name"]), str(v["value"])
            records.append(_record("network:port_proxy", computer_name, None, source_path, {
                "key_path": key_path, "table": table, "protocol": "tcp",
                "listen": listen, "connect": connect,
                "listen_address": listen.rpartition("/")[0] or None, "listen_port": listen.rpartition("/")[2],
                "connect_address": connect.rpartition("/")[0] or None, "connect_port": connect.rpartition("/")[2],
                "key_last_write_time": timestamp,
            }, timestamp=timestamp))
    return records


def _parse_network_setup2(registry, cs: str, computer_name, source_path: str) -> list[dict]:
    """RegRipper networksetup2.pl: NetworkSetup2\\Interfaces\\{GUID}\\Kernel."""
    key_path = f"{cs}\\{_NETWORK_SETUP2_PATH}"
    key = _open_key(registry, key_path)
    if key is None:
        return []
    records: list[dict] = []
    for interface in _subkeys(key, key_path):
        try:
            kernel = interface.subkey("Kernel")
        except Exception:  # noqa: BLE001 -- no Kernel subkey: nothing networksetup2.pl reads
            continue
        values = {v["name"]: v["value"] for v in _dump_key_values(kernel)}
        if_type = values.get("IfType")
        timestamp = _safe_timestamp(kernel)
        records.append(_record("network:interface_setup", computer_name, None, source_path, {
            "key_path": f"{key_path}\\{interface.name()}\\Kernel",
            "interface_guid": interface.name(),
            "if_alias": values.get("IfAlias"),
            "if_description": values.get("IfDescr"),
            "if_type": if_type,
            "if_type_name": _IANA_IF_TYPES.get(if_type),
            "current_address": _mac(values.get("CurrentAddress")),
            "permanent_address": _mac(values.get("PermanentAddress")),
            "values": values,
            "key_last_write_time": timestamp,
        }, timestamp=timestamp))
    return records


def _parse_network_address_overrides(registry, cs: str, computer_name, source_path: str) -> list[dict]:
    """RegRipper macaddr.pl, SYSTEM side: a NetworkAddress value under a
    network adapter's Class subkey replaces the adapter's MAC."""
    key_path = f"{cs}\\{_NET_CLASS_PATH}"
    key = _open_key(registry, key_path)
    if key is None:
        return []
    records: list[dict] = []
    for adapter in _subkeys(key, key_path):
        data = _named_values(adapter, ["NetworkAddress", "DriverDesc", "NetCfgInstanceId"])
        if data["NetworkAddress"] is None:
            continue
        timestamp = _safe_timestamp(adapter)
        records.append(_record("network:mac_address_override", computer_name, None, source_path, {
            "key_path": f"{key_path}\\{adapter.name()}", "network_address": data["NetworkAddress"],
            "driver_description": data["DriverDesc"], "adapter_guid": data["NetCfgInstanceId"],
            "key_last_write_time": timestamp,
        }, timestamp=timestamp))
    return records


def parse_system(
    system_hive_path: Path, computer_name: Optional[str] = None, evidence_paths: Optional[dict] = None,
) -> tuple[list[dict], dict]:
    """Parses the SYSTEM-hive artifacts in this category. Never raises."""
    stats: dict = {"ok": False}
    registry = _open_hive(system_hive_path)
    if registry is None:
        return [], stats

    source_path = (evidence_paths or {}).get(str(system_hive_path), str(system_hive_path))
    records: list[dict] = []
    control_set = _get_current_control_set(registry)
    if control_set is not None:
        cs = f"ControlSet00{control_set}"
        records += _parse_tcpip_interfaces(registry, cs, computer_name, source_path)
        records += _parse_computer_name(registry, cs, computer_name, source_path)
        records += _parse_persistent_routes(registry, cs, computer_name, source_path)
        records += _parse_smb_shares(registry, cs, computer_name, source_path)
        records += _parse_portproxy(registry, cs, computer_name, source_path)
        records += _parse_network_setup2(registry, cs, computer_name, source_path)
        records += _parse_network_address_overrides(registry, cs, computer_name, source_path)

    if not records:
        return [], stats

    stats = {"ok": True, "total_records": len(records), "control_set": control_set}
    for r in records:
        key = r["artifact_type"].split(":", 1)[-1] + "_records"
        stats[key] = stats.get(key, 0) + 1
    return records, stats


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def run(
    software_hive_path: Optional[Path],
    system_hive_path: Optional[Path],
    user_profiles: Optional[dict] = None,
    computer_name: Optional[str] = None,
    evidence_paths: Optional[dict] = None,
) -> tuple[list[dict], dict]:
    """
    Entry point matching this project's other parsers' run() signature,
    but -- like autostart_parser.py -- takes the
    whole user_profiles dict since the per-user artifacts need running
    once per user, not once per file.
    """
    all_records: list[dict] = []
    total_stats: dict = {"ok": False, "users_checked": 0}

    if software_hive_path is not None:
        records, stats = parse_software(software_hive_path, computer_name=computer_name, evidence_paths=evidence_paths)
        all_records.extend(records)
        if stats["ok"]:
            total_stats["ok"] = True
            for k, v in stats.items():
                if k != "ok":
                    total_stats[k] = total_stats.get(k, 0) + v

    if system_hive_path is not None:
        records, stats = parse_system(system_hive_path, computer_name=computer_name, evidence_paths=evidence_paths)
        all_records.extend(records)
        if stats["ok"]:
            total_stats["ok"] = True
            for k, v in stats.items():
                if k != "ok":
                    total_stats[k] = total_stats.get(k, 0) + v

    for user_name, paths in (user_profiles or {}).items():
        ntuser = paths.get("ntuser_hive")
        if ntuser is None:
            continue
        records, stats = run_ntuser(ntuser, computer_name=computer_name, user=user_name, evidence_paths=evidence_paths)
        all_records.extend(records)
        if stats["ok"]:
            total_stats["ok"] = True
            total_stats["users_checked"] += 1
            for k, v in stats.items():
                if k != "ok":
                    total_stats[k] = total_stats.get(k, 0) + v

    return all_records, total_stats


def _summarize(count: int, problems: list[str], *outputs) -> None:
    """Completion line on stderr; real problems as WARNING lines."""
    for problem in problems:
        log.warning("%s", problem)
    where = ", ".join(str(o) for o in outputs if o)
    name = Path(sys.argv[0]).name
    print(f"{name}: {count} record{'' if count == 1 else 's'} -> {where}" if count else f"{name}: nothing found -> {where}", file=sys.stderr)


def main() -> None:
    parser = argparse.ArgumentParser(description="Extract network/remote-access registry entries (VNC, PuTTY, WinSCP, RDP history, network profiles, ...).")
    parser.add_argument("--software-hive", type=Path, default=None)
    parser.add_argument("--system-hive", type=Path, default=None)
    parser.add_argument("--ntuser-hive", type=Path, default=None)
    parser.add_argument("--user", default=None)
    parser.add_argument("--users-dir", type=Path, default=None,
                        help="Users folder: reads <user>/NTUSER.DAT for every profile")
    parser.add_argument("-o", "--output", type=Path, default=None)
    parser.add_argument("--comp-name", default=None)
    args = parser.parse_args()

    logging.basicConfig(level=logging.WARNING, format="%(levelname)s: %(message)s", stream=sys.stderr)

    all_records = []
    problems = []
    if args.software_hive:
        records, stats = parse_software(args.software_hive, computer_name=args.comp_name)
        all_records.extend(records)
        if not stats["ok"]:
            problems.append(f"SOFTWARE hive could not be parsed: {args.software_hive}")
    if args.system_hive:
        records, stats = parse_system(args.system_hive, computer_name=args.comp_name)
        all_records.extend(records)
        if not stats["ok"]:
            problems.append(f"SYSTEM hive could not be parsed: {args.system_hive}")
    ntuser_hives = []
    if args.ntuser_hive:
        ntuser_hives.append((args.ntuser_hive, args.user))
    if args.users_dir:
        for profile in sorted(p for p in args.users_dir.iterdir() if p.is_dir() and not p.is_symlink()):
            hive = next((f for f in profile.iterdir() if f.name.lower() == "ntuser.dat" and f.is_file()), None)
            if hive is not None:
                ntuser_hives.append((hive, profile.name))
    for hive, user in ntuser_hives:
        records, stats = run_ntuser(hive, computer_name=args.comp_name, user=user)
        all_records.extend(records)
        if not stats["ok"]:
            problems.append(f"NTUSER.DAT could not be parsed: {hive}")

    out = open(args.output, "w") if args.output else sys.stdout
    try:
        for rec in all_records:
            out.write(json.dumps(rec) + "\n")
    finally:
        if args.output:
            out.close()

    _summarize(len(all_records), problems, args.output or "stdout")


if __name__ == "__main__":
    main()

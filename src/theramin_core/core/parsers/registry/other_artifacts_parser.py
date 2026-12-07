#!/usr/bin/env python3
r"""
other_artifacts_parser.py
============================
Extracts the "other" registry entries from this project's bundled
registry artifact reference (theramin_core/core/reference/windows_registry_
artifacts_schema_v0.3.json) -- a genuine grab-bag category ("Registry
artifacts that span multiple categories or serve specialized
investigative purposes," per the reference's own description). Also
absorbs the "system_information" category, which turned out to
contribute zero new work -- see below.

SCOPE DECISIONS:

"system_information" (11 entries: Environment, BackupRestore,
Memory Management/PrefetchParameters, SafeBoot, Select\Current,
Power, shutdown timestamp, Setup, TimeZoneInformation, CodePage,
Watchdog\Display) is 100% already covered -- every single key path in
that category is an exact match for one already read by
system_config_parser.py. Nothing new to build; not a separate module.

Of "other"'s 19 entries, 6 are NOT built here:
  - WDigest Credential Caching (SYSTEM hive) -- already covered by
    security_policy_parser.py's _parse_wdigest (added during the
    malware_indicators pass).
  - Startup-Approved Application Gating -- already covered by
    autostart_parser.py's StartupApproved\\Run/Run32/StartupFolder
    handling.
  - Microsoft Edge (Legacy) Browsing Activity (AppContainer TypedURLs)
    -- already covered by user_activity_parser.py
    (_EDGE_LEGACY_TYPED_URLS_PATH and friends).
  - Google Toolbar / Chrome Browsing Artifacts -- Google Toolbar was
    discontinued in 2011; this is defunct-software noise, same
    "genuinely obsolete" reasoning already used repeatedly in
    third_party_parser.py (AIM, Yahoo Messenger, RealPlayer 6, etc).
  - Hive-Wide Forensic Scan Utilities -- not a registry artifact at
    all. Its own "keys" field is a set of placeholders ("(Entire
    Hive)", "All keys (all hives)", "root", "(YARA rule scan --
    entire hive)") describing a scanning TECHNIQUE (RegRipper's ripxp,
    ad-hoc YARA sweeps), not a specific key. Same reasoning that
    excluded "WSL Process Execution & LOLBIN Abuse" from
    cloud_parser.py.
  - "Policies -- User-Level CurrentVersion" -- a schema imprecision.
    Its title says "Policies" but its cited key is literally
    Software\\Microsoft\\Windows\\CurrentVersion with no "Policies"
    segment at all -- that key is the parent of Run/RunOnce/Explorer/
    Uninstall/etc, already comprehensively covered piece-by-piece by
    half a dozen other parsers in this project. Reading it here
    verbatim would mean re-dumping everything those parsers already
    extract, so it's skipped rather than guessed at.

The rest are extracted below. As with every other category
pass: named-value reads only where the exact structure is well-
documented (Command Processor's single "AutoRun" value, Disable-MRU's
named policy values), a generic verbatim dump everywhere confidence is
lower. Two specifically deserve a note:
  - Scheduled Task Registry Cache (TaskCache): left to
    scheduled_tasks_parser.py, which resolves each task's Tree path and
    decodes DynamicInfo (it matches RegRipper's tasks.pl on 862 real tasks).
  - Explorer ShellBags -- Icon Positions (ItemPos): full ShellBags
    parsing (cross-referencing BagMRU's per-folder GUID trail against
    Bags' per-GUID position/state data to reconstruct folder access
    history) is its own well-known, research-heavy forensic artifact
    class -- out of scope here by the same "needs its own scoping
    pass" reasoning as WSL artifacts. What's read here is only a raw
    verbatim dump of the ItemPos-bearing keys themselves, no BagMRU
    cross-reference and no attempt to decode the binary position blob.

Two entries needed a real-world correction to their schema-stated hive:
  - Command Processor AutoRun: schema lists hive as SOFTWARE only, but
    the real, well-documented behavior (a single "AutoRun" REG_SZ read
    at the start of every cmd.exe session -- a plain command-injection
    persistence vector) checks BOTH HKLM\\SOFTWARE\\Microsoft\\Command
    Processor and HKCU\\Software\\Microsoft\\Command Processor, with
    HKCU taking precedence if both are set. Both are read here.
  - Printer Configuration & History: schema lists hive as SYSTEM only
    for the whole entry, but "Printers\\Settings\\Wizard\\ConnectMRU"
    (the MRU of network printers a user has connected to) is a
    per-user artifact that lives under NTUSER.DAT, not SYSTEM -- read
    accordingly here rather than left broken by the schema's hive tag.

DELIBERATELY RAW FACTS ONLY -- same extraction/interpretation split as
every other parser here.
"""
from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path
from typing import Optional

try:
    from Registry import Registry
except ImportError:
    sys.exit("Missing dependency: python-registry. Install with:\n    pip install python-registry --break-system-packages")

log = logging.getLogger("other_artifacts_parser")
SOURCE_TOOL = "other_artifacts_parser.py"

# --- SOFTWARE: generic verbatim dump ---
_SOFTWARE_GENERIC_TARGETS = [
    ("other:recyclebin_bitbucket_config", r"Microsoft\Windows\CurrentVersion\Explorer\BitBucket"),
    ("other:printer_ports", r"Microsoft\Windows NT\CurrentVersion\PrinterPorts"),
]

# Structured reads, following RegRipper's gpohist.pl, printdemon.pl,
# volinfocache.pl, allowedenum.pl and nation.pl.
_GPO_HISTORY_PATH = r"Microsoft\Windows\CurrentVersion\Group Policy\History"
_NTUSER_GPO_HISTORY_PATH = r"Software\Microsoft\Windows\CurrentVersion\Group Policy\History"
_GPO_LINK = {0: "No Link Information", 1: "Linked to a local machine", 2: "Linked to a site",
             3: "Linked to a Domain", 4: "Linked to an OU"}
_PORTS_PATH = r"Microsoft\Windows NT\CurrentVersion\Ports"
_PRINTERS_PATH = r"Microsoft\Windows NT\CurrentVersion\Print\Printers"
_PRINTER_VALUES = (("Port", "port"), ("Printer Driver", "printer_driver"), ("Share Name", "share_name"),
                   ("Location", "location"), ("Description", "description"))
_VOLINFOCACHE_PATH = r"Microsoft\Windows Search\VolumeInfoCache"
_DRIVE_TYPES = {0: "Undetermined", 1: "Root_not_exist", 2: "Removable", 3: "Fixed", 4: "Remote",
                5: "CDROM", 6: "RAMDISK"}
_ALLOWED_ENUM_SOFTWARE_PATH = r"Microsoft\Windows\CurrentVersion\Explorer\AllowedEnumeration"
_ALLOWED_ENUM_NTUSER_PATH = r"Software\Microsoft\Windows\CurrentVersion\Explorer\AllowedEnumeration"
_GEO_PATH = r"Control Panel\International\Geo"

# GeoID -> location, extracted programmatically from RegRipper's nation.pl,
# which takes it from Microsoft's "Table of Geographical Locations".
_GEO_NATIONS = {
    2: 'Antigua and Barbuda', 3: 'Afghanistan', 4: 'Algeria', 5: 'Azerbaijan', 6: 'Albania',
    7: 'Armenia', 8: 'Andorra', 9: 'Angola', 10: 'American Samoa', 11: 'Argentina',
    12: 'Australia', 14: 'Austria', 17: 'Bahrain', 18: 'Barbados', 19: 'Botswana',
    20: 'Bermuda', 21: 'Belgium', 22: 'Bahamas The', 23: 'Bangladesh', 24: 'Belize',
    25: 'Bosnia and Herzegovina', 26: 'Bolivia', 27: 'Myanmar', 28: 'Benin', 29: 'Belarus',
    30: 'Solomon Islands', 32: 'Brazil', 34: 'Bhutan', 35: 'Bulgaria', 37: 'Brunei',
    38: 'Burundi', 39: 'Canada', 40: 'Cambodia', 41: 'Chad', 42: 'Sri Lanka', 43: 'Congo',
    44: 'Congo (DRC)', 45: 'China', 46: 'Chile', 49: 'Cameroon', 50: 'Comoros', 51: 'Colombia',
    54: 'Costa Rica', 55: 'Central African Republic', 56: 'Cuba', 57: 'Cabo Verde',
    59: 'Cyprus', 61: 'Denmark', 62: 'Djibouti', 63: 'Dominica', 65: 'Dominican Republic',
    66: 'Ecuador', 67: 'Egypt', 68: 'Ireland', 69: 'Equatorial Guinea', 70: 'Estonia',
    71: 'Eritrea', 72: 'El Salvador', 73: 'Ethiopia', 75: 'Czech Republic', 77: 'Finland',
    78: 'Fiji', 80: 'Micronesia', 81: 'Faroe Islands', 84: 'France', 86: 'Gambia', 87: 'Gabon',
    88: 'Georgia', 89: 'Ghana', 90: 'Gibraltar', 91: 'Grenada', 93: 'Greenland', 94: 'Germany',
    98: 'Greece', 99: 'Guatemala', 100: 'Guinea', 101: 'Guyana', 103: 'Haiti',
    104: 'Hong Kong', 106: 'Honduras', 108: 'Croatia', 109: 'Hungary', 110: 'Iceland',
    111: 'Indonesia', 113: 'India', 114: 'British Indian Ocean Territory', 116: 'Iran',
    117: 'Israel', 118: 'Italy', 119: 'Côte dIvoire', 121: 'Iraq', 122: 'Japan',
    124: 'Jamaica', 125: 'Jan Mayen', 126: 'Jordan', 127: 'Johnston Atoll', 129: 'Kenya',
    130: 'Kyrgyzstan', 131: 'North Korea', 133: 'Kiribati', 134: 'Korea', 136: 'Kuwait',
    137: 'Kazakhstan', 138: 'Laos', 139: 'Lebanon', 140: 'Latvia', 141: 'Lithuania',
    142: 'Liberia', 143: 'Slovakia', 145: 'Liechtenstein', 146: 'Lesotho', 147: 'Luxembourg',
    148: 'Libya', 149: 'Madagascar', 151: 'Macao', 152: 'Moldova', 154: 'Mongolia',
    156: 'Malawi', 157: 'Mali', 158: 'Monaco', 159: 'Morocco', 160: 'Mauritius',
    162: 'Mauritania', 163: 'Malta', 164: 'Oman', 165: 'Maldives', 166: 'Mexico',
    167: 'Malaysia', 168: 'Mozambique', 173: 'Niger', 174: 'Vanuatu', 175: 'Nigeria',
    176: 'Netherlands', 177: 'Norway', 178: 'Nepal', 180: 'Nauru', 181: 'Suriname',
    182: 'Nicaragua', 183: 'New Zealand', 184: 'Palestinian Authority', 185: 'Paraguay',
    187: 'Peru', 190: 'Pakistan', 191: 'Poland', 192: 'Panama', 193: 'Portugal',
    194: 'Papua New Guinea', 195: 'Palau', 196: 'Guinea-Bissau', 197: 'Qatar', 198: 'Réunion',
    199: 'Marshall Islands', 200: 'Romania', 201: 'Philippines', 202: 'Puerto Rico',
    203: 'Russia', 204: 'Rwanda', 205: 'Saudi Arabia', 206: 'Saint Pierre and Miquelon',
    207: 'Saint Kitts and Nevis', 208: 'Seychelles', 209: 'South Africa', 210: 'Senegal',
    212: 'Slovenia', 213: 'Sierra Leone', 214: 'San Marino', 215: 'Singapore', 216: 'Somalia',
    217: 'Spain', 218: 'Saint Lucia', 219: 'Sudan', 220: 'Svalbard', 221: 'Sweden',
    222: 'Syria', 223: 'Switzerland', 224: 'United Arab Emirates', 225: 'Trinidad and Tobago',
    227: 'Thailand', 228: 'Tajikistan', 231: 'Tonga', 232: 'Togo',
    233: 'São Tomé and Príncipe', 234: 'Tunisia', 235: 'Turkey', 236: 'Tuvalu', 237: 'Taiwan',
    238: 'Turkmenistan', 239: 'Tanzania', 240: 'Uganda', 241: 'Ukraine', 242: 'United Kingdom',
    244: 'United States', 245: 'Burkina Faso', 246: 'Uruguay', 247: 'Uzbekistan',
    248: 'Saint Vincent and the Grenadines', 249: 'Venezuela', 251: 'Vietnam',
    252: 'U.S. Virgin Islands', 253: 'Vatican City', 254: 'Namibia', 258: 'Wake Island',
    259: 'Samoa', 260: 'Swaziland', 261: 'Yemen', 263: 'Zambia', 264: 'Zimbabwe',
    269: 'Serbia and Montenegro (Former)', 270: 'Montenegro', 271: 'Serbia', 273: 'Curaçao',
    276: 'South Sudan', 300: 'Anguilla', 301: 'Antarctica', 302: 'Aruba',
    303: 'Ascension Island', 304: 'Ashmore and Cartier Islands', 305: 'Baker sland',
    306: 'Bouvet Island', 307: 'Cayman Islands', 308: 'Channel Islands',
    309: 'Christmas Island', 310: 'Clipperton Island', 311: 'Cocos (Keeling) Islands',
    312: 'Cook Islands', 313: 'Coral Sea Islands', 314: 'Diego Garcia',
    315: 'Falkland Islands', 317: 'French Guiana', 318: 'French Polynesia',
    319: 'French Southern Territories', 321: 'Guadeloupe', 322: 'Guam', 323: 'Guantanamo Bay',
    324: 'Guernsey', 325: 'Heard Island and Mcdonald Islands', 326: 'Howland Island',
    327: 'Jarvis Island', 328: 'Jersey', 329: 'Kingman Reef', 330: 'Martinique',
    331: 'Mayotte', 332: 'Montserrat', 333: 'Netherlands Antilles (Former)',
    334: 'New Caledonia', 335: 'Niue', 336: 'Norfolk Island', 337: 'Northern Mariana Islands',
    338: 'Palmyra Atoll', 339: 'Pitcairn Islands', 340: 'Rota Island', 341: 'Saipan',
    342: 'South Georgia and the South Sandwich Islands',
    343: 'St Helena Ascension and Tristan da Cunha', 346: 'Tinian Island', 347: 'Tokelau',
    348: 'Tristan da Cunha', 349: 'Turks and Caicos Islands', 351: 'British Virgin Islands',
    352: 'Wallis and Futuna', 742: 'Africa', 2129: 'Asia', 10541: 'Europe',
    15126: 'Isle of Man', 19618: 'Macedonia', 20900: 'Melanesia', 21206: 'Micronesia',
    21242: 'Midway Islands', 23581: 'Northern America', 26286: 'Polynesia',
    27082: 'Central America', 27114: 'Oceania', 30967: 'Sint Maarten', 31396: 'South America',
    31706: 'Saint Martin', 39070: 'World', 42483: 'Western Africa', 42484: 'Middle Africa',
    42487: 'Northern Africa', 47590: 'Central Asia', 47599: 'South-Eastern Asia',
    47600: 'Eastern Asia', 47603: 'Eastern Africa', 47609: 'Eastern Europe',
    47610: 'Southern Europe', 47611: 'Middle East', 47614: 'Southern Asia',
    7299303: 'Timor-Leste', 9914689: 'Kosovo', 10026358: 'Americas', 10028789: 'Åland Islands',
    10039880: 'Caribbean', 10039882: 'Northern Europe', 10039883: 'Southern Africa',
    10210824: 'Western Europe', 10210825: 'Australia and New Zealand',
    161832015: 'Saint Barthélemy', 161832256: 'U.S. Minor Outlying Islands',
    161832257: 'Latin America and the Caribbean',
    161832258: 'Bonaire Saint Eustatius and Saba',
}


_DISABLE_MRU_PATHS = [
    r"Microsoft\Windows\CurrentVersion\Explorer\Advanced",
    r"Microsoft\Windows\CurrentVersion\Policies\Comdlg32",
    r"Microsoft\Windows\CurrentVersion\Policies\Explorer",
]

# RegRipper thispcpolicy.pl (which looks up 7 fixed GUIDs, two of them the
# same; every folder with the value is read here) and systemindex.pl.
_FOLDER_DESCRIPTIONS_PATHS = [
    r"Microsoft\Windows\CurrentVersion\Explorer\FolderDescriptions",
    r"Wow6432Node\Microsoft\Windows\CurrentVersion\Explorer\FolderDescriptions",
]
_SEARCH_INDEX_PATHS_PATH = r"Microsoft\Windows Search\Gather\Windows\SystemIndex\Sites\LocalHost\Paths"

_COMMAND_PROCESSOR_HKLM_PATH = r"Microsoft\Command Processor"
_COMMAND_PROCESSOR_HKCU_PATH = r"Software\Microsoft\Command Processor"


# --- NTUSER.DAT: generic verbatim dump ---
_NTUSER_GENERIC_TARGETS = [
    ("other:file_history_config", r"Software\Microsoft\Windows\CurrentVersion\FileHistory"),
    ("other:shellbags_itempos_bags1_desktop", r"Software\Microsoft\Windows\Shell\Bags\1\Desktop"),
    ("other:shellbags_itempos_shellnoroam_bags", r"Software\Microsoft\Windows\ShellNoRoam\Bags"),
    ("other:user_location_service_client", r"Software\Microsoft\User Location Service\Client"),
    ("other:control_panel_desktop", r"Control Panel\Desktop"),
    ("other:control_panel_dont_load", r"Control Panel\don't load"),
    ("other:printer_connect_mru", r"Printers\Settings\Wizard\ConnectMRU"),
]

_VSS_DIAG_SYSTEMRESTORE_PATH = r"Services\VSS\Diag\SystemRestore"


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


def _safe_name(key) -> Optional[str]:
    try:
        return key.name()
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not read a registry key's name: %s", exc)
        return None


def _safe_subkeys(key) -> list:
    try:
        return list(key.subkeys())
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not enumerate subkeys under %s: %s", key.path(), exc)
        return []


def _safe_timestamp(key) -> Optional[str]:
    """Key LastWriteTime -- same convention as services_parser.py/
    execution_artifacts_parser.py/user_activity_parser.py: no per-value
    timestamp exists for a raw config dump, so the key's own LastWrite
    is the closest real timestamp available."""
    try:
        return key.timestamp().strftime("%Y-%m-%dT%H:%M:%SZ")
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not read timestamp for %s: %s", key.path(), exc)
        return None


def _record(artifact_type: str, computer_name, user, source_path: str, data: dict, timestamp=None) -> dict:
    """Every record here is configuration, timed by its key's last write
    (docs/REFERENCE.md, "A record's shape")."""
    timestamp = timestamp or data.get("key_last_write_time")
    return {
        "timestamp": timestamp,
        "timestamp_desc": "Key Last Written" if timestamp else None,
        "kind": "config",
        "artifact_type": artifact_type,
        "computer_name": computer_name,
        "user": user,
        "source_tool": SOURCE_TOOL,
        "source_path": source_path,
        "data": _json_safe_data(data),
    }


def _generic_dump_record(registry, key_path: str, artifact_type: str, user, computer_name, source_path: str) -> list[dict]:
    key = _open_key(registry, key_path)
    if key is None:
        return []
    values = _dump_key_values(key)
    subkey_names = [n for n in (_safe_name(s) for s in _safe_subkeys(key)) if n is not None]
    if not values and not subkey_names:
        return []
    timestamp = _safe_timestamp(key)
    data = {"key_path": key_path, "values": values, "subkey_names": subkey_names, "key_last_write_time": timestamp}
    return [_record(artifact_type, computer_name, user, source_path, data, timestamp=timestamp)]


def _named_values(key, names: list[str]) -> dict:
    data: dict = {}
    for name in names:
        try:
            data[name] = key.value(name).value()
        except (Registry.RegistryValueNotFoundException, Registry.RegistryKeyNotFoundException):
            data[name] = None
        except Exception as exc:  # noqa: BLE001 -- a damaged value list (testdc01's GPO history)
            log.warning("Could not read value %s under %s: %s", name, _safe_name(key), exc)
            data[name] = None
    return data


def _get_current_control_set(registry) -> Optional[int]:
    """Same Select\\Current -> ControlSet00N resolution duplicated in
    every SYSTEM-hive parser here."""
    try:
        select = registry.open("Select")
        return select.value("Current").value()
    except (Registry.RegistryKeyNotFoundException, Registry.RegistryValueNotFoundException) as exc:
        log.warning("Could not read Select\\Current: %s", exc)
        return None


def _parse_disable_mru(registry, computer_name, source_path: str) -> list[dict]:
    records: list[dict] = []
    for path in _DISABLE_MRU_PATHS:
        records += _generic_dump_record(registry, path, "other:disable_mru_history_policy", None, computer_name, source_path)
    return records


def _parse_this_pc_policy(registry, computer_name, source_path: str) -> list[dict]:
    records: list[dict] = []
    for root in _FOLDER_DESCRIPTIONS_PATHS:
        key = _open_key(registry, root)
        if key is None:
            continue
        for folder in _safe_subkeys(key):
            try:
                bag = folder.subkey("PropertyBag")
            except Exception:  # noqa: BLE001
                continue
            policy = _named_values(bag, ["ThisPCPolicy"])["ThisPCPolicy"]
            if policy is None:
                continue
            timestamp = _safe_timestamp(bag)
            records.append(_record("other:this_pc_policy", computer_name, None, source_path, {
                "key_path": f"{root}\\{folder.name()}\\PropertyBag", "folder_id": folder.name(),
                "folder_name": _named_values(folder, ["Name"])["Name"], "this_pc_policy": policy,
                "key_last_write_time": timestamp,
            }, timestamp=timestamp))
    return records


def _parse_search_index_paths(registry, computer_name, source_path: str) -> list[dict]:
    key = _open_key(registry, _SEARCH_INDEX_PATHS_PATH)
    if key is None:
        return []
    records: list[dict] = []
    for sub in _safe_subkeys(key):
        timestamp = _safe_timestamp(sub)
        records.append(_record("other:search_index_path", computer_name, None, source_path, {
            "key_path": f"{_SEARCH_INDEX_PATHS_PATH}\\{sub.name()}", "entry": sub.name(),
            "path": _named_values(sub, ["Path"])["Path"], "values": _dump_key_values(sub),
            "key_last_write_time": timestamp,
        }, timestamp=timestamp))
    return records


def _parse_command_processor_autorun_hklm(registry, computer_name, source_path: str) -> list[dict]:
    key = _open_key(registry, _COMMAND_PROCESSOR_HKLM_PATH)
    if key is None:
        return []
    autorun = _named_values(key, ["AutoRun"])
    if autorun["AutoRun"] is None:
        return []
    timestamp = _safe_timestamp(key)
    data = {"key_path": _COMMAND_PROCESSOR_HKLM_PATH, "scope": "HKLM", "key_last_write_time": timestamp, **autorun}
    return [_record("other:command_processor_autorun", computer_name, None, source_path, data, timestamp=timestamp)]


def _int(value) -> Optional[int]:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _parse_gpo_history(registry, key_path: str, user, computer_name, source_path: str) -> list[dict]:
    """History\\{CSE GUID}\\<n>: one record per applied GPO (gpohist.pl)."""
    key = _open_key(registry, key_path)
    if key is None:
        return []
    records = []
    for cse in _safe_subkeys(key):
        for gpo in _safe_subkeys(cse):
            named = _named_values(gpo, ["DisplayName", "FileSysPath", "Link", "GPOLink", "GPOName", "DSPath", "Version"])
            link = _int(named["GPOLink"])
            records.append(_record("other:group_policy_history", computer_name, user, source_path, {
                "key_path": f"{key_path}\\{_safe_name(cse)}\\{_safe_name(gpo)}",
                "extension_guid": _safe_name(cse), "index": _safe_name(gpo),
                "display_name": named["DisplayName"], "file_sys_path": named["FileSysPath"],
                "link": named["Link"], "gpo_link": named["GPOLink"], "gpo_link_type": _GPO_LINK.get(link),
                "gpo_name": named["GPOName"], "ds_path": named["DSPath"], "version": named["Version"],
                "key_last_write_time": _safe_timestamp(gpo),
            }))
    return records


def _parse_ports(registry, computer_name, source_path: str) -> list[dict]:
    key = _open_key(registry, _PORTS_PATH)
    if key is None:
        return []
    ports = [{"port": v["name"], "setting": v["value"]} for v in _dump_key_values(key)]
    return [_record("other:ports", computer_name, None, source_path, {
        "key_path": _PORTS_PATH, "ports": ports, "key_last_write_time": _safe_timestamp(key),
    })]


def _parse_printers(registry, computer_name, source_path: str) -> list[dict]:
    key = _open_key(registry, _PRINTERS_PATH)
    if key is None:
        return []
    records = []
    for printer in _safe_subkeys(key):
        named = _named_values(printer, [name for name, _ in _PRINTER_VALUES])
        data = {"key_path": f"{_PRINTERS_PATH}\\{_safe_name(printer)}", "printer": _safe_name(printer)}
        data.update({field: named[name] for name, field in _PRINTER_VALUES})
        data["key_last_write_time"] = _safe_timestamp(printer)
        records.append(_record("other:printer", computer_name, None, source_path, data))
    return records


def _parse_volume_info_cache(registry, computer_name, source_path: str) -> list[dict]:
    key = _open_key(registry, _VOLINFOCACHE_PATH)
    if key is None:
        return []
    records = []
    for volume in _safe_subkeys(key):
        named = _named_values(volume, ["DriveType", "VolumeLabel"])
        drive_type = _int(named["DriveType"])
        records.append(_record("other:search_volume_info_cache", computer_name, None, source_path, {
            "key_path": f"{_VOLINFOCACHE_PATH}\\{_safe_name(volume)}", "volume": _safe_name(volume),
            "drive_type": named["DriveType"], "drive_type_name": _DRIVE_TYPES.get(drive_type),
            "volume_label": named["VolumeLabel"], "key_last_write_time": _safe_timestamp(volume),
        }))
    return records


def _parse_allowed_enumeration(registry, key_path: str, user, computer_name, source_path: str) -> list[dict]:
    key = _open_key(registry, key_path)
    if key is None:
        return []
    return [_record("other:allowed_drive_enumeration", computer_name, user, source_path, {
        "key_path": key_path, "values": _dump_key_values(key), "key_last_write_time": _safe_timestamp(key),
    })]


def _parse_geo(registry, user, computer_name, source_path: str) -> list[dict]:
    key = _open_key(registry, _GEO_PATH)
    if key is None:
        return []
    named = _named_values(key, ["Nation", "Name"])
    nation = _int(named["Nation"])
    return [_record("other:geo_location", computer_name, user, source_path, {
        "key_path": _GEO_PATH, "nation": named["Nation"], "location": _GEO_NATIONS.get(nation),
        "name": named["Name"], "key_last_write_time": _safe_timestamp(key),
    })]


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
    for artifact_type, key_path in _SOFTWARE_GENERIC_TARGETS:
        records += _generic_dump_record(registry, key_path, artifact_type, None, computer_name, source_path)
    records += _parse_gpo_history(registry, _GPO_HISTORY_PATH, None, computer_name, source_path)
    records += _parse_ports(registry, computer_name, source_path)
    records += _parse_printers(registry, computer_name, source_path)
    records += _parse_volume_info_cache(registry, computer_name, source_path)
    records += _parse_allowed_enumeration(registry, _ALLOWED_ENUM_SOFTWARE_PATH, None, computer_name, source_path)
    records += _parse_disable_mru(registry, computer_name, source_path)
    records += _parse_command_processor_autorun_hklm(registry, computer_name, source_path)
    records += _parse_this_pc_policy(registry, computer_name, source_path)
    records += _parse_search_index_paths(registry, computer_name, source_path)

    stats = {"ok": True, "total_records": len(records)}
    for r in records:
        key = r["artifact_type"].split(":", 1)[-1] + "_records"
        stats[key] = stats.get(key, 0) + 1
    return records, stats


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
        records += _generic_dump_record(registry, f"{cs}\\Control\\Print\\Printers", "other:printers_control_set", None, computer_name, source_path)
        records += _generic_dump_record(registry, f"{cs}\\{_VSS_DIAG_SYSTEMRESTORE_PATH}", "other:vss_diag_systemrestore", None, computer_name, source_path)

    if not records:
        return [], stats

    stats = {"ok": True, "total_records": len(records), "control_set": control_set}
    for r in records:
        key = r["artifact_type"].split(":", 1)[-1] + "_records"
        stats[key] = stats.get(key, 0) + 1
    return records, stats


def _parse_command_processor_autorun_hkcu(registry, user, computer_name, source_path: str) -> list[dict]:
    key = _open_key(registry, _COMMAND_PROCESSOR_HKCU_PATH)
    if key is None:
        return []
    autorun = _named_values(key, ["AutoRun"])
    if autorun["AutoRun"] is None:
        return []
    timestamp = _safe_timestamp(key)
    data = {"key_path": _COMMAND_PROCESSOR_HKCU_PATH, "scope": "HKCU", "key_last_write_time": timestamp, **autorun}
    return [_record("other:command_processor_autorun", computer_name, user, source_path, data, timestamp=timestamp)]


def parse_ntuser(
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
    for artifact_type, key_path in _NTUSER_GENERIC_TARGETS:
        records += _generic_dump_record(registry, key_path, artifact_type, user, computer_name, source_path)
    records += _parse_command_processor_autorun_hkcu(registry, user, computer_name, source_path)
    records += _parse_geo(registry, user, computer_name, source_path)
    records += _parse_allowed_enumeration(registry, _ALLOWED_ENUM_NTUSER_PATH, user, computer_name, source_path)
    records += _parse_gpo_history(registry, _NTUSER_GPO_HISTORY_PATH, user, computer_name, source_path)

    stats = {"ok": True, "total_records": len(records)}
    for r in records:
        key = r["artifact_type"].split(":", 1)[-1] + "_records"
        stats[key] = stats.get(key, 0) + 1
    return records, stats


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def run(
    software_hive_path: Optional[Path], system_hive_path: Optional[Path] = None,
    user_profiles: Optional[dict] = None, computer_name: Optional[str] = None,
    evidence_paths: Optional[dict] = None,
) -> tuple[list[dict], dict]:
    """
    Entry point matching this project's other parsers' run() signature,
    but -- like third_party_parser.py/autostart_parser.py -- takes the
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
        records, stats = parse_ntuser(ntuser, computer_name=computer_name, user=user_name, evidence_paths=evidence_paths)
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
    parser = argparse.ArgumentParser(description="Extract 'other' category registry entries (GPO history, printers and ports, Search volume cache, cmd AutoRun, Geo location, ...).")
    parser.add_argument("--software-hive", type=Path, default=None)
    parser.add_argument("--system-hive", type=Path, default=None)
    parser.add_argument("--ntuser-hive", type=Path, default=None)
    parser.add_argument("--users-dir", type=Path, default=None,
                        help="Users folder: reads <user>/NTUSER.DAT for every profile")
    parser.add_argument("--user", default=None)
    parser.add_argument("-o", "--output", type=Path, default=None)
    parser.add_argument("--comp-name", default=None)
    args = parser.parse_args()

    logging.basicConfig(level=logging.WARNING, format="%(levelname)s: %(message)s", stream=sys.stderr)

    all_records, problems = [], []
    if args.software_hive:
        records, stats = parse_software(args.software_hive, computer_name=args.comp_name)
        all_records.extend(records)
        if not stats["ok"]:
            problems.append(f"SOFTWARE hive could not be parsed: {args.software_hive}")
    if args.system_hive:
        records, _ = parse_system(args.system_hive, computer_name=args.comp_name)
        all_records.extend(records)
    ntusers = [(args.ntuser_hive, args.user)] if args.ntuser_hive else []
    if args.users_dir:
        for profile in sorted(p for p in args.users_dir.iterdir() if p.is_dir() and not p.is_symlink()):
            hive = next((f for f in profile.iterdir() if f.name.lower() == "ntuser.dat" and f.is_file()), None)
            if hive is not None:
                ntusers.append((hive, profile.name))
    for hive, user in ntusers:
        records, stats = parse_ntuser(hive, computer_name=args.comp_name, user=user)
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

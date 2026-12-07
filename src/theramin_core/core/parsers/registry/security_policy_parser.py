#!/usr/bin/env python3
r"""
security_policy_parser.py
============================
Extracts the "security_accounts_and_policy" registry entries from this
project's bundled registry artifact reference (theramin_core/core/reference/
windows_registry_artifacts_schema_v0.3.json) that AREN'T already
covered by an existing, dedicated parser -- used as a coverage
checklist, not an extraction spec, same discipline as every other
category pass so far.

Of the reference's 15 entries in this category, only 11 needed a new
module:

  - "SAM -- Local User Accounts": NOT included -- sam_parser.py already
    covers both cited keys (Domains\\Account\\Users for the accounts
    themselves, Domains\\Builtin\\Aliases for group membership).
  - "LSA Secrets (Encrypted Credentials)": NOT included --
    lsa_secrets_parser.py already fully decrypts Policy\\Secrets.
  - "Audit Policy Configuration": NOT included here -- PolAdtEv is
    decoded by audit_policy_parser.py.
  - Control\\Lsa: autostart_parser.py's _parse_lsa reads the packages
    and NoLMHash/LMCompatibilityLevel for its own record; the
    security:lsa record here carries what RegRipper's lsa.pl reports
    (RunAsPPL, the three package lists, EveryoneIncludesAnonymous).
  - "User Profile List": genuinely new for THIS pipeline, even though
    sysinfo_parser.py already reads the same key -- that module serves
    a completely different subsystem (case-identification for the
    wizard, not the per-case JSONL extraction pipeline this parser is
    part of). Same non-issue as TimeZoneInformation being read by both
    sysinfo_parser.py and system_config_parser.py.

EXPANSION: the bundled reference's "malware_indicators" category (20
entries) turned out to be almost entirely a named-threat IOC/signature
table -- specific malware family config-store key names (Locky,
TransPan, Gauss's reuse of the Reliability key, Killsuit's OemMgmt,
...), not real Windows subsystem locations worth cataloging regardless
of content. Checking for a specific known-bad key's presence is a
detection-tier judgment (comparing a fact against a threat-intel
lookup table), not raw extraction -- same reasoning "Vawtrak Banking
Trojan Indicators" was excluded from user_activity_parser.py and "WSL
Process Execution & LOLBIN Abuse" from cloud_parser.py. That whole
category was NOT built into a parser here.

The one real exception, added to THIS module rather than a new one:
WDigest's UseLogonCredential (SYSTEM\\...\\Control\\SecurityProviders\\
WDigest) is a genuine, independently-documented Windows security
setting -- disabled by default since 8.1/Server 2012 R2, and a
standard hardening/audit check in its own right, not exclusively a
malware artifact (attackers set it before running credential-dumping
tools, but that's a consequence of what it does, not what defines it).
Same reasoning NoLMHash/LMCompatibilityLevel were added to
autostart_parser.py's _parse_lsa. DisableTaskMgr (real GPO policy
data, same posture) was added alongside UAC's existing values --
they're the same key already being read, not a second lookup.

DELIBERATELY RAW FACTS ONLY -- same extraction/interpretation split as
every other parser here. Confidence varies genuinely by artifact, and
that's reflected directly in each one's approach: named-value reads
where the field names are long-documented (UAC's EnableLUA, SFC's
SFCDisable, WSH's Enabled...), generic verbatim subkey/value dumps
where they aren't (Security Center's status flags vary too much across
Windows versions to assert field names with confidence; SAFER/SRP's
per-level rule subkeys; Defender ATP's enrollment fields) -- same
"detect, don't overclaim structure" posture used throughout this
project.

Also, as RegRipper reads them: Terminal Server, Wds\\rdpwd StartupPrograms,
RDP-Tcp and SysProcs (termserv.pl, rdpport.pl); sfc* values under Winlogon
and the Windows File Protection policy (sfc.pl); and the Terminal Services,
Group Policy script, WinRM and Security Center policies (termserv.pl,
ryuk_gpo.pl); NetLogon\\Parameters (netlogon.pl), DisableRemoteScmEndpoints
(disableremotescm.pl), the TermService Certificate (termcert.pl), and Chrome's
CertificateTransparencyEnforcementDisabledForUrls policy (injectdll64.pl).
Winlogon\\SpecialAccounts\\UserList, accounts hidden from the logon screen
(winlogon_tln.pl).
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

log = logging.getLogger("security_policy_parser")
SOURCE_TOOL = "security_policy_parser.py"

# --- SOFTWARE hive ---
_POWERSHELL_EXEC_POLICY_PATH = r"Microsoft\PowerShell\1\ShellIds\Microsoft.Powershell"
_POWERSHELL_LOGGING_ROOT = r"Policies\Microsoft\Windows\PowerShell"
_DEFENDER_PATH = r"Microsoft\Windows Defender"
_DEFENDER_POLICY_PATH = r"Policies\Microsoft\Windows Defender"
_DEFENDER_RTP_POLICY_PATH = r"Policies\Microsoft\Windows Defender\Real-Time Protection"
_DEFENDER_EXCLUSIONS_PATH = r"Microsoft\Windows Defender\Exclusions"
_UAC_PATH = r"Microsoft\Windows\CurrentVersion\policies\system"
_PROFILE_LIST_PATH = r"Microsoft\Windows NT\CurrentVersion\ProfileList"
_LOGON_UI_PATH = r"Microsoft\Windows\CurrentVersion\Authentication\LogonUI"
_SAFER_PATH = r"Policies\Microsoft\Windows\Safer\CodeIdentifiers"
_SECURITY_CENTER_PATH = r"Microsoft\Security Center"
_WFP_PATH = r"Policies\Microsoft\Windows NT\Windows File Protection"
_DEFENDER_ATP_PATH = r"Microsoft\Windows Advanced Protection"
_WSH_PATH = r"Microsoft\Windows Script Host\Settings"
_WINLOGON_PATH = r"Microsoft\Windows NT\CurrentVersion\Winlogon"
_TS_POLICY_PATH = r"Policies\Microsoft\Windows NT\Terminal Services"
_GP_SYSTEM_POLICY_PATH = r"Policies\Microsoft\Windows\System"
_WINRM_POLICY_PATHS = [r"Policies\Microsoft\Windows\WinRM\Client", r"Policies\Microsoft\Windows\WinRM\Service",
                       r"Policies\Microsoft\Windows\WinRM\Service\WinRS"]
_SECURITY_CENTER_POLICY_PATH = r"Policies\Microsoft\Windows NT\Security Center"
# Defender subkeys RegRipper's defender.pl reads, under both the local
# key and the policy key.
_DEFENDER_SUBKEYS = ["", "Features", "Spynet", "MpEngine", "Real-Time Protection"]
# HKCU equivalent of the PowerShell policy root (RegRipper pslogging.pl).
_POWERSHELL_LOGGING_ROOT_USER = r"Software\Policies\Microsoft\Windows\PowerShell"

# --- SYSTEM hive (under a resolved ControlSet) ---
_REMOTE_ACCESS_LOCKOUT_PATH = r"services\RemoteAccess\Parameters\AccountLockout"
_WDIGEST_PATH = r"Control\SecurityProviders\WDigest"
_LSA_PATH = r"Control\Lsa"
_TERMINAL_SERVER_PATH = r"Control\Terminal Server"
_NETLOGON_PATH = r"Services\NetLogon\Parameters"
_TERMSERVICE_PATH = r"Services\TermService\Parameters"
_CONTROL_PATH = "Control"
_CHROME_CT_POLICY = r"Policies\Google\Chrome\CertificateTransparencyEnforcementDisabledForUrls"

# RegRipper lsa.pl
_LSA_VALUES = ["RunAsPPL", "Authentication Packages", "Notification Packages", "Security Packages",
               "EveryoneIncludesAnonymous"]
# RegRipper termserv.pl / rdpport.pl
_TERMINAL_SERVER_VALUES = ["ProductVersion", "fDenyTSConnections", "AllowTSConnections", "TSAdvertise", "TSEnabled",
                           "TSUserEnabled", "fAllowToGetHelp", "fSingleSessionPerUser"]
_RDP_TCP_VALUES = ["PortNumber", "InitialProgram", "SecurityLayer", "UserAuthentication"]
# RegRipper ryuk_gpo.pl
_GP_SYSTEM_VALUES = ["EnableLogonScriptDelay", "AsyncScriptDelay", "GroupPolicyRefreshTime",
                     "GroupPolicyRefreshTimeOffset"]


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


def _key_time(key) -> Optional[str]:
    try:
        return key.timestamp().strftime("%Y-%m-%dT%H:%M:%SZ")
    except Exception:  # noqa: BLE001
        return None


def _values_dict(key) -> dict:
    return {v["name"]: v["value"] for v in _dump_key_values(key)}


# The last interactive logon is an event; everything else here is a
# setting (see docs/REFERENCE.md, "A record's shape").
_EVENT_TYPES = {"security:last_logged_on_user"}


def _record(artifact_type: str, computer_name, user, source_path: str, data: dict, timestamp=None) -> dict:
    timestamp_desc = None
    if timestamp is None and data.get("key_last_write_time"):
        timestamp, timestamp_desc = data["key_last_write_time"], "Key Last Written"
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
            data[name] = key.value(name).value()
        except (Registry.RegistryValueNotFoundException, Registry.RegistryKeyNotFoundException):
            data[name] = None
    return data


def _parse_named_key(
    registry, key_path: str, value_names: list[str], artifact_type: str, computer_name, source_path: str,
) -> list[dict]:
    key = _open_key(registry, key_path)
    if key is None:
        return []
    data = _named_values(key, value_names)
    if not any(v is not None for v in data.values()):
        return []
    return [_record(artifact_type, computer_name, None, source_path,
                    {"key_path": key_path, **data, "key_last_write_time": _key_time(key)})]


def _flag(value) -> Optional[bool]:
    """A policy switch stored as REG_DWORD or as a numeric REG_SZ: TESTDC02
    has EnableTranscripting as the string "0", which bool() reads as True."""
    if isinstance(value, int):
        return value != 0
    if isinstance(value, str) and value.strip().lstrip("-").isdigit():
        return int(value) != 0
    return None


# Values RegRipper's pslogging.pl reads under each policy subkey.
_PS_LOGGING_VALUES = {
    "ScriptBlockLogging": ("EnableScriptBlockLogging", ["EnableScriptBlockInvocationLogging"]),
    "ModuleLogging": ("EnableModuleLogging", []),
    "Transcription": ("EnableTranscripting", ["EnableInvocationHeader", "OutputDirectory"]),
}


def _parse_powershell_logging(registry, root_path: str, computer_name, user, source_path: str) -> list[dict]:
    records: list[dict] = []
    logging_root = _open_key(registry, root_path)
    if logging_root is None:
        return records
    root_values = _named_values(logging_root, ["EnableScripts", "ExecutionPolicy"])
    if any(v is not None for v in root_values.values()):
        records.append(_record(
            "security:powershell_policy", computer_name, user, source_path,
            {"key_path": root_path, **root_values, "key_last_write_time": _key_time(logging_root)},
        ))
    for subkey_name, (enable_value, extra) in _PS_LOGGING_VALUES.items():
        try:
            sub = logging_root.subkey(subkey_name)
        except (Registry.RegistryKeyNotFoundException, Registry.RegistryValueNotFoundException):
            continue
        data = _named_values(sub, [enable_value] + extra)
        if data.get(enable_value) is None:
            continue
        records.append(_record(
            "security:powershell_logging_policy", computer_name, user, source_path,
            {"key_path": f"{root_path}\\{subkey_name}", "log_type": subkey_name, enable_value: data[enable_value],
             "enabled": _flag(data[enable_value]),
             **{k: data[k] for k in extra}, "key_last_write_time": _key_time(sub)},
        ))
    return records


def _parse_powershell_policy(registry, computer_name, source_path: str) -> list[dict]:
    records: list[dict] = []
    exec_key = _open_key(registry, _POWERSHELL_EXEC_POLICY_PATH)
    if exec_key is not None:
        data = _named_values(exec_key, ["ExecutionPolicy"])
        if data.get("ExecutionPolicy") is not None:
            records.append(_record("security:powershell_execution_policy", computer_name, None, source_path,
                                   {"key_path": _POWERSHELL_EXEC_POLICY_PATH, **data,
                                    "key_last_write_time": _key_time(exec_key)}))
    records += _parse_powershell_logging(registry, _POWERSHELL_LOGGING_ROOT, computer_name, None, source_path)
    return records


def _parse_defender(registry, computer_name, source_path: str) -> list[dict]:
    records: list[dict] = []
    records += _parse_named_key(
        registry, _DEFENDER_POLICY_PATH, ["DisableAntiSpyware", "DisableAntiVirus"],
        "security:defender_policy", computer_name, source_path,
    )
    records += _parse_named_key(
        registry, _DEFENDER_RTP_POLICY_PATH,
        ["DisableRealtimeMonitoring", "DisableBehaviorMonitoring", "DisableOnAccessProtection",
         "DisableScanOnRealtimeEnable"],
        "security:defender_realtime_protection_policy", computer_name, source_path,
    )
    # Every value under the local and policy Defender keys RegRipper's
    # defender.pl reads (TamperProtection, SpynetReporting, MpCloudBlockLevel, ...).
    for scope, base in (("local", _DEFENDER_PATH), ("policy", _DEFENDER_POLICY_PATH)):
        for subkey_name in _DEFENDER_SUBKEYS:
            if scope == "policy" and subkey_name in ("", "Real-Time Protection"):
                continue  # read above as defender_policy / defender_realtime_protection_policy
            key_path = f"{base}\\{subkey_name}" if subkey_name else base
            key = _open_key(registry, key_path)
            if key is None:
                continue
            values = _values_dict(key)
            if not values:
                continue
            records.append(_record(
                "security:defender_setting", computer_name, None, source_path,
                {"scope": scope, "subkey": subkey_name or None, "key_path": key_path, "values": values,
                 "key_last_write_time": _key_time(key)},
            ))

    exclusions_key = _open_key(registry, _DEFENDER_EXCLUSIONS_PATH)
    if exclusions_key is not None:
        try:
            exclusion_types = list(exclusions_key.subkeys())
        except Exception as exc:  # noqa: BLE001
            log.warning("Could not enumerate Defender Exclusions subkeys: %s", exc)
            exclusion_types = []
        for type_key in exclusion_types:
            try:
                exclusion_type = type_key.name()
            except Exception as exc:  # noqa: BLE001
                log.warning("Could not read a Defender Exclusions subkey: %s", exc)
                continue
            # The exclusion-type key's last write shows when its list last changed.
            type_time = _key_time(type_key)
            for v in _dump_key_values(type_key):
                records.append(_record(
                    "security:defender_exclusion", computer_name, None, source_path,
                    {"key_path": f"{_DEFENDER_EXCLUSIONS_PATH}\\{exclusion_type}", "exclusion_type": exclusion_type,
                     "excluded_value": v["name"], "key_last_write_time": type_time},
                ))
    return records


def _parse_uac(registry, computer_name, source_path: str) -> list[dict]:
    # DisableTaskMgr lives at this same policies\\system key -- not a UAC
    # setting itself, but real, long-documented GPO policy data (legitimate
    # corporate lockdown configuration, not exclusively a malware artifact),
    # so it's read alongside UAC's own values rather than opening the same
    # key a second time in a separate function.
    return _parse_named_key(
        registry, _UAC_PATH,
        [
            "EnableLUA", "ConsentPromptBehaviorAdmin", "ConsentPromptBehaviorUser",
            "LocalAccountTokenFilterPolicy", "PromptOnSecureDesktop", "FilterAdministratorToken",
            "EnableVirtualization", "DisableTaskMgr",
        ],
        "security:uac_configuration", computer_name, source_path,
    )


def _parse_profile_list(registry, computer_name, source_path: str) -> list[dict]:
    key = _open_key(registry, _PROFILE_LIST_PATH)
    if key is None:
        return []
    try:
        subkeys = list(key.subkeys())
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not enumerate ProfileList subkeys: %s", exc)
        return []

    records: list[dict] = []
    for subkey in subkeys:
        try:
            sid = subkey.name()
        except Exception as exc:  # noqa: BLE001
            log.warning("Could not read a ProfileList subkey: %s", exc)
            continue
        try:
            profile_image_path = subkey.value("ProfileImagePath").value()
        except (Registry.RegistryValueNotFoundException, Registry.RegistryKeyNotFoundException):
            profile_image_path = None
        records.append(_record(
            "security:user_profile", computer_name, None, source_path,
            {"key_path": f"{_PROFILE_LIST_PATH}\\{sid}", "sid": sid, "profile_image_path": profile_image_path,
             "values": _dump_key_values(subkey),
             "key_last_write_time": _key_time(subkey)},
        ))
    # Cached domain logons listed under Winlogon\DomainCache (RegRipper profilelist.pl).
    try:
        cache = _open_key(registry, _WINLOGON_PATH).subkey("DomainCache")
    except (AttributeError, Registry.RegistryKeyNotFoundException, Registry.RegistryValueNotFoundException):
        cache = None
    if cache is not None and _dump_key_values(cache):
        records.append(_record(
            "security:domain_cache", computer_name, None, source_path,
            {"key_path": f"{_WINLOGON_PATH}\\DomainCache", "values": _values_dict(cache),
             "key_last_write_time": _key_time(cache)},
        ))
    # Accounts hidden from the logon screen: Winlogon\SpecialAccounts\UserList,
    # value name = account, 0 = hidden (winlogon_tln.pl).
    try:
        user_list = _open_key(registry, _WINLOGON_PATH).subkey("SpecialAccounts").subkey("UserList")
    except (AttributeError, Registry.RegistryKeyNotFoundException, Registry.RegistryValueNotFoundException):
        user_list = None
    if user_list is not None:
        records.append(_record(
            "security:winlogon_special_accounts", computer_name, None, source_path,
            {"key_path": f"{_WINLOGON_PATH}\\SpecialAccounts\\UserList", "values": _values_dict(user_list),
             "key_last_write_time": _key_time(user_list)},
        ))
    return records


def _parse_last_logged_on_user(registry, computer_name, source_path: str) -> list[dict]:
    return _parse_named_key(
        registry, _LOGON_UI_PATH,
        ["LastLoggedOnUser", "LastLoggedOnSAMUser", "LastLoggedOnUserSID", "LastLoggedOnDisplayName"],
        "security:last_logged_on_user", computer_name, source_path,
    )


def _parse_safer(registry, computer_name, source_path: str) -> list[dict]:
    key = _open_key(registry, _SAFER_PATH)
    if key is None:
        return []
    records: list[dict] = []
    data = _named_values(key, ["DefaultLevel", "PolicyScope", "TransparentEnabled"])
    if any(v is not None for v in data.values()):
        records.append(_record("security:safer_policy", computer_name, None, source_path,
                               {"key_path": _SAFER_PATH, **data, "key_last_write_time": _key_time(key)}))

    try:
        level_subkeys = list(key.subkeys())
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not enumerate SAFER CodeIdentifiers subkeys: %s", exc)
        level_subkeys = []
    for level_key in level_subkeys:
        try:
            level_name = level_key.name()
        except Exception as exc:  # noqa: BLE001
            log.warning("Could not read a SAFER level subkey: %s", exc)
            continue
        try:
            paths_key = level_key.subkey("Paths")
        except (Registry.RegistryKeyNotFoundException, Registry.RegistryValueNotFoundException):
            continue
        try:
            rule_subkeys = list(paths_key.subkeys())
        except Exception as exc:  # noqa: BLE001
            log.warning("Could not enumerate SAFER %s\\Paths rules: %s", level_name, exc)
            continue
        for rule in rule_subkeys:
            try:
                rule_id = rule.name()
            except Exception as exc:  # noqa: BLE001
                log.warning("Could not read a SAFER rule subkey: %s", exc)
                continue
            records.append(_record(
                "security:safer_rule", computer_name, None, source_path,
                {"key_path": f"{_SAFER_PATH}\\{level_name}\\Paths\\{rule_id}", "level": level_name,
                 "rule_id": rule_id, "values": _dump_key_values(rule),
                 "key_last_write_time": _key_time(rule)},
            ))
    return records


def _parse_security_center(registry, computer_name, source_path: str) -> list[dict]:
    key = _open_key(registry, _SECURITY_CENTER_PATH)
    if key is None:
        return []
    values = _dump_key_values(key)
    if not values:
        return []
    return [_record("security:security_center_status", computer_name, None, source_path,
                    {"key_path": _SECURITY_CENTER_PATH, "values": values, "key_last_write_time": _key_time(key)})]


def _sfc_values(key) -> dict:
    """Every value whose name starts with "sfc", as RegRipper's sfc.pl reads them."""
    return {v["name"]: v["value"] for v in _dump_key_values(key) if v["name"].lower().startswith("sfc")}


def _parse_windows_file_protection(registry, computer_name, source_path: str) -> list[dict]:
    records = []
    for artifact_type, key_path in (("security:windows_file_protection", _WFP_PATH),
                                    ("security:winlogon_sfc", _WINLOGON_PATH)):
        key = _open_key(registry, key_path)
        if key is None:
            continue
        values = _sfc_values(key)
        if not values:
            continue
        records.append(_record(artifact_type, computer_name, None, source_path, {
            "key_path": key_path, "SFCDisable": values.get("SFCDisable"), "values": values,
            "key_last_write_time": _key_time(key),
        }))
    return records


def _parse_policy_dump(registry, key_path: str, artifact_type: str, computer_name, source_path: str,
                       named: Optional[list[str]] = None) -> list[dict]:
    """The policy key's values verbatim; the key itself is reported even when empty."""
    key = _open_key(registry, key_path)
    if key is None:
        return []
    values = _values_dict(key)
    data = {"key_path": key_path}
    for name in named or []:
        data[name] = values.get(name)
    data.update({"values": values, "key_last_write_time": _key_time(key)})
    return [_record(artifact_type, computer_name, None, source_path, data)]


def _parse_group_policy_settings(registry, computer_name, source_path: str) -> list[dict]:
    records = _parse_policy_dump(registry, _TS_POLICY_PATH, "security:terminal_services_policy", computer_name,
                                 source_path, ["fDenyTSConnections", "fAllowUnsolicited",
                                               "fAllowUnsolicitedFullControl", "UserAuthentication",
                                               "fAllowUnlistedRemotePrograms"])
    key = _open_key(registry, _GP_SYSTEM_POLICY_PATH)
    if key is not None:
        values = _values_dict(key)
        if any(name in values for name in _GP_SYSTEM_VALUES):
            records.append(_record("security:group_policy_scripts", computer_name, None, source_path, {
                "key_path": _GP_SYSTEM_POLICY_PATH, **{name: values.get(name) for name in _GP_SYSTEM_VALUES},
                "key_last_write_time": _key_time(key),
            }))
    for key_path in _WINRM_POLICY_PATHS:
        records += _parse_policy_dump(registry, key_path, "security:winrm_policy", computer_name, source_path)
    records += _parse_policy_dump(registry, _SECURITY_CENTER_POLICY_PATH, "security:security_center_policy",
                                  computer_name, source_path, ["SecurityCenterInDomain"])
    return records


def _parse_defender_atp(registry, computer_name, source_path: str) -> list[dict]:
    key = _open_key(registry, _DEFENDER_ATP_PATH)
    if key is None:
        return []
    values = _dump_key_values(key)
    if not values:
        return []
    return [_record("security:defender_atp", computer_name, None, source_path,
                    {"key_path": _DEFENDER_ATP_PATH, "values": values, "key_last_write_time": _key_time(key)})]


def _parse_wsh_policy(registry, computer_name, source_path: str) -> list[dict]:
    # All values, as RegRipper's wsh_settings.pl prints them (Enabled, Remote,
    # UseWINSAFER, ActiveDebugging, ...); the key often has no Enabled value.
    key = _open_key(registry, _WSH_PATH)
    if key is None:
        return []
    values = _values_dict(key)
    if not values:
        return []
    return [_record("security:wsh_policy", computer_name, None, source_path,
                    {"key_path": _WSH_PATH, "Enabled": values.get("Enabled"), "values": values,
                     "key_last_write_time": _key_time(key)})]


def _parse_remote_access_lockout(registry, cs: str, computer_name, source_path: str) -> list[dict]:
    return _parse_named_key(
        registry, f"{cs}\\{_REMOTE_ACCESS_LOCKOUT_PATH}", ["MaxDenials", "ResetTime (mins)"],
        "security:remote_access_lockout_policy", computer_name, source_path,
    )


def _parse_wdigest(registry, cs: str, computer_name, source_path: str) -> list[dict]:
    # UseLogonCredential -- disabled (0) by default since Windows 8.1/
    # Server 2012 R2; when set to 1, WDigest caches plaintext-recoverable
    # credentials in LSASS memory. A real, independently-documented
    # security setting worth extracting on its own merits (it's a
    # standard hardening/audit check, not exclusively a malware artifact,
    # even though attackers do set it before running credential-dumping
    # tools) -- same reasoning NoLMHash/LMCompatibilityLevel were added to
    # autostart_parser.py's _parse_lsa and NtfsDisableLastAccessUpdate was
    # added to execution_artifacts_parser.py.
    return _parse_named_key(
        registry, f"{cs}\\{_WDIGEST_PATH}", ["UseLogonCredential"],
        "security:wdigest_configuration", computer_name, source_path,
    )


def _parse_lsa(registry, cs: str, computer_name, source_path: str) -> list[dict]:
    return _parse_named_key(registry, f"{cs}\\{_LSA_PATH}", _LSA_VALUES, "security:lsa", computer_name, source_path)


def _parse_terminal_server(registry, cs: str, computer_name, source_path: str) -> list[dict]:
    records = []
    base = f"{cs}\\{_TERMINAL_SERVER_PATH}"
    key = _open_key(registry, base)
    if key is None:
        return records
    data = {"key_path": base, **_named_values(key, _TERMINAL_SERVER_VALUES)}
    rdpwd = _open_key(registry, f"{base}\\Wds\\rdpwd")
    data["StartupPrograms"] = _named_values(rdpwd, ["StartupPrograms"])["StartupPrograms"] if rdpwd else None
    data["rdpwd_key_last_write_time"] = _key_time(rdpwd) if rdpwd else None
    data["key_last_write_time"] = _key_time(key)
    records.append(_record("security:terminal_server", computer_name, None, source_path, data))

    rdp_tcp = _open_key(registry, f"{base}\\WinStations\\RDP-Tcp")
    if rdp_tcp is not None:
        records.append(_record("security:rdp_tcp", computer_name, None, source_path, {
            "key_path": f"{base}\\WinStations\\RDP-Tcp", **_named_values(rdp_tcp, _RDP_TCP_VALUES),
            "key_last_write_time": _key_time(rdp_tcp),
        }))
    sysprocs = _open_key(registry, f"{base}\\SysProcs")
    if sysprocs is not None:
        records.append(_record("security:terminal_server_sysprocs", computer_name, None, source_path, {
            "key_path": f"{base}\\SysProcs", "values": _values_dict(sysprocs),
            "key_last_write_time": _key_time(sysprocs),
        }))
    return records


def _parse_netlogon(registry, cs: str, computer_name, source_path: str) -> list[dict]:
    # Every value in every ControlSet, as netlogon.pl prints them
    # (DisablePasswordChange, MaximumPasswordAge, RequireSignOrSeal, ...);
    # the sets can differ (TESTDC02's ControlSet002 has no SysVol values).
    records = []
    try:
        sets = sorted(k.name() for k in registry.root().subkeys() if k.name().lower().startswith("controlset"))
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not enumerate ControlSets: %s", exc)
        sets = [cs]
    for name in sets:
        for r in _parse_policy_dump(registry, f"{name}\\{_NETLOGON_PATH}", "security:netlogon_parameters",
                                    computer_name, source_path,
                                    ["DisablePasswordChange", "MaximumPasswordAge", "RefusePasswordChange"]):
            r["data"]["control_set"] = name
            r["data"]["current_control_set"] = name.lower() == cs.lower()
            records.append(r)
    return records


def _parse_disable_remote_scm(registry, cs: str, computer_name, source_path: str) -> list[dict]:
    return _parse_named_key(registry, f"{cs}\\{_CONTROL_PATH}", ["DisableRemoteScmEndpoints"],
                            "security:disable_remote_scm", computer_name, source_path)


def _parse_termservice_certificate(registry, cs: str, computer_name, source_path: str) -> list[dict]:
    # termcert.pl hex-dumps the Certificate value; kept as hex.
    key_path = f"{cs}\\{_TERMSERVICE_PATH}"
    key = _open_key(registry, key_path)
    if key is None:
        return []
    try:
        cert = key.value("Certificate").raw_data()
    except Registry.RegistryValueNotFoundException:
        return []
    return [_record("security:terminal_service_certificate", computer_name, None, source_path, {
        "key_path": key_path, "certificate": cert.hex(), "certificate_size": len(cert),
        "key_last_write_time": _key_time(key),
    })]


def _parse_chrome_ct_policy(registry, key_path: str, computer_name, user, source_path: str) -> list[dict]:
    key = _open_key(registry, key_path)
    if key is None:
        return []
    values = _values_dict(key)
    return [_record("security:chrome_ct_disabled_urls", computer_name, user, source_path, {
        "key_path": key_path, "urls": [str(v) for v in values.values()], "values": values,
        "key_last_write_time": _key_time(key),
    })]


def run_ntuser(
    ntuser_hive_path: Path, computer_name: Optional[str] = None, user: Optional[str] = None,
    evidence_paths: Optional[dict] = None,
) -> tuple[list[dict], dict]:
    """Per-user PowerShell policy (HKCU), as RegRipper's pslogging.pl reads it. Never raises."""
    stats: dict = {"ok": False}
    registry = _open_hive(ntuser_hive_path)
    if registry is None:
        return [], stats
    source_path = (evidence_paths or {}).get(str(ntuser_hive_path), str(ntuser_hive_path))
    records = _parse_powershell_logging(registry, _POWERSHELL_LOGGING_ROOT_USER, computer_name, user, source_path)
    records += _parse_chrome_ct_policy(registry, "Software\\" + _CHROME_CT_POLICY, computer_name, user, source_path)
    return records, {"ok": True, "total_records": len(records)}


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
    records += _parse_powershell_policy(registry, computer_name, source_path)
    records += _parse_defender(registry, computer_name, source_path)
    records += _parse_uac(registry, computer_name, source_path)
    records += _parse_profile_list(registry, computer_name, source_path)
    records += _parse_last_logged_on_user(registry, computer_name, source_path)
    records += _parse_safer(registry, computer_name, source_path)
    records += _parse_security_center(registry, computer_name, source_path)
    records += _parse_windows_file_protection(registry, computer_name, source_path)
    records += _parse_defender_atp(registry, computer_name, source_path)
    records += _parse_wsh_policy(registry, computer_name, source_path)
    records += _parse_group_policy_settings(registry, computer_name, source_path)
    records += _parse_chrome_ct_policy(registry, _CHROME_CT_POLICY, computer_name, None, source_path)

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

    control_set = _get_current_control_set(registry)
    if control_set is None:
        return [], stats

    source_path = (evidence_paths or {}).get(str(system_hive_path), str(system_hive_path))
    cs = f"ControlSet00{control_set}"
    records = _parse_remote_access_lockout(registry, cs, computer_name, source_path)
    records += _parse_wdigest(registry, cs, computer_name, source_path)
    records += _parse_lsa(registry, cs, computer_name, source_path)
    records += _parse_terminal_server(registry, cs, computer_name, source_path)
    records += _parse_netlogon(registry, cs, computer_name, source_path)
    records += _parse_disable_remote_scm(registry, cs, computer_name, source_path)
    records += _parse_termservice_certificate(registry, cs, computer_name, source_path)

    stats = {"ok": True, "total_records": len(records), "control_set": control_set}
    for r in records:
        key = r["artifact_type"].split(":", 1)[-1] + "_records"
        stats[key] = stats.get(key, 0) + 1
    return records, stats


def run(
    software_hive_path: Optional[Path], system_hive_path: Optional[Path], computer_name: Optional[str] = None,
    evidence_paths: Optional[dict] = None,
) -> tuple[list[dict], dict]:
    """Entry point matching this project's other parsers' run() signature.
    Never raises."""
    all_records: list[dict] = []
    total_stats: dict = {"ok": False}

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

    return all_records, total_stats


def _summarize(count: int, problems: list[str], *outputs) -> None:
    """Completion line on stderr; real problems as WARNING lines."""
    for problem in problems:
        log.warning("%s", problem)
    where = ", ".join(str(o) for o in outputs if o)
    name = Path(sys.argv[0]).name
    print(f"{name}: {count} record{'' if count == 1 else 's'} -> {where}" if count else f"{name}: nothing found -> {where}", file=sys.stderr)


def main() -> None:
    parser = argparse.ArgumentParser(description="Extract security/accounts/policy registry entries (PowerShell, Defender, UAC, SAFER, ...).")
    parser.add_argument("--software-hive", type=Path, default=None)
    parser.add_argument("--system-hive", type=Path, default=None)
    parser.add_argument("--users-dir", type=Path, default=None,
                        help="Users folder: reads <user>/NTUSER.DAT for every profile")
    parser.add_argument("-o", "--output", type=Path, default=None)
    parser.add_argument("--comp-name", default=None)
    args = parser.parse_args()

    logging.basicConfig(level=logging.WARNING, format="%(levelname)s: %(message)s", stream=sys.stderr)
    records, stats = run(args.software_hive, args.system_hive, computer_name=args.comp_name)
    if args.users_dir:
        for profile in sorted(p for p in args.users_dir.iterdir() if p.is_dir() and not p.is_symlink()):
            hive = next((f for f in profile.iterdir() if f.name.lower() == "ntuser.dat" and f.is_file()), None)
            if hive is not None:
                user_records, _ = run_ntuser(hive, computer_name=args.comp_name, user=profile.name)
                records.extend(user_records)

    out = open(args.output, "w") if args.output else sys.stdout
    try:
        for rec in records:
            out.write(json.dumps(rec) + "\n")
    finally:
        if args.output:
            out.close()

    problems = []
    if not stats["ok"]:
        problems.append("SOFTWARE/SYSTEM hive could not be parsed")
    _summarize(len(records), problems, args.output or "stdout")
    if not stats["ok"]:
        sys.exit(1)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
r"""
user_activity_parser.py
=========================
Extracts per-user (NTUSER.DAT) activity/MRU registry artifacts:
mounted volumes, Explorer address-bar/search-box/network-drive MRU
lists, IE/legacy-Edge typed URL history, IE trust-zone mapping,
Explorer feature-usage tracking, search-assistant history, MRU-
tracking/attachment-manager/proxy policy settings.

Built the same way as autostart_parser.py's expansion: this project's
bundled registry artifact reference (theramin_core/core/reference/
windows_registry_artifacts_schema_v0.3.json, "user_activity_and_mru"
category) is used as a coverage CHECKLIST, not an extraction spec --
every path/value name below is independently verified against
long-standing, well-documented Windows internals, not inferred from
the reference's analyst-facing prose alone.

DELIBERATELY RAW FACTS ONLY -- same extraction/interpretation split as
every other parser here. Zone numbers (IE ZoneMap) are decoded to
their documented names because that's a fixed protocol constant
lookup, not a judgment call (same reasoning as BITS job type/priority/
state enums) -- but individual IE Zone security-policy codes (Zones\\
<N>\\<URLACTION hex code>) are reported RAW, not translated, since
there are ~150 documented URLACTION_* codes and decoding all of them
is its own scoped task, not attempted here.

SCOPE DECISIONS, made independently of the reference (which bundles
several genuinely different mechanisms under one named entry, or gives
an example path instead of the real enumerable structure -- same class
of imprecision caught in autostart_parser.py's expansion):

  - RecentDocs / WordWheelQuery / Map Network Drive MRU: NOT included
    here. These use the MRUListEx binary index format (a REG_BINARY
    array of little-endian DWORD indices) plus, for RecentDocs
    specifically, values that mix a UTF-16 filename with a trailing
    binary shell-item-ID suffix -- genuinely different from RunMRU's
    plain-string MRUList (already covered in autostart_parser.py) and
    not yet independently verified against a real reference. Deferred,
    not silently dropped.
  - UserAssist: NOT included. ROT13-encoded value names plus a
    version-dependent binary blob (run count + last-run FILETIME at
    different offsets pre/post Windows 8) -- real binary-format
    research needed first, same bar as BITS/SAM, not attempted here.
  - ShellBags: NOT included. The single most complex artifact in this
    category (shell item ID list binary parsing, BagMRU tree
    structure, cross-referenced against numbered Bags subkeys, spread
    across NTUSER.DAT AND USRCLASS.DAT with a ShellNoRoam variant) --
    its own dedicated verification/build effort, not a quick addition.
  - CloudStore shell-activities blob: NOT included -- a binary blob of
    uncertain structure. JumpListData IS included (one REG_QWORD
    FILETIME per application, jumplistdata.pl; RECmd's JumplistData
    plugin labels it "Executed"), as are LogonStats, KnownDevices and
    UFH\\SHC (logonstats.pl, knowndev.pl, shc.pl). RecentApps is
    included via a generic subkey dump -- its value-name-level structure
    varies enough across Windows 10 builds that asserting specific field
    names wasn't done with confidence; see _parse_recent_apps.
  - IE Browsing Configuration & History: the reference bundles 13 key
    paths under one entry. Only TypedURLs/TypedURLsTime (the
    reference's own single highest-value-called-out artifact) and
    ZoneMap/Zones are included here, and SearchScopes (searchscopes.pl).
    Toolbar, Extensions,
    AutoComplete, DOMStorage, and the generic per-zone History subkey
    enumeration are NOT -- several are unbounded or need their own
    scoping pass, matching the Classes-tree deferral in
    autostart_parser.py's expansion.
  - RecentDocs/ACMru's per-category subkey NAMES (numeric codes for
    ACMru, file extensions for RecentDocs) are reported verbatim, not
    translated -- ACMru's numeric category meanings weren't confirmed
    with usable confidence from available sources.
  - "Vawtrak Banking Trojan Indicators" is explicitly NOT extraction at
    all -- it's a named malware IOC signature requiring cross-
    referencing three unrelated keys to "confirm infection," which is
    a detection-tier judgment, not a raw-facts artifact. Not built here; if ever built, it
    belongs in the detection tier, not this module.
"""
from __future__ import annotations

import argparse
import json
import logging
import struct
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

try:
    from Registry import Registry
except ImportError:
    sys.exit("Missing dependency: python-registry. Install with:\n    pip install python-registry --break-system-packages")

log = logging.getLogger("user_activity_parser")
SOURCE_TOOL = "user_activity_parser.py"

_FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)

_MOUNTPOINTS2_PATH = r"Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2"
# RegRipper jumplistdata.pl, logonstats.pl, knowndev.pl, shc.pl
_JUMPLIST_DATA_PATH = r"Software\Microsoft\Windows\CurrentVersion\Search\JumpListData"
_LOGON_STATS_PATH = r"Software\Microsoft\Windows\CurrentVersion\Explorer\LogonStats"
_KNOWN_DEVICES_PATH = r"Software\Microsoft\Windows\CurrentVersion\Explorer\AutoplayHandlers\KnownDevices"
_SHC_PATH = r"Software\Microsoft\Windows\CurrentVersion\UFH\SHC"
_LOGON_STATS_TIMES = {"FirstLogonTime": "First Logon",
                      "FirstLogonTimeOnCurrentInstallation": "First Logon On Current Installation"}
_TYPEDPATHS_PATH = r"Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths"
_ATTACHMENT_MANAGER_PATHS = [
    r"Software\Microsoft\Windows\CurrentVersion\Policies\Associations",
    r"Software\Microsoft\Windows\CurrentVersion\Policies\Attachments",
]
_INTERNET_SETTINGS_PATH = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
_PROXY_VALUES = ["ProxyEnable", "ProxyServer", "ProxyOverride", "AutoConfigURL"]
# RegRipper disablemru.pl
_MRU_TRACKING_LOCATIONS = [
    (r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", ["Start_TrackDocs"]),
    (r"Software\Microsoft\Windows\CurrentVersion\Policies\Comdlg32", ["NoFileMru"]),
    (r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer",
     ["NoRecentDocsMenu", "ClearRecentDocsOnExit", "NoRecentDocsHistory"]),
]
_FEATURE_USAGE_PATH = r"Software\Microsoft\Windows\CurrentVersion\Explorer\FeatureUsage"
_RECENT_APPS_PATH = r"Software\Microsoft\Windows\CurrentVersion\Search\RecentApps"
_ACMRU_PATH = r"Software\Microsoft\Search Assistant\ACMru"
_EXPLORER = r"Software\Microsoft\Windows\CurrentVersion\Explorer"
_USERASSIST_PATH = _EXPLORER + r"\UserAssist"
_RECENTDOCS_PATH = _EXPLORER + r"\RecentDocs"
_WORDWHEEL_PATH = _EXPLORER + r"\WordWheelQuery"
_COMDLG32_PATH = _EXPLORER + r"\ComDlg32"
_MAP_NETWORK_DRIVE_MRU_PATH = _EXPLORER + r"\Map Network Drive MRU"

_IE_TYPED_URLS_PATH = r"Software\Microsoft\Internet Explorer\TypedURLs"
_IE_TYPED_URLS_TIME_PATH = r"Software\Microsoft\Internet Explorer\TypedURLsTime"
_EDGE_LEGACY_ROOT = (
    r"Local Settings\Software\Microsoft\Windows\CurrentVersion\AppContainer\Storage"
    r"\microsoft.microsoftedge_8wekyb3d8bbwe\MicrosoftEdge"
)
_EDGE_LEGACY_TYPED_URLS_PATH = _EDGE_LEGACY_ROOT + r"\TypedURLs"
_EDGE_LEGACY_TYPED_URLS_TIME_PATH = _EDGE_LEGACY_ROOT + r"\TypedURLsTime"
_EDGE_LEGACY_TYPED_URLS_VISIT_COUNT_PATH = _EDGE_LEGACY_ROOT + r"\TypedURLsVisitCount"

# RegRipper mixer.pl, searchscopes.pl, appspecific.pl, ddo.pl
_AUDIO_POLICY_PATH = r"Software\Microsoft\Internet Explorer\LowRegistry\Audio\PolicyConfig\PropertyStore"
_SEARCH_SCOPES_PATH = r"Software\Microsoft\Internet Explorer\SearchScopes"
_INTELLIPOINT_APPSPECIFIC_PATH = r"Software\Microsoft\IntelliPoint\AppSpecific"
_DEVICE_DISPLAY_OBJECTS_PATH = r"Software\Microsoft\Windows NT\CurrentVersion\DeviceDisplayObjects"
_IE_ZONEMAP_PATH = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings\ZoneMap"
_IE_ZONES_PATH = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings\Zones"
# Verified against Microsoft's own long-documented URLZONE_* constants
# (0-4) -- a fixed protocol enum, same reasoning as BITS job type/
# priority/state, not an interpretive judgment.
_ZONE_NAMES = {0: "my_computer", 1: "local_intranet", 2: "trusted_sites", 3: "internet", 4: "restricted_sites"}


def _filetime_to_iso(raw_8_bytes) -> Optional[str]:
    """FILETIME as 8 raw bytes, a REG_QWORD int (RecentApps, FeatureUsage),
    or the datetime python-registry makes of a REG_FILETIME."""
    if isinstance(raw_8_bytes, datetime):
        return raw_8_bytes.strftime("%Y-%m-%dT%H:%M:%SZ") if raw_8_bytes.year > 1601 else None
    if isinstance(raw_8_bytes, int):
        value = raw_8_bytes
    elif not raw_8_bytes or len(raw_8_bytes) < 8:
        return None
    else:
        value = struct.unpack("<Q", raw_8_bytes[:8])[0]
    if not value:
        return None
    try:
        return (_FILETIME_EPOCH + timedelta(microseconds=value / 10)).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return None


# ---------------------------------------------------------------------------
# Shell item decoding, copied verbatim from shellbags_parser.py (itself
# adapted from williballenthin/shellbags, Apache 2.0, with byte layouts per
# libyal/libfwsi "Windows Shell Item format"); _KNOWN_GUIDS is that file's
# port of williballenthin/shellbags known_guids.py. Used for ComDlg32 PIDLs
# and RecentDocs shell items.
# ---------------------------------------------------------------------------

_KNOWN_GUIDS = {
    "008ca0b1-55b4-4c56-b8a8-4de4b299d3be": "Account Pictures",
    "00bcfc5a-ed94-4e48-96a1-3f6217f21990": "RoamingTiles",
    "00c6d95f-329c-409a-81d7-c46c66ea7f33": "Default Location",
    "00f2886f-cd64-4fc9-8ec5-30ef6cdbe8c3": "Scanners and Cameras",
    "0139d44e-6afe-49f2-8690-3dafcae6ffb8": "Programs",
    "0142e4d0-fb7a-11dc-ba4a-000ffe7ab428": "Biometric Devices",
    "018d5c66-4533-4307-9b53-224de2ed1fe6": "OneDrive",
    "025a5937-a6be-4686-a844-36fe4bec8b6d": "Power Options",
    "031e4825-7b94-4dc3-b131-e946b44c8dd5": "Libraries",
    "04731b67-d933-450a-90e6-4acd2e9408fe": "Search Folder",
    "0482af6c-08f1-4c34-8c90-e17ec98b1e17": "Public Account Pictures",
    "054fae61-4dd8-4787-80b6-090220c4b700": "GameExplorer",
    "05d7b0f4-2121-4eff-bf6b-ed3f69b894d9": "Taskbar (NotificationAreaIcons)",
    "0762d272-c50a-4bb0-a382-697dcd729b80": "Users",
    "087da31b-0dd3-4537-8e23-64a18591f88b": "Windows Security Center",
    "0907616e-f5e6-48d8-9d61-a91c3d28106d": "Hyper-V Remote File Browsing",
    "0ac0837c-bbf8-452a-850d-79d08e667ca7": "Computer",
    "0afaced1-e828-11d1-9187-b532f1e9575d": "Folder Shortcut",
    "0b2baaeb-0042-4dca-aa4d-3ee8648d03e5": "Pictures Library",
    "0c15d503-d017-47ce-9016-7b3f978721cc": "Portable Device Values",
    "0c39a5cf-1a7a-40c8-ba74-8900e6df5fcd": "Recent Items",
    "0cd7a5c0-9f37-11ce-ae65-08002b2e1262": "Cabinet File",
    "0d4c3db6-03a3-462f-a0e6-08924c41b5d4": "History",
    "0df44eaa-ff21-4412-828e-260a8728e7f1": "Taskbar and Start Menu",
    "0f214138-b1d3-4a90-bba9-27cbc0c5389a": "Sync Setup",
    "11016101-e366-4d22-bc06-4ada335c892b": "Internet Explorer History and Feeds Shell Data Source for Windows Search",
    "1206f5f1-0569-412c-8fec-3204630dfb70": "Credential Manager",
    "13e7f612-f261-4391-bea2-39df4f3fa311": "Windows Desktop Search",
    "15ca69b3-30ee-49c1-ace1-6b5ec372afb5": "Sample Playlists",
    "15eae92e-f17a-4431-9f28-805e482dafd4": "Install New Programs ",
    "1723d66a-7a12-443e-88c7-05e1bfe79983": "Previous Versions Delegate Folder",
    "1777f761-68ad-4d8a-87bd-30b759fa33dd": "Favorites",
    "17cd9488-1228-4b2f-88ce-4298e93e0966": "Default Programs",
    "18989b1d-99b5-455b-841c-ab7c74e4ddfc": "Videos",
    "190337d1-b8ca-4121-a639-6d472d16972a": "Search Results",
    "1a6fdba2-f42d-4358-a798-b74d745926c5": "Recorded TV",
    "1a9ba3a0-143a-11cf-8350-444553540000": "Shell Favorite Folder",
    "1ac14e77-02e7-4e5d-b744-2eb1ae5198b7": "System32",
    "1b3ea5dc-b587-4786-b4ef-bd1dc332aeae": "Libraries",
    "1cf1260c-4dd0-4ebb-811f-33c572699fde": "Music",
    "1d2680c9-0e2a-469d-b787-065558bc7d43": "Fusion Cache",
    "1e87508d-89c2-42f0-8a7e-645a0f50ca58": "Applications",
    "1f3427c8-5c10-4210-aa03-2ee45287d668": "User Pinned",
    "1f43a58c-ea28-43e6-9ec4-34574a16ebb7": "Windows Desktop Search MAPI Namespace Extension Class",
    "1f4de370-d627-11d1-ba4f-00a0c91eedba": "Search Results - Computers (Computer Search Results Folder, Network Computers)",
    "1fa9085f-25a2-489b-85d4-86326eedcd87": "Manage Wireless Networks",
    "208d2c60-3aea-1069-a2d7-08002b30309d": "My Network Places",
    "20d04fe0-3aea-1069-a2d8-08002b30309d": "My Computer",
    "2112ab0a-c86a-4ffe-a368-0de96e47012e": "Music",
    "21ec2020-3aea-1069-a2dd-08002b30309d": "Control Panel",
    "2227a280-3aea-1069-a2de-08002b30309d": "Printers",
    "22877a6d-37a1-461a-91b0-dbda5aaebc99": "Recent Places",
    "2400183a-6185-49fb-a2d8-4a392a602ba3": "Public Videos",
    "241d7c96-f8bf-4f85-b01f-e2b043341a4b": "Workspaces Center(Remote Application and Desktop Connections)",
    "24d89e24-2f19-4534-9dde-6a6671fbb8fe": "Documents",
    "2559a1f0-21d7-11d4-bdaf-00c04f60b9f0": "Search",
    "2559a1f1-21d7-11d4-bdaf-00c04f60b9f0": "Help and Support",
    "2559a1f2-21d7-11d4-bdaf-00c04f60b9f0": "Windows Security",
    "2559a1f3-21d7-11d4-bdaf-00c04f60b9f0": "Run...",
    "2559a1f4-21d7-11d4-bdaf-00c04f60b9f0": "Internet",
    "2559a1f5-21d7-11d4-bdaf-00c04f60b9f0": "E-mail",
    "2559a1f6-21d7-11d4-bdaf-00c04f60b9f0": "OEM link",
    "2559a1f7-21d7-11d4-bdaf-00c04f60b9f0": "Set Program Access and Defaults",
    "259ef4b1-e6c9-4176-b574-481532c9bce8": "Game Controllers",
    "267cf8a9-f4e3-41e6-95b1-af881be130ff": "Location Folder",
    "26ee0668-a00a-44d7-9371-beb064c98683": "Control Panel",
    "2728520d-1ec8-4c68-a551-316b684c4ea7": "Network Setup Wizard",
    "27e2e392-a111-48e0-ab0c-e17705a05f85": "WPD Content Type Folder",
    "28803f59-3a75-4058-995f-4ee5503b023c": "Bluetooth Devices",
    "289978ac-a101-4341-a817-21eba7fd046d": "Sync Center Conflict Folder",
    "289a9a43-be44-4057-a41b-587a76d7e7f9": "Sync Results",
    "289af617-1cc3-42a6-926c-e6a863f0e3ba": "DLNA Media Servers Data Source",
    "292108be-88ab-4f33-9a26-7748e62e37ad": "Videos library",
    "2965e715-eb66-4719-b53f-1672673bbefa": "Results Folder",
    "2a00375e-224c-49de-b8d1-440df7ef3ddc": "LocalizedResourcesDir",
    "2b0f765d-c0e9-4171-908e-08a611b84ff6": "Cookies",
    "2c36c0aa-5812-4b87-bfd0-4cd0dfb19b39": "Original Images",
    "2e9e59c0-b437-4981-a647-9c34b9b90891": "Sync Setup Folder",
    "2f6ce85c-f9ee-43ca-90c7-8a9bd53a2467": "File History Data Source",
    "3080f90d-d7ad-11d9-bd98-0000947b0257": "Show Desktop",
    "3080f90e-d7ad-11d9-bd98-0000947b0257": "Window Switcher",
    "3214fab5-9757-4298-bb61-92a9deaa44ff": "Public Music",
    "323ca680-c24d-4099-b94d-446dd2d7249e": "Common Places",
    "328b0346-7eaf-4bbe-a479-7cb88a095f5b": "Layout Folder",
    "335a31dd-f04b-4d76-a925-d6b47cf360df": "Backup and Restore Center",
    "339719b5-8c47-4894-94c2-d8f77add44a6": "Pictures",
    "33e28130-4e1e-4676-835a-98395c3bc3bb": "Pictures",
    "352481e8-33be-4251-ba85-6007caedcf9d": "Temporary Internet Files",
    "35786d3c-b075-49b9-88dd-029876e11c01": "Portable Devices",
    "36011842-dccc-40fe-aa3d-6177ea401788": "Documents Search Results",
    "36eef7db-88ad-4e81-ad49-0e313f0c35f8": "Windows Update",
    "374de290-123f-4565-9164-39c4925e467b": "Downloads",
    "37efd44d-ef8d-41b1-940d-96973a50e9e0": "Desktop Gadgets",
    "38a98528-6cbf-4ca9-8dc0-b1e1d10f7b1b": "Connect To",
    "3add1653-eb32-4cb0-bbd7-dfa0abb5acca": "Pictures",
    "3c5c43a3-9ce9-4a9b-9699-2ac0cf6cc4bf": "Configure Wireless Network",
    "3d644c9b-1fb8-4f30-9b45-f670235f79c0": "Public Downloads",
    "3e7efb4c-faf1-453d-89eb-56026875ef90": "Windows Marketplace",
    "3eb685db-65f9-4cf6-a03a-e3ef65729f3d": "RoamingAppData",
    "3f2a72a7-99fa-4ddb-a5a8-c604edf61d6b": "Music Library",
    "3f6bc534-dfa1-4ab4-ae54-ef25a74e0107": "System Restore",
    "3f98a740-839c-4af7-8c36-5badfb33d5fd": "Documents library",
    "4026492f-2f69-46b8-b9bf-5654fc07e423": "Windows Firewall",
    "40419485-c444-4567-851a-2dd7bfa1684d": "Phone and Modem",
    "418c8b64-5463-461d-88e0-75e2afa3c6fa": "Explorer Browser Results Folder",
    "4234d49b-0245-4df3-b780-3893943456e1": "Applications",
    "4336a54d-038b-4685-ab02-99bb52d3fb8b": "Samples",
    "43668bf8-c14e-49b2-97c9-747784d784b7": "Sync Center",
    "437ff9c0-a07f-4fa0-af80-84b6c6440a16": "Command Folder",
    "450d8fba-ad25-11d0-98a8-0800361b1103": "My Documents",
    "4564b25e-30cd-4787-82ba-39e73a750b14": "Recent Items Instance Folder",
    "45c6afa5-2c13-402f-bc5d-45cc8172ef6b": "Toshiba Bluetooth Stack",
    "46137b78-0ec3-426d-8b89-ff7c3a458b5e": "Network Neighborhood",
    "46e06680-4bf0-11d1-83ee-00a0c90dc849": "NETWORK_DOMAIN",
    "48daf80b-e6cf-4f4e-b800-0e69d84ee384": "Libraries",
    "48e7caab-b918-4e58-a94d-505519c795dc": "Start Menu Folder",
    "491e922f-5643-4af4-a7eb-4e7a138d8174": "Videos",
    "4bd8d571-6d19-48d3-be97-422220080e43": "Music",
    "4bfefb45-347d-4006-a5be-ac0cb0567192": "Conflicts",
    "4c5c32ff-bb9d-43b0-b5b4-2d72e54eaaa4": "Saved Games",
    "4d9f7874-4e0c-4904-967b-40b0d20c3e4b": "Internet",
    "4dcafe13-e6a7-4c28-be02-ca8c2126280d": "Pictures Search Results",
    "5224f545-a443-4859-ba23-7b5a95bdc8ef": "People Near Me",
    "52528a6b-b9e3-4add-b60d-588c2dba842d": "Homegroup",
    "52a4f021-7b75-48a9-9f6b-4b87a210bc8f": "Quick Launch",
    "5399e694-6ce5-4d6c-8fce-1d8870fdcba0": "Control Panel command object for Start menu and desktop",
    "54a754c0-4bf1-11d1-83ee-00a0c90dc849": "NETWORK_SHARE",
    "56784854-c6cb-462b-8169-88e350acb882": "Contacts",
    "58e3c745-d971-4081-9034-86e34b30836a": "Speech Recognition Options",
    "59031a47-3f72-44a7-89c5-5595fe6b30ee": "Shared Documents Folder (Users Files)",
    "5b3749ad-b49f-49c1-83eb-15370fbd4882": "TreeProperties",
    "5b934b42-522b-4c34-bbfe-37a3ef7b9c90": "This Device Folder",
    "5c4f28b5-f869-4e84-8e60-f11db97c5cc7": "Generic (All folder items)",
    "5cd7aee2-2219-4a67-b85d-6c9ce15660cb": "Programs",
    "5ce4a5e9-e4eb-479d-b89f-130c02886155": "DeviceMetadataStore",
    "5e6c858f-0e22-4760-9afe-ea3317b67173": "Profile",
    "5e8fc967-829a-475c-93ea-51fce6d9ffce": "RealPlayer Cloud",
    "5ea4f148-308c-46d7-98a9-49041b1dd468": "Mobility Center Control Panel",
    "5f4eab9a-6833-4f61-899d-31cf46979d49": "Generic library",
    "5fa947b5-650a-4374-8a9a-5efa4f126834": "OpenDrive",
    "5fa96407-7e77-483c-ac93-691d05850de8": "Videos",
    "5fcd4425-ca3a-48f4-a57c-b8a75c32acb1": "Hewlett-Packard Recovery (Protect.dll)",
    "60632754-c523-4b62-b45c-4172da012619": "User Accounts",
    "625b53c3-ab48-4ec1-ba1f-a1ef4146fc19": "Start Menu",
    "62ab5d82-fdc1-4dc3-a9dd-070d1d495d97": "ProgramData",
    "62d8ed13-c9d0-4ce8-a914-47dd628fb1b0": "Regional and Language Options",
    "631958a6-ad0f-4035-a745-28ac066dc6ed": "Videos Library",
    "6365d5a7-0f0d-45e5-87f6-0da56b6a4f7d": "Common Files",
    "63da6ec0-2e98-11cf-8d82-444553540000": "Microsoft FTP Folder",
    "640167b4-59b0-47a6-b335-a6b3c0695aea": "Portable Media Devices",
    "645ff040-5081-101b-9f08-00aa002f954e": "Recycle bin",
    "64693913-1c21-4f30-a98f-4e52906d3b56": "App Instance Folder",
    "67718415-c450-4f3c-bf8a-b487642dc39b": "Windows Features",
    "6785bfac-9d2d-4be5-b7e2-59937e8fb80a": "Other Users Folder",
    "679f85cb-0220-4080-b29b-5540cc05aab6": "Home Folder",
    "67ca7650-96e6-4fdd-bb43-a8e774f73a57": "Home Group Control Panel (Home Group)",
    "692f0339-cbaa-47e6-b5b5-3b84db604e87": "Extensions Manager Folder",
    "69d2cf90-fc33-4fb7-9a0c-ebb0f0fcb43c": "Slide Shows",
    "6c8eec18-8d75-41b2-a177-8831d59d2d50": "Mouse",
    "6dfd7c5c-2451-11d3-a299-00c04f8ef6af": "Folder Options",
    "6f0cd92b-2e97-45d1-88ff-b0d186b8dedd": "Network Connections",
    "7007acc7-3202-11d1-aad2-00805fc1270e": "Network Connections",
    "708e1662-b832-42a8-bbe1-0a77121e3908": "Tree property value folder",
    "71689ac1-cc88-45d0-8a22-2943c3e7dfb3": "Music Search Results",
    "71d99464-3b6b-475c-b241-e15883207529": "Sync Results Folder",
    "724ef170-a42d-4fef-9f26-b60e846fba4f": "Administrative tools",
    "725be8f7-668e-4c7b-8f90-46bdb0936430": "Keyboard",
    "72b36e70-8700-42d6-a7f7-c9ab3323ee51": "Search Connector Folder",
    "74246bfc-4c96-11d0-abef-0020af6b0b7a": "Device Manager",
    "767e6811-49cb-4273-87c2-20f355e1085b": "Camera Roll",
    "76fc4e2d-d6ad-4519-a663-37bd56068185": "Printers",
    "78cb147a-98ea-4aa6-b0df-c8681f69341c": "Windows CardSpace",
    "78f3955e-3b90-4184-bd14-5397c15f1efc": "Performance Information and Tools",
    "7a979262-40ce-46ff-aeee-7884ac3b6136": "Add Hardware",
    "7a9d77bd-5403-11d2-8785-2e0420524153": "User Accounts (Users and Passwords)",
    "7b0db17d-9cd2-4a93-9733-46cc89022e7c": "Documents",
    "7b396e54-9ec5-4300-be0a-2482ebae1a26": "Gadgets",
    "7b81be6a-ce2b-4676-a29e-eb907a5126c5": "Programs and Features",
    "7bd29e00-76c1-11cf-9dd0-00a0c9034933": "Temporary Internet Files",
    "7bd29e01-76c1-11cf-9dd0-00a0c9034933": "Temporary Internet Files",
    "7be9d83c-a729-4d97-b5a7-1b7313c39e0a": "Programs Folder",
    "7c5a40ef-a0fb-4bfc-874a-c0f2e0b9fa8e": "Program Files",
    "7d1d3a04-debb-4115-95cf-2f29da2920da": "Searches",
    "7d49d726-3c21-4f05-99aa-fdc2c9474656": "Documents",
    "7e636bfe-dfa9-4d5e-b456-d7b39851d8a9": "Templates",
    "7fde1a1e-8b31-49a5-93b8-6be14cfa4943": "Generic Search Results",
    "80213e82-bcfd-4c4f-8817-bb27601267a9": "Compressed Folder (zip folder)",
    "8060b2e3-c9d7-4a5d-8c6b-ce8eba111328": "Proximity CPL",
    "80f3f1d5-feca-45f3-bc32-752c152e456e": "Tablet PC Settings",
    "82a5ea35-d9cd-47c5-9629-e15d2f714e6e": "CommonStartup",
    "82a74aeb-aeb4-465c-a014-d097ee346d63": "Control Panel",
    "82ba0782-5b7a-4569-b5d7-ec83085f08cc": "TopViews",
    "8343457c-8703-410f-ba8b-8b026e431743": "Feedback Tool",
    "859ead94-2e85-48ad-a71a-0969cb56a6cd": "Sample Videos",
    "85bbd920-42a0-1069-a2e4-08002b30309d": "Briefcase",
    "863aa9fd-42df-457b-8e4d-0de1b8015c60": "Remote Printers",
    "865e5e76-ad83-4dca-a109-50dc2113ce9a": "Programs Folder and Fast Items",
    "871c5380-42a0-1069-a2ea-08002b30309d": "Internet Explorer (Homepage)",
    "87630419-6216-4ff8-a1f0-143562d16d5c": "Mobile Broadband Profile Settings Editor",
    "877ca5ac-cb41-4842-9c69-9136e42d47e2": "File Backup Index",
    "87d66a43-7b11-4a28-9811-c86ee395acf7": "Indexing Options",
    "88c6c381-2e85-11d0-94de-444553540000": "ActiveX Cache Folder",
    "896664f7-12e1-490f-8782-c0835afd98fc": "Libraries delegate folder that appears in Users Files Folder",
    "8983036c-27c0-404b-8f08-102d10dcfd74": "SendTo",
    "89d83576-6bd1-4c86-9454-beb04e94c819": "MAPI Folder",
    "8ad10c31-2adb-4296-a8f7-e4701232c972": "Resources",
    "8e74d236-7f35-4720-b138-1fed0b85ea75": "OneDrive",
    "8e908fc9-becc-40f6-915b-f4ca0e70d03d": "Network and Sharing Center",
    "8fd8b88d-30e1-4f25-ac2b-553d3d65f0ea": "DXP",
    "905e63b6-c1bf-494e-b29c-65b732d3d21a": "Program Files",
    "9113a02d-00a3-46b9-bc5f-9c04daddd5d7": "Enhanced Storage Data Source",
    "9274bd8d-cfd1-41c3-b35e-b13f55a758f4": "Printer Shortcuts",
    "93412589-74d4-4e4e-ad0e-e0cb621440fd": "Font Settings",
    "9343812e-1c37-4a49-a12e-4b2d810d956b": "Search Home",
    "94d6ddcc-4a68-4175-a374-bd584a510b78": "Music",
    "96437431-5a90-4658-a77c-25478734f03e": "Server Manager",
    "96ae8d84-a250-4520-95a5-a47a7e3c548b": "Parental Controls",
    "978e0ed7-92d6-4cec-9b59-3135b9c49ccf": "Music library",
    "98d99750-0b8a-4c59-9151-589053683d73": "Windows Search Service Media Center Namespace Extension Handler",
    "98ec0e18-2098-4d44-8644-66979315a281": "Microsoft Office Outlook",
    "98f275b4-4fff-11e0-89e2-7b86dfd72085": "Start Menu Launcher Provider Folder",
    "992cffa0-f557-101a-88ec-00dd010ccc48": "Network Connections",
    "9a096bb5-9dc3-4d1c-8526-c3cbf991ea4e": "Internet Explorer RSS Feeds Folder",
    "9b74b6a3-0dfd-4f11-9e78-5f7800f2e772": "The user's username (%USERNAME%)",
    "9c60de1e-e5fc-40f4-a487-460851a8d915": "AutoPlay",
    "9c73f5e5-7ae7-4e32-a8e8-8d23b85255bf": "Sync Center",
    "9db7a13c-f208-4981-8353-73cc61ae2783": "Previous Versions",
    "9e3995ab-1f9c-4f13-b827-48b24b6c7174": "User Pinned",
    "9e52ab10-f80d-49df-acb8-4330f5687855": "CDBurning",
    "9f433b7c-5f96-4ce1-ac28-aeaa1cc04d7c": "Security Center",
    "9fe63afd-59cf-4419-9775-abcc3849f861": "System Recovery",
    "a00ee528-ebd9-48b8-944a-8942113d46ac": "Start Menu Commanding Provider Folder",
    "a0275511-0e86-4eca-97c2-ecd8f1221d08": "Infrared",
    "a0953c92-50dc-43bf-be83-3742fed03c9c": "Videos",
    "a302545d-deff-464b-abe8-61c8648d939b": "Libraries",
    "a304259d-52b8-4526-8b1a-a1d6cecc8243": "iSCSI Initiator",
    "a305ce99-f527-492b-8b1a-7e76fa98d6e4": "Installed Updates",
    "a3918781-e5f2-4890-b3d9-a7e54332328c": "Application Shortcuts",
    "a3c3d402-e56c-4033-95f7-4885e80b0111": "Previous Versions Results Delegate Folder",
    "a3dd4f92-658a-410f-84fd-6fbbbef2fffe": "Internet Options",
    "a4115719-d62e-491d-aa7c-e74b8be3b067": "Start Menu",
    "a5110426-177d-4e08-ab3f-785f10b4439c": "Sony Ericsson File Manager",
    "a520a1a4-1780-4ff6-bd18-167343c5af16": "AppDataLow",
    "a52bba46-e9e1-435f-b3d9-28daa648c0f6": "OneDrive",
    "a5a3563a-5755-4a6f-854e-afa3230b199f": "Library Folder",
    "a5e46e3a-8849-11d1-9d8c-00c04fc99d61": "Microsoft Browser Architecture",
    "a63293e8-664e-48db-a079-df759e0509f7": "Templates",
    "a6482830-08eb-41e2-84c1-73920c2badb9": "Removable Storage Devices",
    "a75d362e-50fc-4fb7-ac2c-a8beaa314493": "SidebarParts",
    "a77f5d77-2e2b-44c3-a6a2-aba601054a51": "Programs",
    "a8a91a66-3a7d-4424-8d24-04e180695c7a": "Device Center(Devices and Printers)",
    "a8cdff1c-4878-43be-b5fd-f8091c1c60d0": "Documents",
    "a990ae9f-a03b-4e80-94bc-9912d7504104": "Pictures",
    "aaa8d5a5-f1d6-4259-baa8-78e7ef60835e": "RoamedTileImages",
    "ab4f43ca-adcd-4384-b9af-3cecea7d6544": "Sitios Web",
    "ab5fb87b-7ce2-4f83-915d-550846c9537b": "Camera Roll",
    "ae50c081-ebd2-438a-8655-8a092e34987a": "Recent Items",
    "aee2420f-d50e-405c-8784-363c582bf45a": "Device Pairing Folder",
    "afdb1f70-2a4c-11d2-9039-00c04f8eeb3e": "Offline Files Folder",
    "b155bdf8-02f0-451e-9a26-ae317cfd7779": "Delegate folder that appears in Computer",
    "b250c668-f57d-4ee1-a63c-290ee7d1aa1f": "Sample Music",
    "b28aa736-876b-46da-b3a8-84c5e30ba492": "Web sites",
    "b2952b16-0e07-4e5a-b993-58c52cb94cae": "DB Folder",
    "b2c761c6-29bc-4f19-9251-e6195265baf1": "Color Management",
    "b3690e58-e961-423b-b687-386ebfd83239": "Pictures folder",
    "b4bfcc3a-db2c-424c-b029-7fe99a87c641": "Desktop",
    "b4fb3f98-c1ea-428d-a78a-d1f5659cba93": "Other Users Folder",
    "b5947d7f-b489-4fde-9e77-23780cc610d1": "Virtual Machines",
    "b689b0d0-76d3-4cbb-87f7-585d0e0ce070": "Games folder",
    "b6ebfb86-6907-413c-9af7-4fc2abf07cc5": "Public Pictures",
    "b7534046-3ecb-4c18-be4e-64cd4cb7d6ac": "Recycle Bin",
    "b7bede81-df94-4682-a7d8-57a52620b86f": "Screenshots",
    "b94237e7-57ac-4347-9151-b08c6c32d1f7": "CommonTemplates",
    "b97d20bb-f46a-4c97-ba10-5e3608430854": "Startup",
    "b98a2bea-7d42-4558-8bd1-832f41bac6fd": "Backup And Restore (Backup and Restore Center)",
    "bb06c0e4-d293-4f75-8a90-cb05b6477eee": "System",
    "bb64f8a7-bee7-4e1a-ab8d-7d8273f7fdb6": "Action Center",
    "bc476f4c-d9d7-4100-8d4e-e043f6dec409": "Microsoft Browser Architecture",
    "bc48b32f-5910-47f5-8570-5074a8a5636a": "Sync Results Delegate Folder",
    "bcb5256f-79f6-4cee-b725-dc34e402fd46": "ImplicitAppShortcuts",
    "bcbd3057-ca5c-4622-b42d-bc56db0ae516": "Programs",
    "bd7a2e7b-21cb-41b2-a086-b309680c6b7e": "Client Side Cache Folder",
    "bd84b380-8ca2-1069-ab1d-08000948f534": "Microsoft Windows Font Folder",
    "bd85e001-112e-431e-983b-7b15ac09fff1": "RecordedTV",
    "bdbe736f-34f5-4829-abe8-b550e65146c4": "TopViews",
    "bdeadf00-c265-11d0-bced-00a0c90ab50f": "Web Folders",
    "be122a0e-4503-11da-8bde-f66bad1e3f3a": "Windows Anytime Upgrade",
    "bf782cc9-5a52-4a17-806c-2a894ffeeac5": "Language Settings",
    "bfb9d5e0-c6a9-404c-b2b2-ae6db6af4968": "Links",
    "c0542a90-4bf0-11d1-83ee-00a0c90dc849": "NETWORK_SERVER",
    "c1bae2d0-10df-4334-bedd-7aa20b227a9d": "Common OEM Links",
    "c1f8339f-f312-4c97-b1c6-ecdf5910c5c0": "Pictures library",
    "c291a080-b400-4e34-ae3f-3d2b9637d56c": "UNCFAT IShellFolder Class",
    "c2b136e2-d50e-405c-8784-363c582bf43e": "Device Center Initialization",
    "c4900540-2379-4c75-844b-64e6faf8716b": "Sample Pictures",
    "c4aa340d-f20f-4863-afef-f87ef2e6ba25": "Public Desktop",
    "c4d98f09-6124-4fe0-9942-826416082da9": "Users libraries",
    "c555438b-3c23-4769-a71f-b6d3d9b6053a": "Display",
    "c57a6066-66a3-4d91-9eb9-41532179f0a5": "Application Suggested Locations",
    "c58c4893-3be0-4b45-abb5-a63e4b8c8651": "Troubleshooting",
    "c5abbf53-e17f-4121-8900-86626fc2c973": "Network Shortcuts",
    "c870044b-f49e-4126-a9c3-b52a1ff411e8": "Ringtones",
    "cac52c1a-b53d-4edc-92d7-6b2e8ac19434": "Games",
    "cb1b7f8c-c50a-4176-b604-9e24dee8d4d1": "Welcome Center",
    "cce6191f-13b2-44fa-8d14-324728beef2c": "{Unknown CSIDL}",
    "d0384e7d-bac3-4797-8f14-cba229b392b5": "Administrative Tools",
    "d17d1d6d-cc3f-4815-8fe3-607e7d5d10b3": "Text to Speech",
    "d2035edf-75cb-4ef1-95a7-410d9ee17170": "DLNA Content Directory Data Source",
    "d20beec4-5ca8-4905-ae3b-bf251ea09b53": "Network",
    "d20ea4e1-3957-11d2-a40b-0c5020524152": "Fonts",
    "d20ea4e1-3957-11d2-a40b-0c5020524153": "Administrative Tools",
    "d24f75aa-4f2b-4d07-a3c4-469b3d9030c4": "Offline Files",
    "d34a6ca6-62c2-4c34-8a7c-14709c1ad938": "Common Places FS Folder",
    "d426cfd0-87fc-4906-98d9-a23f5d515d61": "Windows Search Service Outlook Express Protocol Handler",
    "d4480a50-ba28-11d1-8e75-00c04fa31a86": "Add Network Place",
    "d450a8a1-9568-45c7-9c0e-b4f9fb4537bd": "Installed Updates",
    "d555645e-d4f8-4c29-a827-d93c859c4f2a": "Ease of Access",
    "d5b1944e-db4e-482e-b3f1-db05827f0978": "Softex OmniPass Encrypted Folder",
    "d6277990-4c6a-11cf-8d87-00aa0060f5bf": "Scheduled Tasks",
    "d65231b0-b2f1-4857-a4ce-a8e7c6ea7d27": "System32",
    "d8559eb9-20c0-410e-beda-7ed416aecc2a": "Windows Defender",
    "d9dc8a3b-b784-432e-a781-5a1130a75963": "History",
    "d9ef8727-cac2-4e60-809e-86f80a666c91": "Secure Startup (BitLocker Drive Encryption)",
    "da3f6866-35fe-4229-821a-26553a67fc18": "General (Generic) library",
    "daf95313-e44d-46af-be1b-cbacea2c3065": "Start Menu Provider Folder",
    "de2b70ec-9bf7-4a93-bd3d-243f7881d492": "Contacts",
    "de61d971-5ebc-4f02-a3a9-6c82895e5c04": "AddNewPrograms",
    "de92c1c7-837f-4f69-a3bb-86e631204a23": "Playlists",
    "de974d24-d9c6-4d3e-bf91-f4455120b917": "Common Files",
    "debf2536-e1a8-4c59-b6a2-414586476aea": "GameExplorer",
    "df7266ac-9274-4867-8d55-3bd661de872d": "Programs and Features",
    "dfdf76a2-c82a-4d63-906a-5644ac457385": "Public",
    "dffacdc5-679f-4156-8947-c5c76bc0b67f": "Delegate folder that appears in Users Files Folder",
    "e17d4fc0-5564-11d1-83f2-00a0c90dc849": "Search Results Folder",
    "e211b736-43fd-11d1-9efb-0000f8757fcd": "Scanners and Cameras",
    "e2e7934b-dce5-43c4-9576-7fe4f75e7480": "Date and Time",
    "e345f35f-9397-435c-8f95-4e922c26259e": "Start Menu Path Complete Provider Folder",
    "e413d040-6788-4c22-957e-175d1c513a34": "Sync Center Conflict Delegate Folder",
    "e555ab60-153b-4d17-9f04-a5fe99fc15ec": "Ringtones",
    "e773f1af-3a65-4866-857d-846fc9c4598a": "Shell Storage Folder Viewer",
    "e7de9b1a-7533-4556-9484-b26fb486475e": "Network Map",
    "e7e4bc40-e76a-11ce-a9bb-00aa004ae837": "Shell DocObject Viewer",
    "e88dcce0-b7b3-11d1-a9f0-00aa0060fa31": "Compressed Folder",
    "e95a4861-d57a-4be1-ad0f-35267e261739": "Windows Side Show",
    "e9950154-c418-419e-a90a-20c5287ae24b": "Location and Other Sensors",
    "ea25fbd7-3bf7-409e-b97f-3352240903f4": "Videos Search Results",
    "ecdb0924-4208-451e-8ee0-373c0956de16": "Work Folders",
    "ed228fdf-9ea8-4870-83b1-96b02cfe0d52": "My Games",
    "ed4824af-dce4-45a8-81e2-fc7965083634": "Public Documents",
    "ed50fc29-b964-48a9-afb3-15ebb9b97f36": "PrintHood delegate folder",
    "ed7ba470-8e54-465e-825c-99712043e01c": "All Tasks",
    "ed834ed6-4b5a-4bfe-8f11-a626dcb6a921": "Personalization Control Panel",
    "edc978d6-4d53-4b2f-a265-5805674be568": "Stream Backed Folder",
    "ee32e446-31ca-4aba-814f-a5ebd2fd6d5e": "Offline Files",
    "f02c1a0d-be21-4350-88b0-7367fc96ef3c": "Network",
    "f0d63f85-37ec-4097-b30d-61b4a8917118": "Photo Stream",
    "f1390a9a-a3f4-4e5d-9c5f-98f3bd8d935c": "Sync Setup Delegate Folder",
    "f1b32785-6fba-4fcf-9d55-7b8e7f157091": "LocalAppData",
    "f2ddfc82-8f12-4cdd-b7dc-d4fe1425aa4d": "Sound",
    "f38bf404-1d43-42f2-9305-67de0b28fc23": "Windows",
    "f3ce0f7c-4901-4acc-8648-d5d44b04ef8f": "Users Files",
    "f3f5824c-ad58-4728-af59-a1ebe3392799": "Sticky Notes Namespace Extension for Windows Desktop Search",
    "f5175861-2688-11d0-9c5e-00aa00a45957": "Subscription Folder",
    "f6b6e965-e9b2-444b-9286-10c9152edbc5": "History Vault",
    "f7f1ed05-9f6d-47a2-aaae-29d317c6f066": "Common Files",
    "f82df8f7-8b9f-442e-a48c-818ea735ff9b": "Pen and Input Devices",
    "f8c2ab3b-17bc-41da-9758-339d7dbf2d88": "Previous Versions Results Folder",
    "f90c627b-7280-45db-bc26-cce7bdd620a4": "All Tasks",
    "f942c606-0914-47ab-be56-1321b8035096": "Storage Spaces",
    "fb0c9c8a-6c50-11d1-9f1d-0000f8757fcd": "Scanners & Cameras",
    "fbb3477e-c9e4-4b3b-a2ba-d3f5d3cd46f9": "Documents Library",
    "fc9fb64a-1eb2-4ccf-af5e-1a497a9b5c2d": "My sharing folders",
    "fcfeecae-ee1b-4849-ae50-685dcf7717ec": "Problem Reports and Solutions",
    "fd228cb7-ae11-4ae3-864c-16f3910ab8fe": "Fonts",
    "fdd39ad0-238f-46af-adb4-6c85480369c7": "Documents",
    "fe1290f0-cfbd-11cf-a330-00aa00c16e65": "Directory",
    "ff393560-c2a7-11cf-bff4-444553540000": "History",
}


def _dos_datetime(raw: bytes) -> Optional[str]:
    """4-byte MS-DOS date+time (little-endian date word, then time word) -> ISO UTC."""
    if len(raw) < 4:
        return None
    date_word, time_word = struct.unpack_from("<HH", raw, 0)
    if date_word == 0 and time_word == 0:
        return None
    day = date_word & 0x1F
    month = (date_word >> 5) & 0x0F
    year = ((date_word >> 9) & 0x7F) + 1980
    second = (time_word & 0x1F) * 2
    minute = (time_word >> 5) & 0x3F
    hour = (time_word >> 11) & 0x1F
    try:
        return datetime(year, month, day, hour, minute, second, tzinfo=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return None


def _guid_from_bytes(raw: bytes) -> Optional[str]:
    """16-byte mixed-endian Windows GUID -> string."""
    if len(raw) < 16:
        return None
    d1, d2, d3 = struct.unpack_from("<IHH", raw, 0)
    d4 = raw[8:16]
    return f"{d1:08x}-{d2:04x}-{d3:04x}-{d4[0]:02x}{d4[1]:02x}-" + d4[2:8].hex()


def _decode_extension_beef0004(buf: bytes, item_off: int, item_size: int) -> tuple[Optional[str], Optional[str], Optional[str]]:
    """0xbeef0004 file-entry extension -> (created, accessed, long_name).

    Layout (libfwsi "File entry extension block"): size(2) version(2)
    signature(4) created(4) accessed(4) long-name offset(2), then
    version>=7: 2+8+8 bytes, version>=3: 2, version>=9: 4, version>=8: 4,
    then the long name (null-terminated UTF-16LE). Version 8 is Windows 7/
    2008/8.0 and 9 is 8.1/10; skipping only the version-7 fields put every
    Windows 7+ long name past the read point, so the 8.3 short name was
    reported instead.
    """
    ext_offset_field = item_off + item_size - 2
    if ext_offset_field < item_off or ext_offset_field + 2 > len(buf):
        return None, None, None
    ext_off = struct.unpack_from("<H", buf, ext_offset_field)[0]
    if ext_off <= 0 or ext_off >= item_size:
        return None, None, None

    base = item_off + ext_off
    if base + 18 > len(buf):
        return None, None, None
    try:
        ext_size, ext_version = struct.unpack_from("<HH", buf, base)
    except struct.error:
        return None, None, None
    if ext_size < 18 or base + ext_size > len(buf):
        return None, None, None

    created = _dos_datetime(buf[base + 8: base + 12])
    accessed = _dos_datetime(buf[base + 12: base + 16])

    off = 18
    if ext_version >= 7:
        off += 2 + 8 + 8
    if ext_version >= 3:
        off += 2
    if ext_version >= 9:
        off += 4
    if ext_version >= 8:
        off += 4

    long_name = None
    if base + off < base + ext_size:
        raw = buf[base + off: base + ext_size]
        end = raw.find(b"\x00\x00")
        if end != -1 and end % 2 != 0:
            end += 1
        try:
            long_name = (raw[:end] if end != -1 else raw).decode("utf-16-le", errors="replace").rstrip("\x00") or None
        except Exception:  # noqa: BLE001
            long_name = None

    return created, accessed, long_name


def _decode_shell_item(buf: bytes, off: int) -> Optional[dict]:
    """Decode one shell item at `off`; None at a terminator or truncated item. Never raises."""
    if off + 3 > len(buf):
        return None
    size = struct.unpack_from("<H", buf, off)[0]
    if size == 0 or off + size > len(buf) or size < 3:
        return None
    type_code = buf[off + 2]

    item_kind = "unknown"
    name: Optional[str] = None
    modified: Optional[str] = None
    created: Optional[str] = None
    accessed: Optional[str] = None

    try:
        if type_code == 0x1F:  # folder
            item_kind = "folder"
            if size >= 20:
                guid = _guid_from_bytes(buf[off + 4: off + 20])
                if guid:
                    name = "{%s}" % _KNOWN_GUIDS.get(guid, guid)

        elif type_code & 0x70 == 0x20:  # volume; bit 0x01 = has name
            item_kind = "volume"
            if type_code & 0x01 and size >= 23:
                raw_name = buf[off + 3: off + 23]
                name = raw_name.split(b"\x00", 1)[0].decode("ascii", errors="replace") or None
            elif size >= 20:
                guid = _guid_from_bytes(buf[off + 4: off + 20])
                if guid:
                    name = "{%s}" % _KNOWN_GUIDS.get(guid, guid)

        elif type_code & 0x70 == 0x30:  # file/directory entry; 0x01 = directory, 0x04 = unicode
            item_kind = "directory_entry" if type_code & 0x01 else "file_entry"
            if size >= 14:
                modified = _dos_datetime(buf[off + 8: off + 12])
                raw = buf[off + 14: off + size]
                if type_code & 0x04:
                    end = raw.find(b"\x00\x00")
                    if end != -1 and end % 2 != 0:
                        end += 1
                    primary = raw[:end] if end != -1 else raw
                    name = primary.decode("utf-16-le", errors="replace").rstrip("\x00") or None
                else:
                    end = raw.find(b"\x00")
                    primary = raw[:end] if end != -1 else raw
                    name = primary.decode("ascii", errors="replace") or None

                created, accessed, long_name = _decode_extension_beef0004(buf, off, size)
                if long_name:
                    name = long_name

        elif type_code & 0x70 == 0x40:  # network location
            item_kind = "network_location"
            if size >= 6:
                raw = buf[off + 5: off + size]
                end = raw.find(b"\x00")
                name = (raw[:end] if end != -1 else raw).decode("ascii", errors="replace") or None

        else:
            item_kind = "unknown_0x%02x" % type_code

    except (struct.error, IndexError, UnicodeDecodeError) as exc:  # noqa: BLE001
        log.debug("Could not fully decode shell item type 0x%02x @ %d: %s", type_code, off, exc)

    return {
        "size": size,
        "type_code": type_code,
        "item_kind": item_kind,
        "name": name,
        "modified": modified,
        "created": created,
        "accessed": accessed,
    }


def _iter_shell_items(buf, start: int = 0):
    """Yield shell items back to back from `start`, advancing by each item's size."""
    off = start
    while True:
        item = _decode_shell_item(buf, off)
        if item is None:
            return
        yield item
        off += item["size"]


def _join_path(prefix: str, component: str) -> str:
    """Join with one backslash (volume names already end in one)."""
    return prefix.rstrip(chr(92)) + "\\" + component



def _pidl_path(buf: bytes, start: int = 0) -> Optional[str]:
    """Shell item ID list -> joined path of the items' names."""
    path = ""
    for item in _iter_shell_items(buf, start):
        if not item["name"]:
            continue  # nameless items (e.g. type 0x00) add nothing to the path, as in RegRipper comdlg32.pl
        path = _join_path(path, item["name"]) if path else item["name"]
    return path or None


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
    """Generic 'every value under this key, verbatim' dump -- same shape
    as autostart_parser.py's own helper, duplicated locally rather than
    imported, matching this project's one-parser-one-file independence
    (no cross-parser utils module)."""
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


def _key_time(key) -> Optional[str]:
    try:
        return key.timestamp().strftime("%Y-%m-%dT%H:%M:%SZ")
    except Exception:  # noqa: BLE001
        return None


def _value(key, name: str):
    try:
        return key.value(name).value()
    except (Registry.RegistryValueNotFoundException, Registry.RegistryKeyNotFoundException):
        return None


def _subkeys_of(key) -> list:
    try:
        return list(key.subkeys())
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not enumerate subkeys under %s: %s", key.path(), exc)
        return []


# Things the user did; the rest (policies, proxy, zones) is configuration
# (see docs/REFERENCE.md, "A record's shape").
_EVENT_TYPES = {
    "user_activity:mountpoints2", "user_activity:typed_path", "user_activity:feature_usage",
    "user_activity:recent_app", "user_activity:recent_app_item", "user_activity:acmru",
    "user_activity:ie_typed_url", "user_activity:edge_legacy_typed_url",
    "user_activity:userassist", "user_activity:recent_doc", "user_activity:wordwheel_query",
    "user_activity:comdlg32", "user_activity:map_network_drive_mru", "user_activity:feature_usage_created",
    "user_activity:jumplist_data", "user_activity:logon_stats_event",
    "user_activity:audio_policy_app", "user_activity:intellipoint_app",
}


def _record(artifact_type: str, computer_name, user, source_path: str, data: dict, timestamp=None,
            timestamp_desc: Optional[str] = None) -> dict:
    """A timestamp passed without timestamp_desc is a key's last write;
    a config record with none is timed by its key_last_write_time."""
    if timestamp is None and artifact_type not in _EVENT_TYPES and data.get("key_last_write_time"):
        timestamp = data["key_last_write_time"]
    if timestamp and not timestamp_desc:
        timestamp_desc = "Key Last Written"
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


def _parse_mountpoints2(registry, computer_name, user, source_path: str) -> list[dict]:
    key = _open_key(registry, _MOUNTPOINTS2_PATH)
    if key is None:
        return []
    try:
        subkeys = list(key.subkeys())
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not enumerate MountPoints2 subkeys: %s", exc)
        return []

    records: list[dict] = []
    for subkey in subkeys:
        try:
            name = subkey.name()
        except Exception as exc:  # noqa: BLE001
            log.warning("Could not read a MountPoints2 subkey: %s", exc)
            continue
        timestamp = _key_time(subkey)
        # Classified by name as RegRipper's mp2.pl does: "{GUID}" volume,
        # "#..." remote share (##server#share), a letter for a drive.
        mount_type = "volume" if name.startswith("{") else "remote" if name.startswith("#") else "drive"
        data = {"key_path": f"{_MOUNTPOINTS2_PATH}\\{name}", "mount_identifier": name, "mount_type": mount_type, "label": _value(subkey, "_LabelFromReg"),
                "remote_path": name.replace("#", "\\") if mount_type == "remote" else None}
        if mount_type == "volume":
            try:
                guid = uuid.UUID(name)
                if guid.version == 1:  # RFC 4122 node, usually the MAC of the host that made it
                    data["volume_guid_node"] = ":".join(f"{guid.node:012X}"[i:i + 2] for i in range(0, 12, 2))
            except ValueError:
                pass
        records.append(_record(
            "user_activity:mountpoints2", computer_name, user, source_path,
            {**data, "values": _dump_key_values(subkey), "key_last_write_time": timestamp},
            timestamp=timestamp,
        ))
    return records


def _parse_typedpaths(registry, computer_name, user, source_path: str) -> list[dict]:
    key = _open_key(registry, _TYPEDPATHS_PATH)
    if key is None:
        return []
    timestamp = _key_time(key)
    records: list[dict] = []
    for v in key.values():
        # Windows reads REG_SZ up to the first NUL; text after it is left
        # over from an earlier, longer entry (testdc01 user2-a has three).
        raw = v.raw_data()
        text = raw.decode("utf-16-le", errors="replace") if isinstance(raw, (bytes, bytearray)) else str(raw)
        path, _, rest = text.partition("\x00")
        rest = rest.replace("\x00", "").strip() or None
        # Only url1, the most recent entry, is dated by the key's last write.
        records.append(_record(
            "user_activity:typed_path", computer_name, user, source_path,
            {"key_path": _TYPEDPATHS_PATH, "entry_name": v.name(), "path": path, "data_after_nul": rest,
             "key_last_write_time": timestamp},
            timestamp=timestamp if v.name() == "url1" else None,
        ))
    return records


def _parse_flat_named_values(
    registry, key_path: str, value_names: list[str], artifact_type: str, computer_name, user, source_path: str,
) -> list[dict]:
    key = _open_key(registry, key_path)
    if key is None:
        return []
    data: dict = {"key_path": key_path}
    found_any = False
    for name in value_names:
        try:
            data[name] = key.value(name).value()
            found_any = True
        except (Registry.RegistryValueNotFoundException, Registry.RegistryKeyNotFoundException):
            data[name] = None
    if not found_any:
        return []
    data["key_last_write_time"] = _key_time(key)
    return [_record(artifact_type, computer_name, user, source_path, data)]


def _parse_mru_tracking_policy(registry, computer_name, user, source_path: str) -> list[dict]:
    records: list[dict] = []
    for key_path, value_names in _MRU_TRACKING_LOCATIONS:
        records += _parse_flat_named_values(
            registry, key_path, value_names, "user_activity:mru_tracking_policy", computer_name, user, source_path,
        )
    return records


def _parse_audio_policy(registry, computer_name, user, source_path: str) -> list[dict]:
    """Per-application audio device settings: each subkey's default value is
    "{n}.<device>|<application>%b{GUID}" (mixer.pl's split)."""
    key = _open_key(registry, _AUDIO_POLICY_PATH)
    if key is None:
        return []
    records: list[dict] = []
    for sub in _subkeys_of(key):
        default = _value(sub, "")
        if not isinstance(default, str):
            continue
        device_part, _, app_part = default.partition("|")
        timestamp = _key_time(sub)
        records.append(_record("user_activity:audio_policy_app", computer_name, user, source_path, {
            "key_path": f"{_AUDIO_POLICY_PATH}\\{sub.name()}",
            "application": app_part.split("%b", 1)[0],
            "device": device_part.split("}.", 1)[1] if "}." in device_part else None,
            "value": default, "key_last_write_time": timestamp,
        }, timestamp=timestamp))
    return records


def _parse_search_scopes(registry, computer_name, user, source_path: str) -> list[dict]:
    key = _open_key(registry, _SEARCH_SCOPES_PATH)
    if key is None:
        return []
    default_scope = _value(key, "DefaultScope")
    records: list[dict] = []
    for sub in _subkeys_of(key):
        records.append(_record("user_activity:ie_search_scope", computer_name, user, source_path, {
            "key_path": f"{_SEARCH_SCOPES_PATH}\\{sub.name()}", "scope_id": sub.name(),
            "display_name": _value(sub, "DisplayName"), "url": _value(sub, "URL"),
            "is_default": sub.name().lower() == str(default_scope).lower(),
            "values": _dump_key_values(sub), "key_last_write_time": _key_time(sub),
        }))
    if default_scope is not None or not records:
        records.insert(0, _record("user_activity:ie_search_scopes", computer_name, user, source_path, {
            "key_path": _SEARCH_SCOPES_PATH, "default_scope": default_scope,
            "values": _dump_key_values(key), "key_last_write_time": _key_time(key),
        }))
    return records


def _parse_intellipoint_appspecific(registry, computer_name, user, source_path: str) -> list[dict]:
    """IntelliPoint mouse software's per-program settings. appspecific.pl
    decodes the Timestamp DWORD as a FILETIME's high 32 bits
    (getTime(0, Timestamp)); kept as decoded that way, with the raw value."""
    key = _open_key(registry, _INTELLIPOINT_APPSPECIFIC_PATH)
    if key is None:
        return []
    records: list[dict] = []
    for sub in _subkeys_of(key):
        raw = _value(sub, "Timestamp")
        timestamp = _key_time(sub)
        records.append(_record("user_activity:intellipoint_app", computer_name, user, source_path, {
            "key_path": f"{_INTELLIPOINT_APPSPECIFIC_PATH}\\{sub.name()}", "application": sub.name(),
            "timestamp_value": raw,
            "timestamp_value_decoded": _filetime_to_iso(raw << 32) if isinstance(raw, int) else None,
            "key_last_write_time": timestamp,
        }, timestamp=timestamp))
    return records


def _parse_device_display_objects(registry, computer_name, user, source_path: str) -> list[dict]:
    """Value names match a device's ContainerID in SYSTEM Enum\\USB (ddo.pl)."""
    key = _open_key(registry, _DEVICE_DISPLAY_OBJECTS_PATH)
    if key is None:
        return []
    values = _dump_key_values(key)
    if not values:
        return []
    return [_record("user_activity:device_display_objects", computer_name, user, source_path, {
        "key_path": _DEVICE_DISPLAY_OBJECTS_PATH, "values": values, "key_last_write_time": _key_time(key),
    })]


def _parse_feature_usage(registry, computer_name, user, source_path: str) -> list[dict]:
    key = _open_key(registry, _FEATURE_USAGE_PATH)
    if key is None:
        return []
    try:
        subkeys = list(key.subkeys())
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not enumerate FeatureUsage subkeys: %s", exc)
        return []

    records: list[dict] = []
    created = _filetime_to_iso(_value(key, "KeyCreationTime"))
    if created:
        records.append(_record(
            "user_activity:feature_usage_created", computer_name, user, source_path,
            {"key_path": _FEATURE_USAGE_PATH, "key_creation_time": created, "key_last_write_time": _key_time(key)},
        ))
    for subkey in subkeys:
        try:
            category = subkey.name()
        except Exception as exc:  # noqa: BLE001
            log.warning("Could not read a FeatureUsage subkey: %s", exc)
            continue
        values = _dump_key_values(subkey)
        if not values:
            continue
        timestamp = _key_time(subkey)
        records.append(_record(
            "user_activity:feature_usage", computer_name, user, source_path,
            {"key_path": f"{_FEATURE_USAGE_PATH}\\{category}", "category": category,
             "counts": {v["name"]: v["value"] for v in values}, "values": values,
             "key_last_write_time": timestamp},
            timestamp=timestamp,
        ))
    return records


def _parse_recent_apps(registry, computer_name, user, source_path: str) -> list[dict]:
    """Generic subkey dump, not specific named fields -- RecentApps'
    value-name-level structure (AppPath/LastAccessedTime/LaunchCount
    variants) wasn't confirmed with usable confidence across Windows 10
    builds; see module docstring."""
    key = _open_key(registry, _RECENT_APPS_PATH)
    if key is None:
        return []
    try:
        subkeys = list(key.subkeys())
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not enumerate RecentApps subkeys: %s", exc)
        return []

    records: list[dict] = []
    for subkey in subkeys:
        try:
            app_key = subkey.name()
        except Exception as exc:  # noqa: BLE001
            log.warning("Could not read a RecentApps subkey: %s", exc)
            continue
        # AppId, LastAccessedTime (REG_QWORD FILETIME) and LaunchCount, and
        # RecentItems\<GUID> Path/LastAccessedTime, as RegRipper recentapps.pl reads them.
        last = _filetime_to_iso(_value(subkey, "LastAccessedTime"))
        key_time = _key_time(subkey)
        app_id = _value(subkey, "AppId")
        records.append(_record(
            "user_activity:recent_app", computer_name, user, source_path,
            {"key_path": f"{_RECENT_APPS_PATH}\\{app_key}", "app_key": app_key, "app_id": app_id,
             "app_path": _value(subkey, "AppPath"),
             "last_accessed_time": last, "launch_count": _value(subkey, "LaunchCount"),
             "values": _dump_key_values(subkey), "key_last_write_time": key_time},
            timestamp=last or key_time, timestamp_desc="Last Accessed" if last else None,
        ))
        try:
            items = list(subkey.subkey("RecentItems").subkeys())
        except (Registry.RegistryKeyNotFoundException, Registry.RegistryValueNotFoundException):
            items = []
        for item in items:
            item_last = _filetime_to_iso(_value(item, "LastAccessedTime"))
            records.append(_record(
                "user_activity:recent_app_item", computer_name, user, source_path,
                {"key_path": f"{_RECENT_APPS_PATH}\\{app_key}\\RecentItems\\{item.name()}", "app_id": app_id,
                 "item_key": item.name(), "path": _value(item, "Path"),
                 "display_name": _value(item, "DisplayName"), "last_accessed_time": item_last,
                 "key_last_write_time": _key_time(item)},
                timestamp=item_last or _key_time(item), timestamp_desc="Last Accessed" if item_last else None,
            ))
    return records


def _parse_acmru(registry, computer_name, user, source_path: str) -> list[dict]:
    """Generic subkey dump -- ACMru's numeric category-code meanings
    (e.g. 5603/5604) weren't confirmed with usable confidence, so
    reported verbatim rather than translated; see module docstring."""
    key = _open_key(registry, _ACMRU_PATH)
    if key is None:
        return []
    try:
        subkeys = list(key.subkeys())
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not enumerate ACMru subkeys: %s", exc)
        return []

    records: list[dict] = []
    for subkey in subkeys:
        try:
            category_code = subkey.name()
        except Exception as exc:  # noqa: BLE001
            log.warning("Could not read an ACMru subkey: %s", exc)
            continue
        values = _dump_key_values(subkey)
        if not values:
            continue
        records.append(_record(
            "user_activity:acmru", computer_name, user, source_path,
            {"key_path": f"{_ACMRU_PATH}\\{category_code}", "category_code": category_code, "values": values,
             "key_last_write_time": _key_time(subkey)},
            timestamp=_key_time(subkey),
        ))
    return records


def _parse_typed_urls_family(
    registry, urls_path: str, time_path: Optional[str], visit_count_path: Optional[str],
    artifact_type: str, computer_name, user, source_path: str,
) -> list[dict]:
    """Shared shape for IE's and legacy Edge's TypedURLs -- 'url1',
    'url2', ... REG_SZ values (url1 = most recently typed, documented
    Windows behavior), each optionally paired with the same-numbered
    value in a companion TypedURLsTime (REG_BINARY FILETIME) and/or
    TypedURLsVisitCount (REG_DWORD) key."""
    urls_key = _open_key(registry, urls_path)
    if urls_key is None:
        return []

    times: dict[str, bytes] = {}
    if time_path is not None:
        time_key = _open_key(registry, time_path)
        if time_key is not None:
            try:
                for v in time_key.values():
                    times[v.name()] = v.raw_data()
            except Exception as exc:  # noqa: BLE001
                log.warning("Could not enumerate %s: %s", time_path, exc)

    visit_counts: dict[str, int] = {}
    if visit_count_path is not None:
        vc_key = _open_key(registry, visit_count_path)
        if vc_key is not None:
            try:
                for v in vc_key.values():
                    visit_counts[v.name()] = v.value()
            except Exception as exc:  # noqa: BLE001
                log.warning("Could not enumerate %s: %s", visit_count_path, exc)

    records: list[dict] = []
    urls_key_time = _key_time(urls_key)
    try:
        url_values = list(urls_key.values())
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not enumerate %s: %s", urls_path, exc)
        return []

    for v in url_values:
        try:
            entry_name = v.name()
            url = v.value()
        except Exception as exc:  # noqa: BLE001
            log.warning("Could not read a value under %s: %s", urls_path, exc)
            continue
        typed_time = _filetime_to_iso(times.get(entry_name))
        records.append(_record(
            artifact_type, computer_name, user, source_path,
            {
                "key_path": urls_path,
                "entry_name": entry_name,
                "url": url,
                "typed_time": typed_time,
                "visit_count": visit_counts.get(entry_name),
                "key_last_write_time": urls_key_time,
            },
            # TypedURLsTime when present; otherwise only url1, the most
            # recent entry, is dated by the key's last write.
            timestamp=typed_time or (urls_key_time if entry_name == "url1" else None),
            timestamp_desc="Typed" if typed_time else None,
        ))
    return records


def _parse_ie_zonemap(registry, computer_name, user, source_path: str) -> list[dict]:
    records: list[dict] = []
    zonemap_key = _open_key(registry, _IE_ZONEMAP_PATH)
    if zonemap_key is not None:
        for domains_subkey_name in ("Domains", "EscDomains"):
            try:
                domains_key = zonemap_key.subkey(domains_subkey_name)
            except (Registry.RegistryKeyNotFoundException, Registry.RegistryValueNotFoundException):
                continue
            try:
                domain_subkeys = list(domains_key.subkeys())
            except Exception as exc:  # noqa: BLE001
                log.warning("Could not enumerate ZoneMap\\%s: %s", domains_subkey_name, exc)
                continue
            for domain_key in domain_subkeys:
                try:
                    domain = domain_key.name()
                except Exception as exc:  # noqa: BLE001
                    log.warning("Could not read a ZoneMap domain subkey: %s", exc)
                    continue
                for v in _dump_key_values(domain_key):
                    zone_num = v["value"] if isinstance(v["value"], int) else None
                    records.append(_record(
                        "user_activity:ie_zone_assignment", computer_name, user, source_path,
                        {
                            "key_path": f"{_IE_ZONEMAP_PATH}\\{domains_subkey_name}\\{domain}",
                            "list": domains_subkey_name,
                            "domain": domain,
                            "host_pattern": v["name"],
                            "zone": _ZONE_NAMES.get(zone_num, zone_num),
                            "key_last_write_time": _key_time(domain_key),
                        },
                    ))

    zones_key = _open_key(registry, _IE_ZONES_PATH)
    if zones_key is not None:
        try:
            zone_subkeys = list(zones_key.subkeys())
        except Exception as exc:  # noqa: BLE001
            log.warning("Could not enumerate Internet Settings\\Zones: %s", exc)
            zone_subkeys = []
        for zone_subkey in zone_subkeys:
            try:
                zone_num = int(zone_subkey.name())
            except Exception:  # noqa: BLE001 -- non-numeric subkey name or unreadable name, skip
                continue
            values = _dump_key_values(zone_subkey)
            if not values:
                continue
            records.append(_record(
                "user_activity:ie_zone_policy", computer_name, user, source_path,
                {"key_path": f"{_IE_ZONES_PATH}\\{zone_subkey.name()}", "zone": _ZONE_NAMES.get(zone_num, zone_num),
                 "zone_number": zone_num, "policy_values": values,
                 "key_last_write_time": _key_time(zone_subkey)},
            ))
    return records


def _mru_order(key) -> dict:
    """Value name -> MRU position, from MRUListEx (DWORDs ending 0xFFFFFFFF)
    or MRUList (one letter per entry), as RegRipper and Zimmerman read them."""
    order: dict = {}
    try:
        raw = key.value("MRUListEx").raw_data()
        for pos in range(0, len(raw) - 3, 4):
            idx = struct.unpack_from("<I", raw, pos)[0]
            if idx == 0xFFFFFFFF:
                break
            order[str(idx)] = pos // 4
        return order
    except (Registry.RegistryValueNotFoundException, Registry.RegistryKeyNotFoundException):
        pass
    mru_list = _value(key, "MRUList")
    if isinstance(mru_list, str):
        order = {letter: i for i, letter in enumerate(mru_list)}
    return order


def _utf16_head(raw) -> tuple[Optional[str], int]:
    """Leading NUL-terminated UTF-16LE string -> (text, byte offset after its NUL)."""
    if not isinstance(raw, (bytes, bytearray)):
        return (raw if isinstance(raw, str) else None), 0
    for i in range(0, len(raw) - 1, 2):
        if raw[i] == 0 and raw[i + 1] == 0:
            return raw[:i].decode("utf-16-le", errors="replace"), i + 2
    return raw.decode("utf-16-le", errors="replace"), len(raw)


def _mru_values(key):
    """(value name, raw data, MRU position) for each MRU entry, in MRU order."""
    order = _mru_order(key)
    entries = []
    try:
        values = list(key.values())
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not enumerate values under %s: %s", key.path(), exc)
        return entries
    for v in values:
        name = v.name()
        if name in ("MRUList", "MRUListEx", "ViewStream", "NodeSlot"):
            continue
        try:
            raw = v.raw_data()
        except Exception:  # noqa: BLE001
            continue
        entries.append((name, raw, order.get(name)))
    return sorted(entries, key=lambda e: (e[2] is None, e[2] if e[2] is not None else 0, e[0]))


def _rot13(text: str) -> str:
    return text.translate(str.maketrans(
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
        "NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm"))


def _parse_userassist(registry, computer_name, user, source_path: str) -> list[dict]:
    r"""UserAssist\{GUID}\Count: ROT13 value names; 72-byte data (Win7+) has
    run count @4, focus count @8, focus time ms @12, last run FILETIME @60
    (RegRipper userassist.pl, Zimmerman RegistryPlugin.UserAssist); 16-byte
    (XP) data has count @4 and FILETIME @8, with RegRipper subtracting 5
    from counts over 5 (Zimmerman does not; both are reported)."""
    root = _open_key(registry, _USERASSIST_PATH)
    if root is None:
        return []
    records: list[dict] = []
    for guid_key in root.subkeys():
        try:
            count_key = guid_key.subkey("Count")
        except (Registry.RegistryKeyNotFoundException, Registry.RegistryValueNotFoundException):
            continue
        key_time = _key_time(count_key)
        for v in count_key.values():
            raw = v.raw_data()
            data = {"key_path": f"{_USERASSIST_PATH}\\{guid_key.name()}\\Count", "guid": guid_key.name(),
                    "value_name": v.name(), "name": _rot13(v.name()),
                    "data_length": len(raw), "run_count": None, "focus_count": None, "focus_time_ms": None,
                    "last_run": None, "key_last_write_time": key_time}
            if len(raw) == 16:
                count = struct.unpack_from("<I", raw, 4)[0]
                data.update(run_count=count, run_count_xp_adjusted=count - 5 if count > 5 else count,
                            last_run=_filetime_to_iso(raw[8:16]))
            elif len(raw) == 72:  # RegRipper's exact size; larger values such as UEME_CTLSESSION are not entries
                data.update(run_count=struct.unpack_from("<I", raw, 4)[0],
                            focus_count=struct.unpack_from("<I", raw, 8)[0],
                            focus_time_ms=struct.unpack_from("<I", raw, 12)[0],
                            last_run=_filetime_to_iso(raw[60:68]))
            else:
                continue
            records.append(_record("user_activity:userassist", computer_name, user, source_path, data,
                                   timestamp=data["last_run"], timestamp_desc="Last Run" if data["last_run"] else None))
    return records


def _parse_recentdocs(registry, computer_name, user, source_path: str) -> list[dict]:
    """RecentDocs and its per-extension/Folder subkeys: each value is a
    UTF-16LE target name then a shell item naming the .lnk; position 0 of
    each list is dated by that key's last write (RegRipper recentdocs.pl,
    Zimmerman RegistryPlugin.RecentDocs)."""
    root = _open_key(registry, _RECENTDOCS_PATH)
    if root is None:
        return []
    records: list[dict] = []
    for key, sub in [(root, None)] + [(k, k.name()) for k in root.subkeys()]:
        key_time = _key_time(key)
        for name, raw, pos in _mru_values(key):
            target, after = _utf16_head(raw)
            item = _decode_shell_item(raw, after) if isinstance(raw, (bytes, bytearray)) else None
            records.append(_record(
                "user_activity:recent_doc", computer_name, user, source_path,
                {"key_path": f"{_RECENTDOCS_PATH}\\{sub}" if sub else _RECENTDOCS_PATH, "subkey": sub,
                 "value_name": name, "mru_position": pos, "target_name": target,
                 "lnk_name": item["name"] if item else None, "key_last_write_time": key_time},
                timestamp=key_time if pos == 0 else None,
            ))
    return records


def _parse_wordwheelquery(registry, computer_name, user, source_path: str) -> list[dict]:
    key = _open_key(registry, _WORDWHEEL_PATH)
    if key is None:
        return []
    key_time = _key_time(key)
    return [
        _record("user_activity:wordwheel_query", computer_name, user, source_path,
                {"key_path": _WORDWHEEL_PATH, "value_name": name, "mru_position": pos,
                 "search_term": _utf16_head(raw)[0],
                 "key_last_write_time": key_time},
                timestamp=key_time if pos == 0 else None)
        for name, raw, pos in _mru_values(key)
    ]


def _parse_comdlg32(registry, computer_name, user, source_path: str) -> list[dict]:
    r"""ComDlg32 open/save dialog history (RegRipper comdlg32.pl; Zimmerman
    CIDSizeMRU, LastVisitedPidlMRU, OpenSavePidlMRU): CIDSizeMRU and
    LastVisitedPidlMRU(Legacy) values start with the program name (UTF-16LE),
    LastVisitedPidlMRU then holds the folder as a shell item ID list;
    OpenSavePidlMRU\<ext> values are shell item ID lists of the file."""
    root = _open_key(registry, _COMDLG32_PATH)
    if root is None:
        return []
    records: list[dict] = []
    for list_name in ("CIDSizeMRU", "LastVisitedPidlMRU", "LastVisitedPidlMRULegacy"):
        try:
            key = root.subkey(list_name)
        except (Registry.RegistryKeyNotFoundException, Registry.RegistryValueNotFoundException):
            continue
        key_time = _key_time(key)
        for name, raw, pos in _mru_values(key):
            program, after = _utf16_head(raw)
            folder = _pidl_path(raw, after) if list_name != "CIDSizeMRU" else None
            records.append(_record(
                "user_activity:comdlg32", computer_name, user, source_path,
                {"key_path": f"{_COMDLG32_PATH}\\{list_name}", "list": list_name, "subkey": None,
                 "value_name": name, "mru_position": pos,
                 "program": program, "path": folder, "key_last_write_time": key_time},
                timestamp=key_time if pos == 0 else None,
            ))
    try:
        opensave = root.subkey("OpenSavePidlMRU")
    except (Registry.RegistryKeyNotFoundException, Registry.RegistryValueNotFoundException):
        opensave = None
    for key in (opensave.subkeys() if opensave is not None else []):
        key_time = _key_time(key)
        for name, raw, pos in _mru_values(key):
            records.append(_record(
                "user_activity:comdlg32", computer_name, user, source_path,
                {"key_path": f"{_COMDLG32_PATH}\\OpenSavePidlMRU\\{key.name()}", "list": "OpenSavePidlMRU",
                 "subkey": key.name(), "value_name": name, "mru_position": pos,
                 "program": None, "path": _pidl_path(raw) if isinstance(raw, (bytes, bytearray)) else None,
                 "key_last_write_time": key_time},
                timestamp=key_time if pos == 0 else None,
            ))
    return records


def _systemtime_to_iso(raw) -> Optional[str]:
    """16-byte SYSTEMTIME: year, month, day of week, day, hour, minute,
    second, milliseconds (16-bit each)."""
    if not isinstance(raw, (bytes, bytearray)) or len(raw) < 16:
        return None
    year, month, _dow, day, hour, minute, second, _ms = struct.unpack("<8H", bytes(raw[:16]))
    try:
        return datetime(year, month, day, hour, minute, second).strftime("%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return None


def _parse_jumplist_data(registry, computer_name, user, source_path: str) -> list[dict]:
    """One value per application (AppID or path), a REG_QWORD FILETIME:
    jumplistdata.pl; RECmd's JumplistData plugin calls it "Executed"."""
    key = _open_key(registry, _JUMPLIST_DATA_PATH)
    if key is None:
        return []
    key_time = _key_time(key)
    records = []
    for v in key.values():
        when = _filetime_to_iso(v.value())
        records.append(_record("user_activity:jumplist_data", computer_name, user, source_path, {
            "key_path": _JUMPLIST_DATA_PATH, "app_id": v.name(), "executed": when, "key_last_write_time": key_time,
        }, timestamp=when or key_time, timestamp_desc="Executed" if when else None))
    return records


def _parse_logon_stats(registry, computer_name, user, source_path: str) -> list[dict]:
    """FirstLogonTime/FirstLogonTimeOnCurrentInstallation are SYSTEMTIMEs in
    UTC (logonstats.pl; RECmd BinaryConvert SYSTEMTIME)."""
    key = _open_key(registry, _LOGON_STATS_PATH)
    if key is None:
        return []
    values = {v["name"]: v["value"] for v in _dump_key_values(key)}
    key_time = _key_time(key)
    times = {name: _systemtime_to_iso(values.get(name)) for name in _LOGON_STATS_TIMES}
    records = [_record("user_activity:logon_stats", computer_name, user, source_path, {
        "key_path": _LOGON_STATS_PATH, **times, "values": values, "key_last_write_time": key_time,
    })]
    for name, desc in _LOGON_STATS_TIMES.items():
        if times[name]:
            records.append(_record("user_activity:logon_stats_event", computer_name, user, source_path, {
                "key_path": _LOGON_STATS_PATH, "value_name": name, "key_last_write_time": key_time,
            }, timestamp=times[name], timestamp_desc=desc))
    return records


def _parse_known_devices(registry, computer_name, user, source_path: str) -> list[dict]:
    """AutoplayHandlers\\KnownDevices: one subkey per portable device the user
    connected, with its Label (knowndev.pl)."""
    key = _open_key(registry, _KNOWN_DEVICES_PATH)
    if key is None:
        return []
    records = []
    for sub in key.subkeys():
        values = {v["name"]: v["value"] for v in _dump_key_values(sub)}
        records.append(_record("user_activity:known_device", computer_name, user, source_path, {
            "key_path": f"{_KNOWN_DEVICES_PATH}\\{sub.name()}", "device": sub.name(), "Label": values.get("Label"),
            "values": values,
            "key_last_write_time": _key_time(sub),
        }))
    return records


def _parse_shc(registry, computer_name, user, source_path: str) -> list[dict]:
    """UFH\\SHC: REG_MULTI_SZ values of Start menu shortcut, target and
    arguments (shc.pl; the plugin's own note: meaning not definitive)."""
    key = _open_key(registry, _SHC_PATH)
    if key is None:
        return []
    key_time = _key_time(key)
    records = []
    for v in key.values():
        parts = v.value() if isinstance(v.value(), list) else [v.value()]
        parts = parts + [None] * (3 - len(parts))
        records.append(_record("user_activity:start_menu_shortcut_cache", computer_name, user, source_path, {
            "key_path": _SHC_PATH, "value_name": v.name(), "shortcut": parts[0], "target": parts[1],
            "arguments": parts[2],
            "values": v.value(), "key_last_write_time": key_time,
        }))
    return records


def _parse_map_network_drive_mru(registry, computer_name, user, source_path: str) -> list[dict]:
    key = _open_key(registry, _MAP_NETWORK_DRIVE_MRU_PATH)
    if key is None:
        return []
    key_time = _key_time(key)
    return [
        _record("user_activity:map_network_drive_mru", computer_name, user, source_path,
                {"key_path": _MAP_NETWORK_DRIVE_MRU_PATH, "value_name": name, "mru_position": pos,
                 "share": _utf16_head(raw)[0],
                 "key_last_write_time": key_time},
                timestamp=key_time if pos == 0 else None)
        for name, raw, pos in _mru_values(key)
    ]


def run(
    ntuser_hive_path: Path, computer_name: Optional[str] = None, user: Optional[str] = None,
    evidence_paths: Optional[dict] = None,
) -> tuple[list[dict], dict]:
    """Entry point matching this project's other parsers' run() signature.
    Never raises -- a missing/corrupted NTUSER.DAT returns ([], stats)
    with stats['ok'] = False."""
    stats: dict = {"ok": False}
    registry = _open_hive(ntuser_hive_path)
    if registry is None:
        return [], stats

    source_path = (evidence_paths or {}).get(str(ntuser_hive_path), str(ntuser_hive_path))
    records: list[dict] = []
    records += _parse_mountpoints2(registry, computer_name, user, source_path)
    records += _parse_typedpaths(registry, computer_name, user, source_path)
    records += _parse_flat_named_values(
        registry, _INTERNET_SETTINGS_PATH, _PROXY_VALUES, "user_activity:proxy_settings", computer_name, user, source_path,
    )
    for key_path in _ATTACHMENT_MANAGER_PATHS:
        key = _open_key(registry, key_path)
        if key is None:
            continue
        values = _dump_key_values(key)
        if values:
            records.append(_record(
                "user_activity:attachment_manager_policy", computer_name, user, source_path,
                {"key_path": key_path, "values": values, "key_last_write_time": _key_time(key)},
            ))
    records += _parse_mru_tracking_policy(registry, computer_name, user, source_path)
    records += _parse_feature_usage(registry, computer_name, user, source_path)
    records += _parse_recent_apps(registry, computer_name, user, source_path)
    records += _parse_acmru(registry, computer_name, user, source_path)
    records += _parse_typed_urls_family(
        registry, _IE_TYPED_URLS_PATH, _IE_TYPED_URLS_TIME_PATH, None,
        "user_activity:ie_typed_url", computer_name, user, source_path,
    )
    records += _parse_typed_urls_family(
        registry, _EDGE_LEGACY_TYPED_URLS_PATH, _EDGE_LEGACY_TYPED_URLS_TIME_PATH, _EDGE_LEGACY_TYPED_URLS_VISIT_COUNT_PATH,
        "user_activity:edge_legacy_typed_url", computer_name, user, source_path,
    )
    records += _parse_ie_zonemap(registry, computer_name, user, source_path)
    records += _parse_userassist(registry, computer_name, user, source_path)
    records += _parse_recentdocs(registry, computer_name, user, source_path)
    records += _parse_wordwheelquery(registry, computer_name, user, source_path)
    records += _parse_comdlg32(registry, computer_name, user, source_path)
    records += _parse_map_network_drive_mru(registry, computer_name, user, source_path)
    records += _parse_jumplist_data(registry, computer_name, user, source_path)
    records += _parse_logon_stats(registry, computer_name, user, source_path)
    records += _parse_known_devices(registry, computer_name, user, source_path)
    records += _parse_shc(registry, computer_name, user, source_path)
    records += _parse_audio_policy(registry, computer_name, user, source_path)
    records += _parse_search_scopes(registry, computer_name, user, source_path)
    records += _parse_intellipoint_appspecific(registry, computer_name, user, source_path)
    records += _parse_device_display_objects(registry, computer_name, user, source_path)

    stats = {"ok": True, "total_records": len(records)}
    for r in records:
        key = r["artifact_type"].split(":", 1)[-1] + "_records"
        stats[key] = stats.get(key, 0) + 1
    return records, stats


def _summarize(count: int, problems: list[str], *outputs) -> None:
    """Completion line on stderr; real problems as WARNING lines."""
    for problem in problems:
        log.warning("%s", problem)
    where = ", ".join(str(o) for o in outputs if o)
    name = Path(sys.argv[0]).name
    print(f"{name}: {count} record{'' if count == 1 else 's'} -> {where}" if count else f"{name}: nothing found -> {where}", file=sys.stderr)


def main() -> None:
    parser = argparse.ArgumentParser(description="Extract per-user activity/MRU registry artifacts from NTUSER.DAT.")
    parser.add_argument("ntuser_hive", type=Path, nargs="?", default=None)
    parser.add_argument("--users-dir", type=Path, default=None,
                        help="Users folder: reads <user>/NTUSER.DAT for every profile")
    parser.add_argument("-o", "--output", type=Path, default=None)
    parser.add_argument("--comp-name", default=None)
    parser.add_argument("--user", default=None)
    args = parser.parse_args()
    if args.ntuser_hive is None and args.users_dir is None:
        parser.error("give an NTUSER.DAT or --users-dir")

    logging.basicConfig(level=logging.WARNING, format="%(levelname)s: %(message)s", stream=sys.stderr)
    hives = [(args.ntuser_hive, args.user)] if args.ntuser_hive else []
    if args.users_dir:
        for profile in sorted(p for p in args.users_dir.iterdir() if p.is_dir() and not p.is_symlink()):
            hive = next((f for f in profile.iterdir() if f.name.lower() == "ntuser.dat" and f.is_file()), None)
            if hive is not None:
                hives.append((hive, profile.name))
    records, stats = [], {"ok": bool(hives)}
    failed = []
    for hive, user in hives:
        hive_records, hive_stats = run(hive, computer_name=args.comp_name, user=user)
        records.extend(hive_records)
        if not hive_stats["ok"]:
            failed.append(str(hive))
    stats["ok"] = len(failed) < len(hives)

    out = open(args.output, "w") if args.output else sys.stdout
    try:
        for rec in records:
            out.write(json.dumps(rec) + "\n")
    finally:
        if args.output:
            out.close()

    problems = [f"NTUSER.DAT could not be parsed: {h}" for h in failed]
    _summarize(len(records), problems, args.output or "stdout")
    if not stats["ok"]:
        sys.exit(1)


if __name__ == "__main__":
    main()

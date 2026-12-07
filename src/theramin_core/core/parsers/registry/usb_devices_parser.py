#!/usr/bin/env python3
r"""
usb_devices_parser.py
========================
Extracts the "usb_devices_and_hardware" registry entries from this
project's bundled registry artifact reference (theramin_core/core/reference/
windows_registry_artifacts_schema_v0.3.json) -- used as a coverage
checklist, not an extraction spec, same discipline as every other
category pass so far. No overlap with any existing parser was found.

VERIFICATION: the device-connection-timestamp mechanism (every
Enum-tree device -- USBSTOR, USB, IDE, BTHENUM alike -- carries a
"Properties" subkey holding FILETIME timestamps under a fixed
Microsoft device-property-set GUID) is real, well-documented Windows
internals, but the EXACT nested key structure and which property index
means what is genuinely version-dependent and easy to get subtly
wrong -- so it was independently verified against Yogesh Khatri's real,
original published research (swiftforensics.com, "Windows 8 New
Registry Artifacts Part 1 -- New Device Timestamps") before writing
_read_device_timestamps, not assumed from general DFIR folklore:

  GUID {83da6326-97a6-4088-9453-a1923f573b29}, property indices:
    0064 = Install Date        (Windows 7 only)
    0065 = First Install Date  (Windows 7 only)
    0066 = Last Arrival Date   ("last connected" -- Windows 8+)
    0067 = Last Removal Date   ("last disconnected" -- Windows 8+)
  Windows 8+ stores the FILETIME directly as the property-index
  subkey's own (default) value; Windows 7 nests one level further,
  under a "00000000" subkey's named "Data" value. Both forms are tried
  here, in that order.

Also caught two real hive-placement errors in the reference, same
class of imprecision as the Terminal Services/Power Configuration
catches in earlier passes -- checked against real Windows layout
rather than trusted as a spec:
  - "Portable Devices (WPD / MTP)" lists
    Microsoft\\Windows Portable Devices\\Devices under hive: SYSTEM --
    that key is really in SOFTWARE (HKLM\\SOFTWARE\\Microsoft\\Windows
    Portable Devices\\Devices). Read from SOFTWARE here instead.
  - "Bluetooth Devices" lists a WidComm\\BTConfig\\Devices key under
    hive: SYSTEM -- WidComm (Broadcom's older Bluetooth stack) config
    is a vendor SOFTWARE-hive key, not SYSTEM, and the stack itself is
    long discontinued. Not read at all -- low confidence AND low
    relevance to any modern system this project targets, same
    reasoning WZCSVC was skipped in network_parser.py.

DELIBERATELY RAW FACTS ONLY -- same extraction/interpretation split as
every other parser here. MountedDevices values are decoded only as far
as distinguishing "this is a UTF-16LE device-path string" (removable/
USB-backed volumes -- reported as text) from "this is a fixed-disk
binary signature+offset blob" (reported as raw hex, not decoded --
resolving that further needs MBR/GPT partition data this project
doesn't parse, correctly left alone). The two Control\\DeviceClasses
GUID keys in "IDE / Storage Controller Device Classes" are skipped --
they're a symbolic-link-style de-duplication index that doesn't carry
information Enum\\IDE/Enum\\USBSTOR don't already report.

KEY LASTWRITE TIMESTAMPS: every record type here now also reports
`key_last_write_time` (the registry key's own LastWrite time, via
python-registry's `.timestamp()`) -- same convention services_parser.py
and autostart_parser.py already established. For per-instance/per-device
subkeys (USBSTOR, USB, BTHENUM, WPD, IDE, Bluetooth paired devices,
portable-device friendly names, ReadyBoost history) this is a real
per-record fact, used as the top-level `timestamp` fallback whenever
the verified device-property FILETIME fields (see above) aren't
available for that entry -- which is common on Windows 7 (no Properties
subkey at all) or when a specific property index was never populated.
For the handful of keys that hold every entry as a flat VALUE under one
SHARED key instead (MountedDevices, the Bluetooth radio-support config,
each imaging-device config source) there is no per-entry registry
timestamp to read at all -- what's reported there is the shared key's
own LastWrite, which reflects the last change to ANY value under that
key, not necessarily the specific one on that record. Documented at
each call site, not just here, so it isn't mistaken for per-entry
precision it doesn't have.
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

log = logging.getLogger("usb_devices_parser")
SOURCE_TOOL = "usb_devices_parser.py (device timestamps verified against Yogesh Khatri's swiftforensics.com research)"

_FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)

# --- SYSTEM hive (under a resolved ControlSet unless noted) ---
_USBSTOR_PATH = r"Enum\USBSTOR"
_MOUNTED_DEVICES_PATH = "MountedDevices"  # top-level, NOT under a ControlSet
_USB_PATH = r"Enum\USB"
_BTH_DEVICES_PATH = r"services\BTHPORT\Parameters\Devices"
_BTH_RADIO_SUPPORT_PATH = r"services\BTHPORT\Parameters\Radio Support"
_BTHENUM_PATH = r"Enum\BTHENUM"
_WPD_BUS_ENUM_PATH = r"Enum\SWD\WPDBUSENUM"
_WPD_BUS_ENUM_ROOT_PATH = r"Enum\WpdBusEnumRoot"
_IMAGING_CLASS_PATH = r"Control\Class\{6BDD1FC6-810F-11D0-BEC7-08002BE2092F}"
_STILL_IMAGE_LOGGING_PATH = r"Control\StillImage\Logging"
_DAF_UPNP_PATH = r"Enum\SWD\DAFUPnPProvider"
_IDE_PATH = r"Enum\IDE"
# Device interface classes under Control\DeviceClasses, as RegRipper's
# devclass.pl (disks, volumes) and wpdbusenum.pl (portable devices) read
# them. Entries here can outlive USB-history wipers such as USBOblivion.
_DEVICE_INTERFACE_CLASSES = {
    "{53f56307-b6bf-11d0-94f2-00a0c91efb8b}": "disk",
    "{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}": "volume",
    "{10497b1b-ba51-44e5-8318-a65c837b6661}": "portable_device",
}

# --- SOFTWARE hive ---
_WPD_DEVICES_SOFTWARE_PATH = r"Microsoft\Windows Portable Devices\Devices"
# ReadyBoost device-usage history -- a real USB/removable-media
# artifact (per-volume ReadyBoost eligibility/usage records), added
# here rather than to third_party_parser.py's "External Device
# Management (EMDMgmt)" reference entry, matching this project's
# "each real distinct source gets its own home" convention. Generic
# dump, not named fields -- exact value-name structure across Windows
# versions wasn't confirmed with usable confidence.
_EMDMGMT_PATH = r"Microsoft\Windows NT\CurrentVersion\EMDMgmt"
# RegRipper audiodev.pl: MMDevices\Audio\{Capture,Render}\{endpoint}\Properties
_MMDEVICES_AUDIO_PATH = r"Microsoft\Windows\CurrentVersion\MMDevices\Audio"
_AUDIO_DEVICE_DESC_PROPERTY = "{a45c254e-df1c-4efd-8020-67d146a850e0},2"

# Verified against swiftforensics.com and Microsoft's devpkey.h
# (DEVPKEY_Device_InstallDate = 100, FirstInstallDate = 101,
# LastArrivalDate = 102, LastRemovalDate = 103). RegRipper's usb.pl,
# usbstor.pl and wpdbusenum.pl print 0064 as "First InstallDate" and 0065
# as "InstallDate": the times match, the labels are swapped there.
_DEVICE_PROPS_GUID = "{83da6326-97a6-4088-9453-a1923f573b29}"
_TIME_DESCS = {"install_date": "Install Date", "first_install_date": "First Install Date",
               "last_arrival_date": "Last Arrival", "last_removal_date": "Last Removal"}
_TIMESTAMP_PROPERTIES = {
    "0064": "install_date", "0065": "first_install_date",
    "0066": "last_arrival_date", "0067": "last_removal_date",
}


def _filetime_to_iso(raw) -> Optional[str]:
    if raw is None:
        return None
    if isinstance(raw, datetime):
        # python-registry decodes REG_FILETIME (the type Windows 8+ uses for
        # device Properties times) into a naive UTC datetime, not bytes.
        return raw.strftime("%Y-%m-%dT%H:%M:%SZ") if raw.year > 1601 else None
    if isinstance(raw, bytes):
        if len(raw) < 8:
            return None
        value = struct.unpack("<Q", raw[:8])[0]
    elif isinstance(raw, int):
        value = raw
    else:
        return None
    if not value:
        return None
    try:
        return (_FILETIME_EPOCH + timedelta(microseconds=value / 10)).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return None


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


def _value(key, name: str):
    try:
        value = key.value(name).value()
    except (Registry.RegistryValueNotFoundException, Registry.RegistryKeyNotFoundException):
        return None
    if isinstance(value, list):
        value = [v for v in value if v != ""]
    return value


def _record(artifact_type: str, computer_name, source_path: str, data: dict, timestamp=None,
            kind: str = "config", timestamp_desc: Optional[str] = None) -> dict:
    """Config records are timed by their key's last write
    (docs/REFERENCE.md, "A record's shape")."""
    if timestamp is None and data.get("key_last_write_time"):
        timestamp, timestamp_desc = data["key_last_write_time"], "Key Last Written"
    return {
        "timestamp": timestamp,
        "timestamp_desc": timestamp_desc if timestamp else None,
        "kind": kind,
        "artifact_type": artifact_type,
        "computer_name": computer_name,
        "user": None,
        "source_tool": SOURCE_TOOL,
        "source_path": source_path,
        "data": _json_safe_data(data),
    }


def _read_device_timestamps(instance_key) -> dict:
    """See module docstring for the real, verified GUID/property-index
    mapping and the Windows 7 vs 8+ structural difference this
    handles."""
    timestamps: dict = {p: None for p in _TIMESTAMP_PROPERTIES.values()}
    try:
        props_key = instance_key.subkey("Properties").subkey(_DEVICE_PROPS_GUID)
    except (Registry.RegistryKeyNotFoundException, Registry.RegistryValueNotFoundException):
        return timestamps

    for index, label in _TIMESTAMP_PROPERTIES.items():
        try:
            prop_key = props_key.subkey(index)
        except (Registry.RegistryKeyNotFoundException, Registry.RegistryValueNotFoundException):
            continue

        raw = None
        # Windows 8+: FILETIME is this subkey's own (default) value.
        for default_name in ("(default)", ""):
            try:
                raw = prop_key.value(default_name).value()
                break
            except (Registry.RegistryValueNotFoundException, Registry.RegistryKeyNotFoundException):
                continue
        if raw is None:
            # Windows 7: nested one level further, named value "Data".
            try:
                raw = prop_key.subkey("00000000").value("Data").value()
            except (Registry.RegistryKeyNotFoundException, Registry.RegistryValueNotFoundException):
                pass

        timestamps[label] = _filetime_to_iso(raw)
    return timestamps


def _parse_enum_tree_devices(
    registry, key_path: str, artifact_type: str, class_field: str, computer_name, source_path: str,
    one_level: bool = False,
) -> list[dict]:
    """Shared two-level Enum\\<Class>\\<InstanceID> walk -- the exact
    same shape USBSTOR, USB, BTHENUM, and IDE all use. `class_field` is
    the output field name for the class-level subkey name (e.g.
    "device_class" for USBSTOR's "Disk&Ven_...&Prod_..." strings,
    "vid_pid" for USB's "VID_xxxx&PID_xxxx")."""
    key = _open_key(registry, key_path)
    if key is None:
        return []
    try:
        class_subkeys = list(key.subkeys())
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not enumerate %s: %s", key_path, exc)
        return []

    records: list[dict] = []
    # Enum\SWD\WPDBUSENUM and WpdBusEnumRoot hold instance keys directly,
    # with no class level (RegRipper wpdbusenum.pl).
    groups = [(None, class_subkeys)] if one_level else []
    for class_key in ([] if one_level else class_subkeys):
        try:
            groups.append((class_key.name(), list(class_key.subkeys())))
        except Exception as exc:  # noqa: BLE001
            log.warning("Could not enumerate instances under %s: %s", key_path, exc)
    for class_name, instance_subkeys in groups:
        for instance_key in instance_subkeys:
            try:
                instance_id = instance_key.name()
            except Exception as exc:  # noqa: BLE001
                log.warning("Could not read an instance subkey under %s\\%s: %s", key_path, class_name, exc)
                continue
            device_desc = _value(instance_key, "DeviceDesc")
            friendly_name = _value(instance_key, "FriendlyName") or device_desc
            timestamps = _read_device_timestamps(instance_key)
            # Every Enum-tree instance is its own registry subkey, so its
            # own LastWrite time is a real, always-available fact --
            # unlike the verified device-property FILETIMEs above, it's
            # not guaranteed to mean "last connected" specifically (any
            # value under this key changing bumps it), but it's still
            # worth reporting explicitly, and used as the timestamp
            # fallback when Properties\{GUID} didn't resolve at all (no
            # Properties subkey on this Windows version/device, or the
            # index this project decodes wasn't populated) -- same
            # "always report a key's own LastWrite" convention already
            # established in services_parser.py/autostart_parser.py.
            key_last_write_time = _key_time(instance_key)
            try:
                props_key_time = _key_time(instance_key.subkey("Properties"))
            except (Registry.RegistryKeyNotFoundException, Registry.RegistryValueNotFoundException):
                props_key_time = None
            instance_path = f"{key_path}\\{class_name}\\{instance_id}" if class_name else f"{key_path}\\{instance_id}"
            device = {
                "key_path": instance_path,
                class_field: class_name,
                "instance_id": instance_id,
                "friendly_name": friendly_name,
                "device_desc": device_desc,
                "mfg": _value(instance_key, "Mfg"),
                "service": _value(instance_key, "Service"),
                "parent_id_prefix": _value(instance_key, "ParentIdPrefix"),
                "container_id": _value(instance_key, "ContainerID"),
                # A trailing "&0" instance ID is Windows' own documented
                # marker for a device that didn't report a globally-unique
                # serial number, so one was synthesized -- reading that
                # literal suffix is a verbatim fact, not a computed one.
                "synthesized_serial": instance_id.endswith("&0") if instance_id else None,
            }
            records.append(_record(
                artifact_type, computer_name, source_path,
                {**device, **timestamps, "properties_key_last_write_time": props_key_time,
                 "key_last_write_time": key_last_write_time},
            ))
            # One event per device time (docs/REFERENCE.md, "A record's shape").
            for label, when in timestamps.items():
                if when:
                    records.append(_record(
                        "usb:device_event", computer_name, source_path,
                        {"key_path": instance_path, "event": label, "device_artifact_type": artifact_type,
                         class_field: class_name,
                         "instance_id": instance_id, "friendly_name": friendly_name},
                        timestamp=when, kind="event", timestamp_desc=_TIME_DESCS[label],
                    ))
    return records


def _parse_usbstor(registry, cs: str, computer_name, source_path: str) -> list[dict]:
    return _parse_enum_tree_devices(
        registry, f"{cs}\\{_USBSTOR_PATH}", "usb:usbstor_device", "device_class", computer_name, source_path,
    )


def _parse_usb_all_classes(registry, cs: str, computer_name, source_path: str) -> list[dict]:
    return _parse_enum_tree_devices(
        registry, f"{cs}\\{_USB_PATH}", "usb:usb_device", "vid_pid", computer_name, source_path,
    )


def _parse_ide(registry, cs: str, computer_name, source_path: str) -> list[dict]:
    return _parse_enum_tree_devices(
        registry, f"{cs}\\{_IDE_PATH}", "usb:ide_storage_device", "device_description", computer_name, source_path,
    )


def _parse_mounted_devices(registry, computer_name, source_path: str) -> list[dict]:
    key = _open_key(registry, _MOUNTED_DEVICES_PATH)
    if key is None:
        return []
    # MountedDevices holds every mapping as a flat VALUE under one shared
    # key -- unlike USBSTOR/USB's per-instance subkeys, there's no
    # per-entry registry timestamp here. This is the key's own LastWrite
    # time, so it reflects the last change to ANY value under
    # MountedDevices, not necessarily this specific one -- a real,
    # always-available fact (MountedDevices has no other timestamp
    # source at all), but a coarser one than a per-record field might
    # look like, so it's documented here rather than left unexplained.
    key_last_write_time = _key_time(key)
    records: list[dict] = []
    for v in _dump_key_values(key):
        raw = v["value"]
        data = {"key_path": _MOUNTED_DEVICES_PATH, "mount_name": v["name"], "device_path": None, "disk_signature": None, "partition_offset": None,
                "gpt_partition_guid": None, "raw_hex": raw.hex() if isinstance(raw, bytes) else None,
                "key_last_write_time": key_last_write_time}
        # Three data shapes, as RegRipper's mountdev2.pl reads them: 12 bytes =
        # MBR disk signature + partition byte offset; "DMIO:ID:" + 16-byte GPT
        # partition GUID; anything else longer = a UTF-16LE device path.
        if isinstance(raw, bytes) and len(raw) == 12:
            data["disk_signature"] = raw[:4][::-1].hex(" ")  # little-endian DWORD, as mountdev2.pl shows it
            data["partition_offset"] = struct.unpack("<Q", raw[4:12])[0]
        elif isinstance(raw, bytes) and raw.startswith(b"DMIO:ID:") and len(raw) >= 24:
            data["gpt_partition_guid"] = str(uuid.UUID(bytes_le=raw[8:24]))
        elif isinstance(raw, bytes) and len(raw) > 12:
            decoded = raw.decode("utf-16-le", errors="replace").rstrip("\x00")
            data["device_path"] = decoded if decoded.isprintable() else None
        guid = _volume_guid(v["name"])
        if guid is not None and guid.version == 1:
            # RFC 4122 version-1 GUID: generation time and node (often a MAC).
            data["volume_guid_time"] = _uuid1_time(guid)
            data["volume_guid_node"] = ":".join(f"{guid.node:012X}"[i:i + 2] for i in range(0, 12, 2))
        records.append(_record("usb:mounted_device", computer_name, source_path, data))
        if data.get("volume_guid_time"):
            records.append(_record(
                "usb:volume_guid_created", computer_name, source_path,
                {"key_path": _MOUNTED_DEVICES_PATH, "mount_name": v["name"], "volume_guid_node": data["volume_guid_node"]},
                timestamp=data["volume_guid_time"], kind="event", timestamp_desc="Volume GUID Created",
            ))
    return records


def _volume_guid(mount_name: str) -> Optional[uuid.UUID]:
    if not mount_name.startswith("\\??\\Volume{"):
        return None
    try:
        return uuid.UUID(mount_name[len("\\??\\Volume"):])
    except ValueError:
        return None


def _uuid1_time(guid: uuid.UUID) -> Optional[str]:
    # guid.time counts 100 ns intervals from 1582-10-15 (RFC 4122).
    try:
        dt = datetime(1582, 10, 15, tzinfo=timezone.utc) + timedelta(microseconds=guid.time // 10)
    except OverflowError:
        return None
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_bluetooth(registry, cs: str, computer_name, source_path: str) -> list[dict]:
    records: list[dict] = []

    devices_key = _open_key(registry, f"{cs}\\{_BTH_DEVICES_PATH}")
    if devices_key is not None:
        try:
            device_subkeys = list(devices_key.subkeys())
        except Exception as exc:  # noqa: BLE001
            log.warning("Could not enumerate BTHPORT Devices: %s", exc)
            device_subkeys = []
        for sub in device_subkeys:
            try:
                mac_address = sub.name()
            except Exception as exc:  # noqa: BLE001
                log.warning("Could not read a BTHPORT device subkey: %s", exc)
                continue
            # Each paired device is its own subkey (named by MAC address),
            # so its own LastWrite time is a real per-device fact --
            # same convention as services_parser.py.
            key_last_write_time = _key_time(sub)
            name = None
            try:
                raw_name = sub.value("Name").value()
                if isinstance(raw_name, bytes):
                    name = raw_name.split(b"\x00")[0].decode("utf-8", errors="replace") or None
                elif isinstance(raw_name, str):
                    name = raw_name
            except (Registry.RegistryValueNotFoundException, Registry.RegistryKeyNotFoundException):
                pass
            last_seen = _filetime_to_iso(_value(sub, "LastSeen"))
            last_connected = _filetime_to_iso(_value(sub, "LastConnected"))
            records.append(_record(
                "usb:bluetooth_paired_device", computer_name, source_path,
                {
                    "key_path": f"{cs}\\{_BTH_DEVICES_PATH}\\{mac_address}",
                    "mac_address": mac_address, "name": name, "last_seen": last_seen,
                    "last_connected": last_connected, "values": _dump_key_values(sub),
                    "key_last_write_time": key_last_write_time,
                },
            ))
            for desc, when in (("Last Seen", last_seen), ("Last Connected", last_connected)):
                if when:
                    records.append(_record(
                        "usb:bluetooth_event", computer_name, source_path,
                        {"key_path": f"{cs}\\{_BTH_DEVICES_PATH}\\{mac_address}", "event": desc.lower().replace(" ", "_"),
                         "mac_address": mac_address, "name": name},
                        timestamp=when, kind="event", timestamp_desc=desc,
                    ))

    radio_key = _open_key(registry, f"{cs}\\{_BTH_RADIO_SUPPORT_PATH}")
    if radio_key is not None:
        values = _dump_key_values(radio_key)
        if values:
            records.append(_record(
                "usb:bluetooth_radio_config", computer_name, source_path,
                {"key_path": f"{cs}\\{_BTH_RADIO_SUPPORT_PATH}", "values": values,
                 "key_last_write_time": _key_time(radio_key)},
            ))

    records += _parse_enum_tree_devices(
        registry, f"{cs}\\{_BTHENUM_PATH}", "usb:bluetooth_enum_device", "device_class", computer_name, source_path,
    )
    return records


def _parse_portable_devices_system(registry, cs: str, computer_name, source_path: str) -> list[dict]:
    records: list[dict] = []
    records += _parse_enum_tree_devices(
        registry, f"{cs}\\{_WPD_BUS_ENUM_PATH}", "usb:portable_device", "device_class", computer_name, source_path,
        one_level=True,
    )
    records += _parse_enum_tree_devices(
        registry, f"{cs}\\{_WPD_BUS_ENUM_ROOT_PATH}", "usb:portable_device", "device_class", computer_name, source_path,
        one_level=True,
    )
    return records


def _parse_imaging_devices(registry, cs: str, computer_name, source_path: str) -> list[dict]:
    records: list[dict] = []
    for label, key_path in [
        ("still_image_class", f"{cs}\\{_IMAGING_CLASS_PATH}"),
        ("still_image_logging", f"{cs}\\{_STILL_IMAGE_LOGGING_PATH}"),
        ("upnp_imaging_device", f"{cs}\\{_DAF_UPNP_PATH}"),
    ]:
        key = _open_key(registry, key_path)
        if key is None:
            continue
        values = _dump_key_values(key)
        try:
            subkey_names = [s.name() for s in key.subkeys()]
        except Exception as exc:  # noqa: BLE001
            log.warning("Could not enumerate subkeys under %s: %s", key_path, exc)
            subkey_names = []
        if not values and not subkey_names:
            continue
        records.append(_record(
            "usb:imaging_device_config", computer_name, source_path,
            {
                "key_path": key_path, "source": label, "values": values, "subkey_names": subkey_names,
                "key_last_write_time": _key_time(key),
            },
        ))
        if label != "still_image_class":
            continue
        # One record per installed imaging device (numbered subkeys, as
        # RegRipper's imagedev.pl walks them). Real scanners here carry
        # FriendlyName/DriverDesc but no DeviceDesc, which imagedev.pl reads.
        for sub in key.subkeys():
            if not sub.name().isdigit():
                continue
            fields = {n: _value(sub, n) for n in ("FriendlyName", "DeviceDesc", "DriverDesc", "ProviderName",
                                                  "DriverVersion", "DriverDate", "InfPath", "MatchingDeviceId")}
            records.append(_record(
                "usb:imaging_device", computer_name, source_path,
                {"key_path": f"{key_path}\\{sub.name()}", "index": sub.name(), **fields,
                 "key_last_write_time": _key_time(sub)},
            ))
    return records


def _parse_device_interfaces(registry, cs: str, computer_name, source_path: str) -> list[dict]:
    records: list[dict] = []
    for guid, label in _DEVICE_INTERFACE_CLASSES.items():
        key = _open_key(registry, f"{cs}\\Control\\DeviceClasses\\{guid}")
        if key is None:
            continue
        try:
            subkeys = list(key.subkeys())
        except Exception as exc:  # noqa: BLE001
            log.warning("Could not enumerate DeviceClasses\\%s: %s", guid, exc)
            continue
        for sub in subkeys:
            name = sub.name()
            parts = name.split("#")
            records.append(_record(
                "usb:device_interface", computer_name, source_path,
                {
                    "key_path": f"{cs}\\Control\\DeviceClasses\\{guid}\\{name}",
                    "interface_class": label, "interface_class_guid": guid, "interface_key": name,
                    # "##?#USBSTOR#<device>#<serial>#{guid}": fields 4 and 5 for
                    # USBSTOR entries, as devclass.pl splits them.
                    "device": parts[4] if len(parts) > 5 and parts[3].upper() == "USBSTOR" else None,
                    "serial": parts[5] if len(parts) > 5 and parts[3].upper() == "USBSTOR" else None,
                    "device_instance": _value(sub, "DeviceInstance"),
                    "key_last_write_time": _key_time(sub),
                },
            ))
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
    # MountedDevices is a top-level key, not under a ControlSet -- read
    # unconditionally, same "don't gate unrelated facts behind ControlSet
    # resolution" fix already applied in system_config_parser.py/network_parser.py.
    records += _parse_mounted_devices(registry, computer_name, source_path)

    control_set = _get_current_control_set(registry)
    if control_set is not None:
        cs = f"ControlSet00{control_set}"
        records += _parse_usbstor(registry, cs, computer_name, source_path)
        records += _parse_usb_all_classes(registry, cs, computer_name, source_path)
        records += _parse_bluetooth(registry, cs, computer_name, source_path)
        records += _parse_portable_devices_system(registry, cs, computer_name, source_path)
        records += _parse_imaging_devices(registry, cs, computer_name, source_path)
        records += _parse_ide(registry, cs, computer_name, source_path)
        records += _parse_device_interfaces(registry, cs, computer_name, source_path)

    if not records:
        return [], stats

    stats = {"ok": True, "total_records": len(records), "control_set": control_set}
    for r in records:
        key = r["artifact_type"].split(":", 1)[-1] + "_records"
        stats[key] = stats.get(key, 0) + 1
    return records, stats


def _vsn(text) -> Optional[str]:
    """Volume serial number: decimal in the key name, shown as XXXX-XXXX."""
    try:
        h = f"{int(text):X}"
    except (TypeError, ValueError):
        return None
    return f"{h[:4]}-{h[4:]}" if len(h) >= 8 else h


def _parse_emdmgmt_name(name: str) -> dict:
    """EMDMgmt subkey names, split as RegRipper emdmgmt.pl does:
    _??_USBSTOR#<device>#<serial>#{53f56307-...}<volname>_<vsn> for USB
    volumes, otherwise <...>_<volname>_<vsn>."""
    if name.startswith("_??_USBSTOR"):
        parts = name.split("#", 3)
        vol = parts[3].replace("{53f56307-b6bf-11d0-94f2-00a0c91efb8b}", "") if len(parts) > 3 else ""
        volname, _, vsn = vol.partition("_")
        return {"device": parts[1] if len(parts) > 1 else None, "serial": parts[2] if len(parts) > 2 else None,
                "volume_name": volname or None, "volume_serial": _vsn(vsn)}
    parts = name.split("_")
    return {"device": None, "serial": None,
            "volume_name": parts[-2] if len(parts) >= 2 and parts[-2] else None,
            "volume_serial": _vsn(parts[-1]) if parts else None}


def parse_software(
    software_hive_path: Path, computer_name: Optional[str] = None, evidence_paths: Optional[dict] = None,
) -> tuple[list[dict], dict]:
    """Parses the SOFTWARE-hive artifacts in this category: the Windows
    Portable Devices friendly-name cache (see module docstring for why
    this is SOFTWARE, not SYSTEM as the reference claims) and ReadyBoost
    device-usage history (EMDMgmt -- routed here from the "third_party_
    tools_and_applications" reference category's "External Device
    Management" entry, since it's a real USB/removable-media artifact,
    not a third-party tool). Never raises."""
    stats: dict = {"ok": False}
    registry = _open_hive(software_hive_path)
    if registry is None:
        return [], stats

    source_path = (evidence_paths or {}).get(str(software_hive_path), str(software_hive_path))
    key = _open_key(registry, _WPD_DEVICES_SOFTWARE_PATH)
    records: list[dict] = []
    if key is not None:
        try:
            subkeys = list(key.subkeys())
        except Exception as exc:  # noqa: BLE001
            log.warning("Could not enumerate Windows Portable Devices\\Devices: %s", exc)
            subkeys = []
        for sub in subkeys:
            try:
                device_id = sub.name()
            except Exception as exc:  # noqa: BLE001
                log.warning("Could not read a Windows Portable Devices subkey: %s", exc)
                continue
            # Key name holds the device and its serial between "#"s, after
            # "##" or "??" (RegRipper portdev.pl); FriendlyName is the drive
            # letter or volume label.
            half = None
            if "##" in device_id:
                half = device_id.split("##")[1]
            if "??" in device_id:
                half = device_id.split("??")[1]
            parts = half.split("#") if half else []
            records.append(_record(
                "usb:portable_device_friendly_name", computer_name, source_path,
                {
                    "key_path": f"{_WPD_DEVICES_SOFTWARE_PATH}\\{device_id}",
                    "device_id": device_id,
                    "device": parts[1] if len(parts) > 1 else None,
                    "serial": parts[2] if len(parts) > 2 else None,
                    "friendly_name": _value(sub, "FriendlyName"),
                    "values": _dump_key_values(sub),
                    "key_last_write_time": _key_time(sub),
                },
            ))

    emdmgmt_key = _open_key(registry, _EMDMGMT_PATH)
    if emdmgmt_key is not None:
        try:
            emd_subkeys = list(emdmgmt_key.subkeys())
        except Exception as exc:  # noqa: BLE001
            log.warning("Could not enumerate EMDMgmt subkeys: %s", exc)
            emd_subkeys = []
        for sub in emd_subkeys:
            try:
                device_key_name = sub.name()
            except Exception as exc:  # noqa: BLE001
                log.warning("Could not read an EMDMgmt subkey: %s", exc)
                continue
            values = _dump_key_values(sub)
            if not values:
                continue
            fields = _parse_emdmgmt_name(device_key_name)
            last_tested = _filetime_to_iso(_value(sub, "LastTestedTime"))
            records.append(_record(
                "usb:readyboost_device_history", computer_name, source_path,
                {"key_path": f"{_EMDMGMT_PATH}\\{device_key_name}", "device_key": device_key_name, **fields,
                 "last_tested_time": last_tested,
                 "values": values, "key_last_write_time": _key_time(sub)},
            ))
            if last_tested:
                records.append(_record(
                    "usb:readyboost_event", computer_name, source_path,
                    {"key_path": f"{_EMDMGMT_PATH}\\{device_key_name}", "device_key": device_key_name, **fields},
                    timestamp=last_tested, kind="event", timestamp_desc="Last Tested",
                ))

    records += _parse_audio_endpoints(registry, computer_name, source_path)

    stats = {"ok": True, "total_records": len(records)}
    for r in records:
        key_name = r["artifact_type"].split(":", 1)[-1] + "_records"
        stats[key_name] = stats.get(key_name, 0) + 1
    return records, stats


def _parse_audio_endpoints(registry, computer_name, source_path: str) -> list[dict]:
    records: list[dict] = []
    for flow in ("Capture", "Render"):
        key_path = f"{_MMDEVICES_AUDIO_PATH}\\{flow}"
        key = _open_key(registry, key_path)
        if key is None:
            continue
        try:
            endpoints = list(key.subkeys())
        except Exception as exc:  # noqa: BLE001
            log.warning("Could not enumerate %s: %s", key_path, exc)
            continue
        for endpoint in endpoints:
            try:
                properties = endpoint.subkey("Properties")
            except Exception:  # noqa: BLE001 -- audiodev.pl skips endpoints without Properties
                continue
            description = _value(properties, _AUDIO_DEVICE_DESC_PROPERTY)
            if description is None:
                continue
            records.append(_record("usb:audio_endpoint", computer_name, source_path, {
                "key_path": f"{key_path}\\{endpoint.name()}",
                "flow": flow.lower(),
                "endpoint_id": endpoint.name(),
                "device_description": description,
                "values": _dump_key_values(endpoint),
                "properties_key_last_write_time": _key_time(properties),
                "key_last_write_time": _key_time(endpoint),
            }))
    return records


def run(
    system_hive_path: Optional[Path], software_hive_path: Optional[Path] = None, computer_name: Optional[str] = None,
    evidence_paths: Optional[dict] = None,
) -> tuple[list[dict], dict]:
    """Entry point matching this project's other parsers' run() signature.
    Never raises."""
    all_records: list[dict] = []
    total_stats: dict = {"ok": False}

    if system_hive_path is not None:
        records, stats = parse_system(system_hive_path, computer_name=computer_name, evidence_paths=evidence_paths)
        all_records.extend(records)
        if stats["ok"]:
            total_stats["ok"] = True
            for k, v in stats.items():
                if k != "ok":
                    total_stats[k] = total_stats.get(k, 0) + v

    if software_hive_path is not None:
        records, stats = parse_software(software_hive_path, computer_name=computer_name, evidence_paths=evidence_paths)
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
    parser = argparse.ArgumentParser(description="Extract USB/hardware device registry entries (USBSTOR, USB, Bluetooth, WPD, IDE, MountedDevices).")
    parser.add_argument("--system-hive", type=Path, default=None)
    parser.add_argument("--software-hive", type=Path, default=None)
    parser.add_argument("-o", "--output", type=Path, default=None)
    parser.add_argument("--comp-name", default=None)
    args = parser.parse_args()

    logging.basicConfig(level=logging.WARNING, format="%(levelname)s: %(message)s", stream=sys.stderr)
    records, stats = run(args.system_hive, args.software_hive, computer_name=args.comp_name)

    out = open(args.output, "w") if args.output else sys.stdout
    try:
        for rec in records:
            out.write(json.dumps(rec) + "\n")
    finally:
        if args.output:
            out.close()

    problems = []
    if not stats["ok"]:
        problems.append("SYSTEM/SOFTWARE hive could not be parsed")
    _summarize(len(records), problems, args.output or "stdout")
    if not stats["ok"]:
        sys.exit(1)


if __name__ == "__main__":
    main()

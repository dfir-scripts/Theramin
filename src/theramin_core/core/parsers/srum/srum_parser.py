#!/usr/bin/env python3
r"""
srum_parser.py -- SRUDB.dat (System Resource Usage Monitor).

Decoded tables: Application Resource Usage, Network Data Usage, Network
Connectivity Usage (+ WLAN SSIDs from the SOFTWARE hive), Push
Notifications, Energy Usage (+ LT) and App Timeline (every column; its
0x2A2A2A2A "no value" is null). TimeStamp is an OLE Automation
Date, not a FILETIME. Read with their columns as stored: Energy
Estimation (BinaryData), vfuprov (Usage), Tagged Energy (Metadata,
Energy Data, Tag) and the server SDP Volume / Physical Disk / Cpu /
Network providers; binary columns are hex, undecoded. Table names are the
providers' own (SOFTWARE\Microsoft\Windows NT\CurrentVersion\SRUM\Extensions).

Records: one event per table row at its TimeStamp (Plaso: Recorded Time),
plus an srum:time_event for each FILETIME the row has (ConnectStartTime,
EventTimestamp, App Timeline EndTime, vfuprov StartTime/EndTime).

Runs as a standalone script, installed as th_srum_parser.py.

Credits:
  - GUIDs, columns and identifier mapping for Application Resource Usage
    and Network Data Usage from Plaso's esedb_plugins/srum.py
    (log2timeline/plaso).
  - Column names for the other tables from Eric Zimmerman's
    SrumData/Srum.cs (github.com/EricZimmerman/Srum, MIT); vfuprov
    StartTime/EndTime as FILETIMEs there, in srum-dump's template and in
    dissect.target's sru plugin.
  - Text columns decoded as srum-dump's blob_to_string does (Mark Baggett,
    github.com/MarkBaggett/srum-dump, GPL-3.0).
  - ESE access via pyesedb from libyal's libesedb, Joachim Metz; a table
    libesedb can't open (a dirty database mid-split) is read with Fox-IT's
    dissect.esedb (Apache-2.0) when it is installed.

Usage:
    srum_parser.py SRUDB.dat [--software-hive SOFTWARE] -o out.jsonl [--format jsonl|json|csv] [--comp-name NAME]
"""
from __future__ import annotations

import argparse
import functools
import json
import logging
import re
import struct
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

try:
    import pyesedb
except ImportError:
    sys.exit("Missing dependency: pyesedb (already used by webcache.py). Install with:\n    pip install libesedb-python --break-system-packages")

try:
    from Registry import Registry
except ImportError:
    sys.exit("Missing dependency: python-registry (already used by autostart_parser.py). Install with:\n    pip install python-registry --break-system-packages")

# A second ESE reader for a table libesedb can't open. Optional: without it such a table is left out, as before.
# Checked 2026-11-20 on the 19 distinct real SRUDB.dat files here: dissect's live rows (tags not flagged deleted)
# equal libesedb's on every table, 1,522,816 rows and 25.1M cells; it returns deleted tags too (SRUM's pruned rows),
# hence the flag test in _dissect_table.
try:
    from dissect.esedb import EseDB as _DissectEseDB
    from dissect.esedb import compression as _dissect_compression
    from dissect.esedb.c_esedb import TAG_FLAG as _TAG_FLAG, TAGFLD_HEADER as _TAGFLD_HEADER
    from importlib.metadata import version as _version
    SECOND_READER = f"dissect.esedb {_version('dissect.esedb')}"
except ImportError:  # pragma: no cover -- depends on the install
    _DissectEseDB = None
    SECOND_READER = None

log = logging.getLogger("srum_parser")
SOURCE_TOOL = "srum_parser.py (verified against Plaso esedb_plugins/srum.py + EricZimmerman/Srum's Srum.cs)"

_APPLICATION_RESOURCE_USAGE_GUID = "{D10CA2FE-6FCF-4F6D-848E-B2E99266FA89}"
_NETWORK_DATA_USAGE_GUID = "{973F5D5C-1D90-4944-BE8E-24B94231A174}"

_NETWORK_CONNECTIVITY_USAGE_GUID = "{DD6636C4-8929-4683-974E-22C046A43763}"
_PUSH_NOTIFICATION_GUID = "{D10CA2FE-6FCF-4F6D-848E-B2E99266FA86}"
_ENERGY_USAGE_LT_GUID = "{FEE4E14F-02A9-4550-B5CE-5FA2DA202E37}LT"
_ENERGY_USAGE_GUID = "{FEE4E14F-02A9-4550-B5CE-5FA2DA202E37}"
_APP_TIMELINE_GUID = "{5C8CF1C7-7257-4F13-B223-970EF5939312}"
_ENERGY_ESTIMATION_GUID = "{DA73FB89-2BEA-4DDC-86B8-6E048C6DA477}"
_VFUPROV_GUID = "{7ACBBAA3-D029-4BE4-9A7A-0885927F1D8F}"
_TAGGED_ENERGY_GUID = "{B6D82AF1-F780-4E17-8077-6CB9AD8A6FC4}"
_SDP_VOLUME_GUID = "{17F4D97B-F26A-5E79-3A82-90040A47D13D}"
_SDP_PHYSICAL_DISK_GUID = "{841A7317-3805-518B-C2EA-AD224CB4AF84}"
_SDP_CPU_GUID = "{DC3D3B50-BB90-5066-FA4E-A5F90DD8B677}"
_SDP_NETWORK_GUID = "{EEE2F477-0659-5C47-EF03-6D6BEFD441B3}"

_APPLICATION_RESOURCE_USAGE_COLUMNS = {
    "application": "AppId",
    "user_identifier": "UserId",
    "background_bytes_read": "BackgroundBytesRead",
    "background_bytes_written": "BackgroundBytesWritten",
    "background_context_switches": "BackgroundContextSwitches",
    "background_cycle_time": "BackgroundCycleTime",
    "background_number_of_flushes": "BackgroundNumberOfFlushes",
    "background_number_of_read_operations": "BackgroundNumReadOperations",
    "background_number_of_write_operations": "BackgroundNumWriteOperations",
    "face_time": "FaceTime",
    "foreground_bytes_read": "ForegroundBytesRead",
    "foreground_bytes_written": "ForegroundBytesWritten",
    "foreground_context_switches": "ForegroundContextSwitches",
    "foreground_cycle_time": "ForegroundCycleTime",
    "foreground_number_of_flushes": "ForegroundNumberOfFlushes",
    "foreground_number_of_read_operations": "ForegroundNumReadOperations",
    "foreground_number_of_write_operations": "ForegroundNumWriteOperations",
}

_NETWORK_DATA_USAGE_COLUMNS = {
    "application": "AppId",
    "user_identifier": "UserId",
    "bytes_received": "BytesRecvd",
    "bytes_sent": "BytesSent",
    "interface_luid": "InterfaceLuid",
    "l2_profile_flags": "L2ProfileFlags",
    "l2_profile_identifier": "L2ProfileId",
    "wake_count": "WakeCount",
}

_NETWORK_CONNECTIVITY_USAGE_COLUMNS = {
    "application": "AppId",
    "user_identifier": "UserId",
    "interface_luid": "InterfaceLuid",
    "l2_profile_flags": "L2ProfileFlags",
    "l2_profile_identifier": "L2ProfileId",
    "connected_time": "ConnectedTime",
}

_PUSH_NOTIFICATION_COLUMNS = {
    "application": "AppId",
    "user_identifier": "UserId",
    "network_type": "NetworkType",
    "notification_type": "NotificationType",
    "payload_size": "PayloadSize",
    "connection_type": "ConnectionType",
}

_ENERGY_USAGE_LT_COLUMNS = {
    "application": "AppId",
    "user_identifier": "UserId",
    "configuration_hash": "ConfigurationHash",
    "cycle_count": "CycleCount",
    "designed_capacity": "DesignedCapacity",
    "full_charged_capacity": "FullChargedCapacity",
    "active_ac_time": "ActiveAcTime",
    "active_dc_time": "ActiveDcTime",
    "active_discharge_time": "ActiveDischargeTime",
    "active_energy": "ActiveEnergy",
    "cs_ac_time": "CsAcTime",
    "cs_dc_time": "CsDcTime",
    "cs_discharge_time": "CsDischargeTime",
    "cs_energy": "CsEnergy",
    "battery_count": "BatteryCount",
    "battery_charge_limited": "BatteryChargeLimited",
}

_ENERGY_USAGE_COLUMNS = {
    "application": "AppId",
    "user_identifier": "UserId",
    "configuration_hash": "ConfigurationHash",
    "cycle_count": "CycleCount",
    "designed_capacity": "DesignedCapacity",
    "full_charged_capacity": "FullChargedCapacity",
    "state_transition": "StateTransition",
    "charge_level": "ChargeLevel",
    "battery_count": "BatteryCount",
    "battery_charge_limited": "BatteryChargeLimited",
}

# Names as dissect.target's sru plugin gives them; the *_s columns are
# "seconds in each state during the span" (SrumECmd, Issue #9).
_APP_TIMELINE_COLUMNS = {
    "application": "AppId",
    "user_identifier": "UserId",
    "duration_ms": "DurationMS",
    "flags": "Flags",
    "span_ms": "SpanMS",
    "timeline_end": "TimelineEnd",
    "in_focus_timeline": "InFocusTimeline",
    "user_input_timeline": "UserInputTimeline",
    "comp_rendered_timeline": "CompRenderedTimeline",
    "comp_dirtied_timeline": "CompDirtiedTimeline",
    "comp_propagated_timeline": "CompPropagatedTimeline",
    "audio_in_timeline": "AudioInTimeline",
    "audio_out_timeline": "AudioOutTimeline",
    "cpu_timeline": "CpuTimeline",
    "disk_timeline": "DiskTimeline",
    "network_timeline": "NetworkTimeline",
    "mbb_timeline": "MBBTimeline",
    "in_focus_s": "InFocusS",
    "psm_foreground_s": "PSMForegroundS",
    "user_input_s": "UserInputS",
    "comp_rendered_s": "CompRenderedS",
    "comp_dirtied_s": "CompDirtiedS",
    "comp_propagated_s": "CompPropagatedS",
    "audio_in_s": "AudioInS",
    "audio_out_s": "AudioOutS",
    "cycles": "Cycles",
    "cycles_breakdown": "CyclesBreakdown",
    "cycles_attr": "CyclesAttr",
    "cycles_attr_breakdown": "CyclesAttrBreakdown",
    "cycles_wob": "CyclesWOB",
    "cycles_wob_breakdown": "CyclesWOBBreakdown",
    "disk_raw": "DiskRaw",
    "network_tail_raw": "NetworkTailRaw",
    "network_bytes_raw": "NetworkBytesRaw",
    "mbb_tail_raw": "MBBTailRaw",
    "mbb_bytes_raw": "MBBBytesRaw",
    "display_required_s": "DisplayRequiredS",
    "display_required_timeline": "DisplayRequiredTimeline",
    "keyboard_input_timeline": "KeyboardInputTimeline",
    "keyboard_input_s": "KeyboardInputS",
    "mouse_input_s": "MouseInputS",
}

# App Timeline's "no value" ("********"), as dissect.target's sru tool reads it.
_APP_TIMELINE_NULLS = (0x2A2A2A2A, 0x2A2A2A2A2A2A2A2A)

_ENERGY_ESTIMATION_COLUMNS = {
    "application": "AppId",
    "user_identifier": "UserId",
    "binary_data": "BinaryData",
}

_VFUPROV_COLUMNS = {
    "application": "AppId",
    "user_identifier": "UserId",
    "flags": "Flags",
    "usage": "Usage",
}

_TAGGED_ENERGY_COLUMNS = {
    "application": "AppId",
    "user_identifier": "UserId",
    "metadata": "Metadata",
    "energy_data": "Energy Data",
    "tag": "Tag",
}

_SDP_VOLUME_COLUMNS = {
    "application": "AppId",
    "user_identifier": "UserId",
    "total": "Total",
    "used": "Used",
}

_SDP_PHYSICAL_DISK_COLUMNS = {
    "application": "AppId",
    "user_identifier": "UserId",
    "size_in_bytes": "SizeInBytes",
}

_SDP_CPU_COLUMNS = {
    "application": "AppId",
    "user_identifier": "UserId",
    "processor_time": "ProcessorTime",
}

_SDP_NETWORK_COLUMNS = {
    "application": "AppId",
    "user_identifier": "UserId",
    "bytes_in_bound": "BytesInBound",
    "bytes_out_bound": "BytesOutBound",
    "bytes_total": "BytesTotal",
}

_BINARY_COLUMN_TYPES = {pyesedb.column_types.BINARY_DATA, pyesedb.column_types.LARGE_BINARY_DATA}
_TEXT_COLUMN_TYPES = {pyesedb.column_types.TEXT, pyesedb.column_types.LARGE_TEXT}

_OLE_AUTOMATION_EPOCH = datetime(1899, 12, 30, tzinfo=timezone.utc)
_FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)


def _ole_automation_date_to_iso(raw: bytes) -> Optional[str]:
    """OLE Automation Date (days since 1899-12-30) -> ISO UTC."""
    if not raw:
        return None
    try:
        if len(raw) == 4:
            days = struct.unpack("<f", raw)[0]
        elif len(raw) == 8:
            days = struct.unpack("<d", raw)[0]
        else:
            return None
        return (_OLE_AUTOMATION_EPOCH + timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError, struct.error):
        return None


def _filetime_to_iso(value: Optional[int]) -> Optional[str]:
    if not value:
        return None
    try:
        return (_FILETIME_EPOCH + timedelta(microseconds=value / 10)).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return None


def _decode_sid(raw: bytes) -> Optional[str]:
    if not raw or len(raw) < 8:
        return None
    try:
        revision = raw[0]
        sub_authority_count = raw[1]
        authority = int.from_bytes(raw[2:8], byteorder="big")
        expected_len = 8 + (sub_authority_count * 4)
        if len(raw) < expected_len:
            return None
        sub_authorities = [
            struct.unpack_from("<I", raw, 8 + i * 4)[0] for i in range(sub_authority_count)
        ]
        return "S-" + "-".join(str(x) for x in [revision, authority] + sub_authorities)
    except (struct.error, IndexError):
        return None


def _build_identifier_mappings(esedb_file, second_reader=None, recovered: Optional[list] = None) -> dict[int, str]:
    """SruDbIdMapTable: id -> app name / user SID."""
    mappings: dict[int, str] = {}
    try:
        try:
            table = esedb_file.get_table_by_name("SruDbIdMapTable")
        except Exception:  # noqa: BLE001
            table = None
        if table is None:
            log.warning("SruDbIdMapTable not found -- AppId/UserId values will stay numeric")
            return mappings

        try:
            col_index = {table.get_column(i).name: i for i in range(table.number_of_columns)}
            number_of_records = table.number_of_records
        except Exception as exc:  # noqa: BLE001
            table = _read_again(second_reader, "SruDbIdMapTable", "identifier map", exc, recovered)
            if table is None:
                raise
            col_index = {table.get_column(i).name: i for i in range(table.number_of_columns)}
            number_of_records = table.number_of_records
        for row_i in range(number_of_records):
            try:
                record = table.get_record(row_i)
                id_index = record.get_value_data_as_integer(col_index["IdIndex"])
                id_type = record.get_value_data_as_integer(col_index["IdType"])
                id_blob = record.get_value_data(col_index["IdBlob"])
                if id_index is None or id_blob is None:
                    continue
                if id_type == 3:
                    resolved = _decode_sid(id_blob)
                else:
                    try:
                        resolved = id_blob.decode("utf-16-le").rstrip("\x00")
                    except UnicodeDecodeError:
                        resolved = None
                if resolved:
                    mappings[id_index] = resolved
            except Exception as exc:  # noqa: BLE001
                log.debug("Could not read a SruDbIdMapTable row: %s", exc)
                continue
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not read SruDbIdMapTable: %s: %s", type(exc).__name__, exc)
    return mappings


def _build_ssid_mappings(software_hive_path: Optional[Path]) -> dict[int, str]:
    """WLAN profile index -> SSID, from the SOFTWARE hive."""
    mappings: dict[int, str] = {}
    if software_hive_path is None:
        return mappings
    try:
        fh = software_hive_path.open("rb")
    except OSError as exc:
        log.warning("Could not open %s for SSID resolution: %s", software_hive_path, exc)
        return mappings

    try:
        try:
            registry = Registry.Registry(fh)
            interfaces_key = registry.open(r"Microsoft\WlanSvc\Interfaces")
        except Registry.RegistryKeyNotFoundException:
            log.debug("No Microsoft\\WlanSvc\\Interfaces key -- no WLAN profiles on this system")
            return mappings
        except Exception as exc:  # noqa: BLE001
            log.warning("Could not open %s: %s: %s", software_hive_path, type(exc).__name__, exc)
            return mappings

        for iface_key in interfaces_key.subkeys():
            try:
                profiles_key = iface_key.subkey("Profiles")
            except Registry.RegistryKeyNotFoundException:
                continue
            for profile_key in profiles_key.subkeys():
                try:
                    profile_index = profile_key.value("ProfileIndex").value()
                    metadata_key = profile_key.subkey("MetaData")
                    channel_hints = metadata_key.value("Channel Hints").value()
                except (Registry.RegistryKeyNotFoundException, Registry.RegistryValueNotFoundException):
                    continue
                if not channel_hints or len(channel_hints) < 4:
                    continue
                try:
                    name_len = struct.unpack_from("<I", channel_hints, 0)[0]
                    ssid = channel_hints[4:4 + name_len].decode("utf-8", errors="replace")
                except (struct.error, IndexError):
                    continue
                if ssid:
                    mappings[int(profile_index)] = ssid
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not walk WLAN profile keys in %s: %s: %s", software_hive_path, type(exc).__name__, exc)
    finally:
        fh.close()

    return mappings


def _raw_value(record, idx: int) -> Optional[bytes]:
    if record.is_long_value(idx):
        long_value = record.get_value_data_as_long_value(idx)
        return long_value.get_data() if long_value is not None else None
    return record.get_value_data(idx)


def _binary_value(record, idx: int) -> Optional[str]:
    """A binary column as hex; long values are read whole."""
    raw = _raw_value(record, idx)
    return raw.hex() if raw else None


def _text_value(record, idx: int) -> Optional[str]:
    """A text column: UTF-16LE when it looks like it, else latin-1 (srum-dump's blob_to_string)."""
    raw = _raw_value(record, idx)
    if not raw:
        return None
    if re.match(rb"^(?:[^\x00]\x00)+(?:\x00\x00)?$", raw):
        return raw.decode("utf-16-le").rstrip("\x00")
    return raw.decode("latin-1").rstrip("\x00")


class _Column:
    __slots__ = ("name", "type")

    def __init__(self, name: str, type_: int):
        self.name, self.type = name, type_


# libesedb's get_value_data_as_integer: (signed) for each integer column type; any other type raises, as it does.
_INTEGER_TYPES = {1: False, 2: False, 3: True, 4: True, 5: True, 14: False, 15: True, 17: False}


class _Record:
    """One row of a _DissectTable, with the pyesedb record calls the readers here make."""
    __slots__ = ("_table", "_values")

    def __init__(self, table: "_DissectTable", values: list):
        self._table, self._values = table, values

    def is_long_value(self, idx: int) -> bool:
        return False  # long values are read whole already

    def get_value_data_as_long_value(self, idx: int):
        return None

    def get_value_data(self, idx: int) -> Optional[bytes]:
        return self._values[idx]

    def get_value_data_as_integer(self, idx: int) -> Optional[int]:
        signed = _INTEGER_TYPES.get(self._table.get_column(idx).type)
        if signed is None:
            raise TypeError(f"column type {self._table.get_column(idx).type} isn't an integer")
        value = self._values[idx]
        return None if value is None else int.from_bytes(value, "little", signed=signed)


class _DissectTable:
    """A table read with dissect.esedb, offering the pyesedb table calls the readers here make. Live rows only;
    each value as libesedb gives it (long values whole, compressed tagged values decompressed), None for a null or
    empty one -- so the table is decoded by the same code as one libesedb reads."""

    def __init__(self, columns: list[_Column], rows: list[list]):
        self._columns, self._rows = columns, rows
        self.number_of_columns = len(columns)
        self.number_of_records = len(rows)

    def get_column(self, idx: int) -> _Column:
        return self._columns[idx]

    def get_record(self, idx: int) -> _Record:
        return _Record(self, self._rows[idx])


def _dissect_table(path, name: str) -> _DissectTable:
    """Read one table with dissect.esedb. dissect walks the B-tree and returns every tag, including those flagged
    deleted (SRUM's pruned rows: on TESTPC06 36 App Timeline rows, all deleted, on one page with the table's
    lowest IDs); libesedb leaves those out, as Windows does, and so does this."""
    with path.open("rb") as fh:
        table = _DissectEseDB(fh).table(name)
        columns = list(table.columns)
        rows = []
        for rec in table.records():
            if rec._node.tag.flags & _TAG_FLAG.Deleted:
                continue
            data, row = rec._data, []
            for column in columns:
                if column.is_tagged:
                    field, value = data._get_tagged(column)
                    if value is not None:
                        value = bytes(value)
                        if field.flags & _TAGFLD_HEADER.Separated:
                            value = table.get_long_value(value)
                        elif field.flags & _TAGFLD_HEADER.Compressed:
                            value = _dissect_compression.decompress(value)
                else:
                    value = data.get(column, raw=True)
                row.append(bytes(value) if value else None)
            rows.append(row)
    return _DissectTable([_Column(c.name, int(c.type.value)) for c in columns], rows)


def _first_part(exc: Exception) -> str:
    return f"{type(exc).__name__}: " + " ".join(str(exc).split(". ")[:1]).strip()


def _read_again(second_reader, name: str, artifact_type: str, exc: Exception, recovered: Optional[list]):
    """A table libesedb can't open, read with the second reader: its _DissectTable, else None. What happened goes
    into recovered (read) or is logged (not read: main() names the table from damaged)."""
    if second_reader is None:
        return None
    try:
        table = second_reader(name)
    except Exception as second:  # noqa: BLE001
        log.debug("%s can't be read by %s either: %s", name, SECOND_READER, second)
        return None
    if recovered is not None:
        recovered.append({"table": name, "artifact_type": artifact_type, "error": _first_part(exc),
                          "rows": table.number_of_records, "reader": SECOND_READER})
    return table


def _find_table_by_guid(esedb_file, guid: str):
    try:
        return esedb_file.get_table_by_name(guid)
    except Exception:  # noqa: BLE001
        return None


# Plaso's wording where srum.py names the time (ConnectStartTime); the others it doesn't read.
_FILETIME_FIELD_DESC = {
    "connect_start_time": "Last Connection Time",
    "end_time": "End Time",
    "event_timestamp": "Event Time",
    "start_time": "Start Time",
}


def _rows(records: list[dict]) -> int:
    return sum(r["artifact_type"] != "srum:time_event" for r in records)


def _parse_guid_table(
    esedb_file,
    table_guid: str,
    columns_map: dict[str, str],
    identifier_mappings: dict[int, str],
    artifact_type: str,
    computer_name: Optional[str],
    source_path: str,
    filetime_fields: tuple[tuple[str, str], ...] = (),
    ssid_mappings: Optional[dict[int, str]] = None,
    null_values: tuple[int, ...] = (),
    damaged: Optional[list] = None,
    second_reader=None,
    recovered: Optional[list] = None,
) -> list[dict]:
    """damaged: a list the tables libesedb can't read are added to ({"table", "artifact_type", "error"}); such a table
    gives no records and the others are still read (DESKTOP-TEST002's App Timeline table, 2026-11-14: libesedb couldn't
    count its records -- "unable to retrieve split sub node" -- and one table's error had stopped the whole parse).
    second_reader: called with the table's name when libesedb can't open it (_dissect_table); its rows are decoded
    as libesedb's would be and marked data.read_with; recovered lists such tables."""
    table = _find_table_by_guid(esedb_file, table_guid)
    if table is None:
        return []

    read_with = None
    try:
        col_index = {table.get_column(i).name: i for i in range(table.number_of_columns)}
        col_type = {table.get_column(i).name: table.get_column(i).type for i in range(table.number_of_columns)}
        number_of_records = table.number_of_records
    except Exception as exc:  # noqa: BLE001 -- a damaged table: its records are lost, the others' aren't
        log.debug("table %s can't be read: %s: %s", table_guid, type(exc).__name__, exc)  # main() says it once
        table = _read_again(second_reader, table_guid, artifact_type, exc, recovered)
        if table is None:
            if damaged is not None:
                damaged.append({"table": table_guid, "artifact_type": artifact_type, "error": _first_part(exc)})
            return []
        read_with = f"{SECOND_READER} (libesedb could not open this table)"
        col_index = {table.get_column(i).name: i for i in range(table.number_of_columns)}
        col_type = {table.get_column(i).name: table.get_column(i).type for i in range(table.number_of_columns)}
        number_of_records = table.number_of_records
    timestamp_idx = col_index.get("TimeStamp")

    records: list[dict] = []
    for row_i in range(number_of_records):
        try:
            record = table.get_record(row_i)
        except Exception as exc:  # noqa: BLE001
            log.debug("Could not read a row in %s: %s", table_guid, exc)
            continue

        timestamp_iso = None
        if timestamp_idx is not None:
            try:
                timestamp_iso = _ole_automation_date_to_iso(record.get_value_data(timestamp_idx))
            except Exception:  # noqa: BLE001
                pass

        data: dict = {}
        for attr_name, column_name in columns_map.items():
            idx = col_index.get(column_name)
            if idx is None:
                data[attr_name] = None
                continue
            try:
                if col_type[column_name] in _BINARY_COLUMN_TYPES:
                    value = _binary_value(record, idx)
                elif col_type[column_name] in _TEXT_COLUMN_TYPES:
                    value = _text_value(record, idx)
                else:
                    value = record.get_value_data_as_integer(idx)
                    if value is None:
                        value = record.get_value_data(idx)
            except Exception:  # noqa: BLE001
                value = None
            if value in null_values and isinstance(value, int):
                value = None

            if attr_name in ("application", "user_identifier") and value is not None:
                value = identifier_mappings.get(value, value)
            data[attr_name] = value

        for attr_name, column_name in filetime_fields:
            raw_ft = None
            if column_name in col_index:
                try:
                    raw_ft = record.get_value_data_as_integer(col_index[column_name])
                except Exception:  # noqa: BLE001
                    raw_ft = None
            data[attr_name] = _filetime_to_iso(raw_ft)

        if ssid_mappings is not None and "l2_profile_identifier" in data:
            profile_id = data["l2_profile_identifier"]
            data["l2_profile_name"] = ssid_mappings.get(profile_id) if profile_id is not None else None
        if read_with:
            data["read_with"] = read_with

        user = data.get("user_identifier") if isinstance(data.get("user_identifier"), str) else None
        records.append({
            "timestamp": timestamp_iso,
            "timestamp_desc": "Recorded Time" if timestamp_iso else None,
            "kind": "event",
            "artifact_type": artifact_type,
            "computer_name": computer_name,
            "user": user,
            "source_tool": SOURCE_TOOL,
            "source_path": source_path,
            "data": data,
        })
        for attr_name, _column_name in filetime_fields:
            if not data.get(attr_name):
                continue
            records.append({
                "timestamp": data[attr_name],
                "timestamp_desc": _FILETIME_FIELD_DESC[attr_name],
                "kind": "event",
                "artifact_type": "srum:time_event",
                "computer_name": computer_name,
                "user": user,
                "source_tool": SOURCE_TOOL,
                "source_path": source_path,
                "data": {
                    "event": attr_name,
                    "record_type": artifact_type,
                    "recorded_time": timestamp_iso,
                    **{k: data.get(k) for k in ("application", "user_identifier", "l2_profile_name", "read_with") if k in data},
                },
            })

    return records


def run(
    srum_hive_path: Path,
    computer_name: Optional[str] = None,
    software_hive_path: Optional[Path] = None,
    evidence_paths: Optional[dict] = None,
) -> tuple[list[dict], dict]:
    """Parse SRUDB.dat (a pathlib.Path or a dissect virtual path). Never raises."""
    stats = {
        "ok": False,
        "application_usage_records": 0,
        "network_usage_records": 0,
        "network_connectivity_records": 0,
        "push_notification_records": 0,
        "energy_usage_records": 0,
        "app_timeline_records": 0,
        "energy_estimation_records": 0,
        "vfuprov_records": 0,
        "tagged_energy_records": 0,
        "sdp_records": 0,
        "identifiers_mapped": 0,
        "ssids_mapped": 0,
    }
    try:
        fh = srum_hive_path.open("rb")
        esedb_file = pyesedb.file()
        esedb_file.open_file_object(fh)
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not open %s: %s: %s", srum_hive_path, type(exc).__name__, exc)
        return [], stats

    source_path = (evidence_paths or {}).get(str(srum_hive_path), str(srum_hive_path))
    ssid_mappings = _build_ssid_mappings(software_hive_path)
    stats["ssids_mapped"] = len(ssid_mappings)

    damaged: list = []
    recovered: list = []
    stats["damaged_tables"] = damaged
    stats["recovered_tables"] = recovered
    second_reader = functools.partial(_dissect_table, srum_hive_path) if _DissectEseDB is not None else None
    read_table = functools.partial(_parse_guid_table, damaged=damaged, second_reader=second_reader, recovered=recovered)
    try:
        identifier_mappings = _build_identifier_mappings(esedb_file, second_reader, recovered)
        stats["identifiers_mapped"] = len(identifier_mappings)

        app_records = read_table(
            esedb_file, _APPLICATION_RESOURCE_USAGE_GUID, _APPLICATION_RESOURCE_USAGE_COLUMNS,
            identifier_mappings, "srum:application_resource_usage", computer_name, source_path,
        )
        net_records = read_table(
            esedb_file, _NETWORK_DATA_USAGE_GUID, _NETWORK_DATA_USAGE_COLUMNS,
            identifier_mappings, "srum:network_data_usage", computer_name, source_path,
            ssid_mappings=ssid_mappings,
        )
        net_conn_records = read_table(
            esedb_file, _NETWORK_CONNECTIVITY_USAGE_GUID, _NETWORK_CONNECTIVITY_USAGE_COLUMNS,
            identifier_mappings, "srum:network_connectivity_usage", computer_name, source_path,
            filetime_fields=(("connect_start_time", "ConnectStartTime"),), ssid_mappings=ssid_mappings,
        )
        push_records = read_table(
            esedb_file, _PUSH_NOTIFICATION_GUID, _PUSH_NOTIFICATION_COLUMNS,
            identifier_mappings, "srum:push_notification", computer_name, source_path,
        )
        energy_lt_records = read_table(
            esedb_file, _ENERGY_USAGE_LT_GUID, _ENERGY_USAGE_LT_COLUMNS,
            identifier_mappings, "srum:energy_usage_lt", computer_name, source_path,
        )
        energy_records = read_table(
            esedb_file, _ENERGY_USAGE_GUID, _ENERGY_USAGE_COLUMNS,
            identifier_mappings, "srum:energy_usage", computer_name, source_path,
            filetime_fields=(("event_timestamp", "EventTimestamp"),),
        )
        timeline_records = read_table(
            esedb_file, _APP_TIMELINE_GUID, _APP_TIMELINE_COLUMNS,
            identifier_mappings, "srum:app_timeline", computer_name, source_path,
            filetime_fields=(("end_time", "EndTime"),), null_values=_APP_TIMELINE_NULLS,
        )
        estimation_records = read_table(
            esedb_file, _ENERGY_ESTIMATION_GUID, _ENERGY_ESTIMATION_COLUMNS,
            identifier_mappings, "srum:energy_estimation", computer_name, source_path,
        )
        vfuprov_records = read_table(
            esedb_file, _VFUPROV_GUID, _VFUPROV_COLUMNS,
            identifier_mappings, "srum:vfuprov", computer_name, source_path,
            filetime_fields=(("start_time", "StartTime"), ("end_time", "EndTime")),
        )
        tagged_energy_records = read_table(
            esedb_file, _TAGGED_ENERGY_GUID, _TAGGED_ENERGY_COLUMNS,
            identifier_mappings, "srum:tagged_energy", computer_name, source_path,
        )
        sdp_records = []
        for guid, columns, artifact_type in (
            (_SDP_VOLUME_GUID, _SDP_VOLUME_COLUMNS, "srum:sdp_volume"),
            (_SDP_PHYSICAL_DISK_GUID, _SDP_PHYSICAL_DISK_COLUMNS, "srum:sdp_physical_disk"),
            (_SDP_CPU_GUID, _SDP_CPU_COLUMNS, "srum:sdp_cpu"),
            (_SDP_NETWORK_GUID, _SDP_NETWORK_COLUMNS, "srum:sdp_network"),
        ):
            sdp_records += read_table(
                esedb_file, guid, columns, identifier_mappings, artifact_type, computer_name, source_path,
            )
    finally:
        esedb_file.close()
        fh.close()

    stats["application_usage_records"] = len(app_records)
    stats["network_usage_records"] = len(net_records)
    stats["network_connectivity_records"] = _rows(net_conn_records)
    stats["push_notification_records"] = len(push_records)
    stats["energy_usage_records"] = len(energy_lt_records) + _rows(energy_records)
    stats["app_timeline_records"] = _rows(timeline_records)
    stats["energy_estimation_records"] = len(estimation_records)
    stats["vfuprov_records"] = _rows(vfuprov_records)
    stats["tagged_energy_records"] = len(tagged_energy_records)
    stats["sdp_records"] = len(sdp_records)
    stats["ok"] = True
    return (
        app_records + net_records + net_conn_records + push_records
        + energy_lt_records + energy_records + timeline_records
        + estimation_records + vfuprov_records + tagged_energy_records + sdp_records
    ), stats


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _write_jsonl(records: list[dict], out) -> None:
    for rec in records:
        out.write(json.dumps(rec) + "\n")


def _write_json(records: list[dict], out) -> None:
    json.dump(records, out, indent=2)
    out.write("\n")


def _write_csv(records: list[dict], out) -> None:
    import csv

    envelope_fields = ["timestamp", "timestamp_desc", "kind", "artifact_type", "computer_name", "user", "source_tool", "source_path"]
    data_keys: list[str] = []
    seen: set[str] = set()
    for rec in records:
        for key in rec.get("data", {}):
            if key not in seen:
                seen.add(key)
                data_keys.append(key)

    writer = csv.DictWriter(out, fieldnames=envelope_fields + data_keys, restval="", extrasaction="ignore")
    writer.writeheader()
    for rec in records:
        row = {field: rec.get(field) for field in envelope_fields}
        for key, value in rec.get("data", {}).items():
            row[key] = json.dumps(value) if isinstance(value, (dict, list)) else value
        writer.writerow(row)


def _summarize(count: int, problems: list[str], *outputs) -> None:
    """Completion line on stderr; real problems as WARNING lines."""
    for problem in problems:
        log.warning("%s", problem)
    where = ", ".join(str(o) for o in outputs if o)
    name = Path(sys.argv[0]).name
    print(f"{name}: {count} record{'' if count == 1 else 's'} -> {where}" if count else f"{name}: nothing found -> {where}", file=sys.stderr)


def main() -> None:
    parser = argparse.ArgumentParser(description="Parse SRUDB.dat (Application Resource Usage, Network Data/Connectivity Usage, Push Notifications, Energy Usage, App Timeline, Energy Estimation, vfuprov, Tagged Energy, SDP providers).")
    parser.add_argument("srum_file", type=Path)
    parser.add_argument("--format", choices=["jsonl", "json", "csv"], default="jsonl")
    parser.add_argument("-o", "--output", type=Path, default=None)
    parser.add_argument("--csv-output", type=Path, default=None,
                        help="also write the records as CSV, from the same pass (no second parse)")
    parser.add_argument("--comp-name", default=None)
    parser.add_argument("--software-hive", type=Path, default=None, help="SOFTWARE hive, for L2ProfileId -> SSID resolution")
    args = parser.parse_args()

    logging.basicConfig(level=logging.WARNING, format="%(levelname)s: %(message)s", stream=sys.stderr)
    records, stats = run(args.srum_file, computer_name=args.comp_name, software_hive_path=args.software_hive)

    out = open(args.output, "w") if args.output else sys.stdout
    try:
        {"jsonl": _write_jsonl, "json": _write_json, "csv": _write_csv}[args.format](records, out)
    finally:
        if args.output:
            out.close()

    problems = []
    if not stats["ok"]:
        problems.append("SRUDB.dat could not be parsed")
    for d in stats.get("recovered_tables") or []:
        problems.append(f"{d['artifact_type']} table {d['table']}: libesedb could not open it ({d['error'][:120]}); "
                        f"read with {d['reader']}: {d['rows']:,} rows")
    for d in stats.get("damaged_tables") or []:
        also = "" if SECOND_READER else "; dissect.esedb (a second reader) isn't installed"
        problems.append(f"{d['artifact_type']} table {d['table']} unreadable ({d['error'][:120]}{also}): left out")
    if args.csv_output:
        with open(args.csv_output, "w", newline="") as csv_out:
            _write_csv(records, csv_out)
    _summarize(len(records), problems, args.output or "stdout", args.csv_output)
    if not stats["ok"]:
        sys.exit(1)


if __name__ == "__main__":
    main()

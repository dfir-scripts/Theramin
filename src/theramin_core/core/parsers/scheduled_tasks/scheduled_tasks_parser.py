#!/usr/bin/env python3
r"""
scheduled_tasks_parser.py
===========================
Parses Windows Scheduled Tasks from both of the two independent sources
Task Scheduler 2.0 (Vista+) leaves behind: the XML task definition files
under Windows/System32/Tasks, and the SOFTWARE hive's TaskCache registry
key. Emitted as two separate record streams -- this project's own
extraction/detection split (parsers extract; judgments across sources
are left to the case summary and saved queries) treats cross-referencing the
two sources to flag e.g. "task exists in the registry but its XML file
is missing" as a DETECTION-tier computed judgment, not something this
extraction-tier module does. That cross-reference is exactly the kind of
job the already-scoped-but-unbuilt persistence aggregator is for.

VERIFICATION:
- XML schema: Microsoft's own published Task Scheduler Schema XSD
  (learn.microsoft.com/en-us/windows/win32/taskschd/task-scheduler-schema,
  namespace http://schemas.microsoft.com/windows/2004/02/mit/task) --
  fetched and read directly, not recalled from training data. This is
  the authoritative source Windows itself validates against (developers
  registering tasks via ITaskFolder::RegisterTask are told to validate
  against this exact XSD), not a third-party reverse-engineering effort.
  All 8 trigger types (BootTrigger, RegistrationTrigger, IdleTrigger,
  TimeTrigger, EventTrigger, LogonTrigger, SessionStateChangeTrigger,
  CalendarTrigger) and all 4 action types (Exec, ComHandler, SendEmail,
  ShowMessage) are covered per that XSD; Exec (Command/Arguments/
  WorkingDirectory) is the highest-value field for execution evidence.
- File encoding: UTF-16LE with a BOM, per Task Scheduler's own
  `<?xml version="1.0" encoding="UTF-16"?>` declaration and multiple
  cross-corroborating DFIR sources -- detected per-file from the BOM
  rather than hardcoded (same "detect, don't assume" reasoning as
  pca_parser.py's encoding handling), since a hand-crafted or
  third-party-registered task could use a different encoding.
- Registry TaskCache DynamicInfo binary layout: confirmed directly from
  Plaso's real winreg_plugins/task_scheduler.py + its bundled dtFabric
  spec (task_scheduler.yaml), which itself cites libyal/winreg-kb's
  "Task Scheduler Keys" documentation as an independent cross-reference.
  Two record sizes exist -- 28 bytes (last_registered_time, launch_time)
  and 36 bytes (same plus a trailing unknown_time) -- both FILETIMEs.
  Plaso's own source has an explicit "TODO: Add support for the Triggers
  value" -- i.e. even Plaso doesn't decode that separate registry value,
  so this module doesn't either; the XML source above already carries
  full trigger detail for any task whose XML file still exists. The Tree
  key's "Id" value is documented (Plaso's own source) as a 78-byte
  UTF-16LE GUID string -- CONFIRMED REAL BUG, found running against a
  real SOFTWARE hive: that describes the raw on-disk bytes Plaso's own
  lower-level reading approach sees, but python-registry (this
  project's actual library) decodes the value's real REG_SZ type into a
  plain Python str itself, e.g. '{8E56C13E-...}' (38 chars, not 78 raw
  bytes). The original code assumed raw bytes needing a manual decode
  and silently discarded every real entry (see _decode_task_guid_id's
  own docstring for the full story -- 126/126 entries affected on the
  real image this was caught on, 0 of them raised or logged anything).
  Fixed to handle both shapes rather than re-assuming one. This module
  extends Plaso's own approach (which only keeps a task's leaf name) to
  track the full Tree path during the walk, since that's plain registry
  navigation, not a guessed binary format.

SchedulingAgent (schedagent.pl): the SOFTWARE key's OldName, LogPath,
MaxLogSizeKB, TasksFolder and LastTaskRun, one config record.
LastTaskRun is a SYSTEMTIME in local time (schedagent.pl's note), so it
stays in data as recorded, never in timestamp.

TaskCache values, Actions and DynamicInfo's 0x18 result from RECmd's
TaskCache plugin (Eric Zimmerman, RegistryPlugins); Tree key times as
RegRipper taskcache.pl reports them; Tree SD per Microsoft's Tarrask
write-up (2022).

SCOPE, stated plainly: Task Scheduler 2.0 only (Vista and later --
Windows/System32/Tasks XML files + the SOFTWARE hive TaskCache). The
legacy Task Scheduler 1.0 format (Windows/Tasks/*.job, pre-Vista, a
binary structure documented in MS-TSCH 2.4) is explicitly deferred, not
silently dropped.
"""
from __future__ import annotations

import argparse
import json
import logging
import struct
import sys
import uuid
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

try:
    from theramin_core.core.parsers.walk import walk_files
except ImportError:  # a standalone copy of this file: without the package, Path.rglob as before (an unreadable
    def walk_files(root, keep=None, skipped=None, logger=None):  # folder or file then stops it, as it used to)
        return iter([p for p in sorted(root.rglob("*")) if p.is_file() and (keep is None or keep(p))])

try:
    from Registry import Registry
except ImportError:
    sys.exit("Missing dependency: python-registry (already used by autostart_parser.py). Install with:\n    pip install python-registry --break-system-packages")

log = logging.getLogger("scheduled_tasks_parser")
SOURCE_TOOL = "scheduled_tasks_parser.py (verified against Microsoft's Task Scheduler Schema XSD + Plaso winreg_plugins/task_scheduler.py)"

_NS = "{http://schemas.microsoft.com/windows/2004/02/mit/task}"
_FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)

# Confirmed directly from Microsoft's own Task Scheduler Schema XSD.
_TRIGGER_TYPES = frozenset([
    "BootTrigger", "RegistrationTrigger", "IdleTrigger", "TimeTrigger",
    "EventTrigger", "LogonTrigger", "SessionStateChangeTrigger", "CalendarTrigger",
])
_ACTION_TYPES = frozenset(["Exec", "ComHandler", "SendEmail", "ShowMessage"])

# Confirmed directly from Plaso's real task_scheduler.yaml dtFabric spec.
_DYNAMIC_INFO_28 = struct.Struct("<IQQII")  # unknown1, last_registered_time, launch_time, unknown2, unknown3
_DYNAMIC_INFO_36 = struct.Struct("<IQQIIQ")  # + unknown_time


def _filetime_to_iso(value: Optional[int]) -> Optional[str]:
    if not value:
        return None
    try:
        return (_FILETIME_EPOCH + timedelta(microseconds=value / 10)).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return None


# ---------------------------------------------------------------------------
# XML task files (Windows/System32/Tasks)
# ---------------------------------------------------------------------------

def _decode_task_xml_bytes(raw: bytes) -> Optional[str]:
    """Task Scheduler writes UTF-16LE with a BOM, but this is detected
    per-file rather than assumed -- see module docstring."""
    if raw.startswith(b"\xff\xfe"):
        try:
            # Unlike "utf-8-sig", the plain "utf-16-le"/"utf-16-be" codecs
            # do NOT strip a leading BOM -- decoding the full bytes here
            # would leave a literal U+FEFF character before the XML
            # declaration, which real XML parsers reject. Slice it off.
            return raw[2:].decode("utf-16-le")
        except UnicodeDecodeError:
            return None
    if raw.startswith(b"\xfe\xff"):
        try:
            return raw[2:].decode("utf-16-be")
        except UnicodeDecodeError:
            return None
    if raw.startswith(b"\xef\xbb\xbf"):
        try:
            return raw.decode("utf-8-sig")
        except UnicodeDecodeError:
            return None
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        try:
            # Last resort: a real-world task lacking a BOM despite being UTF-16LE.
            return raw.decode("utf-16-le")
        except UnicodeDecodeError:
            return None


def _find(el, tag: str):
    if el is None:
        return None
    found = el.find(f"{_NS}{tag}")
    if found is None:
        found = el.find(tag)  # tolerate a task XML with no declared namespace
    return found


def _text(el, tag: str) -> Optional[str]:
    child = _find(el, tag)
    return child.text if child is not None and child.text else None


def _bool(el, tag: str) -> Optional[bool]:
    text = _text(el, tag)
    if text is None:
        return None
    return text.strip().lower() == "true"


def _local_tag(el) -> str:
    return el.tag.split("}")[-1]


def _parse_trigger(trigger_el) -> dict:
    tag = _local_tag(trigger_el)
    data = {
        "trigger_type": tag,
        "enabled": _bool(trigger_el, "Enabled"),
        "start_boundary": _text(trigger_el, "StartBoundary"),
        "end_boundary": _text(trigger_el, "EndBoundary"),
    }
    if tag == "LogonTrigger":
        data["user_id"] = _text(trigger_el, "UserId")
    elif tag == "SessionStateChangeTrigger":
        data["user_id"] = _text(trigger_el, "UserId")
        data["state_change"] = _text(trigger_el, "StateChange")
    elif tag == "EventTrigger":
        data["subscription"] = _text(trigger_el, "Subscription")
    return data


def _parse_action(action_el) -> dict:
    tag = _local_tag(action_el)
    data = {"action_type": tag}
    if tag == "Exec":
        data["command"] = _text(action_el, "Command")
        data["arguments"] = _text(action_el, "Arguments")
        data["working_directory"] = _text(action_el, "WorkingDirectory")
    elif tag == "ComHandler":
        data["class_id"] = _text(action_el, "ClassId")
    elif tag == "SendEmail":
        data["server"] = _text(action_el, "Server")
        data["to"] = _text(action_el, "To")
        data["subject"] = _text(action_el, "Subject")
    elif tag == "ShowMessage":
        data["title"] = _text(action_el, "Title")
        data["body"] = _text(action_el, "Body")
    return data


def _parse_one_task_xml(text: str, task_path: str, computer_name: Optional[str], source_path: str) -> Optional[dict]:
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        log.debug("Not valid XML, skipping %s: %s", source_path, exc)
        return None

    if _local_tag(root) != "Task":
        return None

    reg_info = _find(root, "RegistrationInfo")
    principal_el = _find(_find(root, "Principals"), "Principal")
    settings_el = _find(root, "Settings")
    triggers_el = _find(root, "Triggers")
    actions_el = _find(root, "Actions")

    # Elements are iterated as `is not None`, not truthiness -- ElementTree
    # Elements define __len__/__bool__ by child count, so `elem or []`
    # would (harmlessly, but confusingly, and with a FutureWarning on
    # newer Python) treat a real-but-childless <Triggers/> the same as a
    # missing one.
    triggers = [_parse_trigger(c) for c in (triggers_el if triggers_el is not None else []) if _local_tag(c) in _TRIGGER_TYPES]
    actions = [_parse_action(c) for c in (actions_el if actions_el is not None else []) if _local_tag(c) in _ACTION_TYPES]

    created = _text(reg_info, "Date")

    data = {
        "task_path": task_path,
        "author": _text(reg_info, "Author"),
        "description": _text(reg_info, "Description"),
        "source": _text(reg_info, "Source"),
        "uri": _text(reg_info, "URI"),
        "version": _text(reg_info, "Version"),
        "created": created,
        "user_id": _text(principal_el, "UserId"),
        "group_id": _text(principal_el, "GroupId"),
        "logon_type": _text(principal_el, "LogonType"),
        "run_level": _text(principal_el, "RunLevel"),
        "enabled": _bool(settings_el, "Enabled"),
        "hidden": _bool(settings_el, "Hidden"),
        "delete_expired_task_after": _text(settings_el, "DeleteExpiredTaskAfter"),
        "triggers": triggers,
        "actions": actions,
    }

    return {
        "timestamp": created,
        "timestamp_desc": "Registration Date (task XML)" if created else None,
        "kind": "config",
        "artifact_type": "scheduled_task:xml",
        "computer_name": computer_name,
        "user": data["user_id"],
        "source_tool": SOURCE_TOOL,
        "source_path": source_path,
        "data": data,
    }


def _parse_task_xml_files(
    tasks_dir, computer_name: Optional[str], evidence_paths: Optional[dict] = None,
) -> tuple[list[dict], bool]:
    """tasks_dir may be a real pathlib.Path or a dissect virtual path --
    .rglob()/.relative_to() are already used the same way on both by
    activitiescache_parser.py/artifact_extract.py elsewhere in this
    project. Never raises -- a missing/unwalkable directory returns
    ([], False), not a crash.

    CONFIRMED REAL BUG, now fixed: that "missing directory" claim was
    false in practice -- Path.rglob() (confirmed directly, not assumed)
    silently yields zero results for a directory that doesn't exist at
    all, rather than raising, so a genuinely-missing Tasks directory was
    indistinguishable from a real, empty one (both previously reported
    ok=True with 0 records). This fed a false 100% mismatch rate into
    a cross-reference of the two sources when a case's
    Tasks directory was never extracted at all but scheduled_tasks_dir
    was still passed as a non-None path -- confirmed against a real case
    in this environment (all 166 real TaskCache entries falsely flagged
    registry_only, none of them real mismatches). Existence is now
    checked explicitly first."""
    records: list[dict] = []
    if tasks_dir is None:
        return records, False
    try:
        if not tasks_dir.exists():
            return records, False
    except OSError as exc:
        log.warning("Could not check existence of %s: %s", tasks_dir, exc)
        return records, False
    try:
        # every file, past a folder or file a damaged image can't give (walk_files: logged, the rest parsed)
        candidates = sorted(walk_files(tasks_dir, logger=log), key=lambda p: str(p))
    except OSError as exc:
        log.warning("Could not walk %s: %s", tasks_dir, exc)
        return records, False

    for candidate in candidates:
        try:
            if not candidate.is_file():
                continue
        except OSError:
            continue
        try:
            raw = candidate.open("rb").read()
        except OSError as exc:
            log.debug("Could not read %s: %s", candidate, exc)
            continue

        text = _decode_task_xml_bytes(raw)
        if text is None:
            continue

        try:
            task_path = "\\" + str(candidate.relative_to(tasks_dir)).replace("/", "\\")
        except ValueError:
            task_path = candidate.name

        candidate_source_path = (evidence_paths or {}).get(str(candidate), str(candidate))
        record = _parse_one_task_xml(text, task_path, computer_name, candidate_source_path)
        if record is not None:
            records.append(record)

    return records, True


# ---------------------------------------------------------------------------
# Registry TaskCache (SOFTWARE hive)
# ---------------------------------------------------------------------------

def _walk_tree_for_ids(tree_key, path_parts: list[str]):
    """Yields (full_task_path, id_value) for every 'Id' value found under
    tree_key. Confirmed directly from Plaso's real
    TaskCacheWindowsRegistryPlugin._GetIdValue() -- extended here to
    track the full Tree path (Plaso itself only keeps the leaf name),
    which is plain registry navigation, not a guessed binary format."""
    try:
        id_value = tree_key.value("Id")
    except Registry.RegistryValueNotFoundException:
        id_value = None
    if id_value is not None:
        yield ("\\" + "\\".join(path_parts) if path_parts else "\\"), id_value, tree_key

    try:
        children = tree_key.subkeys()
    except Exception:  # noqa: BLE001 -- one bad subtree shouldn't lose every
        # other one.
        children = []
    for child in children:
        try:
            child_name = child.name()
        except Exception:  # noqa: BLE001
            continue
        yield from _walk_tree_for_ids(child, path_parts + [child_name])


def _key_time(key) -> Optional[str]:
    try:
        return key.timestamp().strftime("%Y-%m-%dT%H:%M:%SZ")
    except Exception:  # noqa: BLE001
        return None


def _optional_value(key, name: str):
    try:
        return key.value(name).value()
    except Registry.RegistryValueNotFoundException:
        return None


def _tree_entry(tree_key) -> dict:
    """Tree\\<task> values besides Id. A task whose SD value was deleted is
    hidden from schtasks and the Task Scheduler UI (Microsoft, "Tarrask
    malware uses scheduled tasks for defense evasion", 2022)."""
    try:
        sd_present = any(v.name() == "SD" for v in tree_key.values())
    except Exception:  # noqa: BLE001
        sd_present = None
    return {
        "tree_key_last_write_time": _key_time(tree_key),
        "tree_index": _optional_value(tree_key, "Index"),
        "tree_sd_present": sd_present,
    }


_EXEC_ACTION = 0x6666
_COM_ACTION = 0x7777


def _actions_string(raw: bytes, offset: int) -> tuple[str, int]:
    (length,) = struct.unpack_from("<I", raw, offset)
    end = offset + 4 + length
    if end > len(raw):
        raise ValueError(f"string at {offset} runs past the end")
    return raw[offset + 4:end].decode("utf-16-le"), end


def _parse_actions(raw: bytes) -> dict:
    """The Tasks\\<GUID> Actions value. Layout from RECmd's TaskCache plugin
    (Eric Zimmerman, RegistryPlugins), with the action id read as a
    length-prefixed string where RECmd skips 4 bytes, and every action read
    rather than the first. Matches the XML actions of 992 real tasks."""
    (version,) = struct.unpack_from("<H", raw, 0)
    context, offset = _actions_string(raw, 2)
    actions: list[dict] = []
    while offset + 2 <= len(raw):
        (magic,) = struct.unpack_from("<H", raw, offset)
        offset += 2
        action_id, offset = _actions_string(raw, offset)
        if magic == _EXEC_ACTION:
            command, offset = _actions_string(raw, offset)
            arguments, offset = _actions_string(raw, offset)
            working_directory, offset = _actions_string(raw, offset)
            if version >= 3:
                offset += 2
            actions.append({"action_type": "Exec", "id": action_id or None, "command": command,
                            "arguments": arguments, "working_directory": working_directory})
        elif magic == _COM_ACTION:
            if offset + 16 > len(raw):
                raise ValueError("ComHandler CLSID runs past the end")
            class_id = "{%s}" % str(uuid.UUID(bytes_le=bytes(raw[offset:offset + 16]))).upper()
            offset += 16
            com_data, offset = _actions_string(raw, offset)
            actions.append({"action_type": "ComHandler", "id": action_id or None,
                            "class_id": class_id, "data": com_data or None})
        else:
            # SendEmail/ShowMessage layouts unverified; keep the rest raw.
            actions.append({"action_type": f"0x{magic:04x}", "id": action_id or None,
                            "raw": raw[offset:].hex()})
            break
    return {"actions_version": version, "actions_context": context, "actions": actions}


def _decode_task_guid_id(raw) -> Optional[str]:
    """CONFIRMED REAL BUG, found running against a real SOFTWARE hive
    (WIN-TESTOLD02, 126/126 Tasks entries): python-registry decodes
    this Tree "Id" value's real, on-hive REG_SZ type into a native
    Python `str` directly -- already UTF-16LE-decoded internally by the
    library, e.g. '{8E56C13E-B1FF-4588-A811-82BF50B3B118}' (38 chars) --
    NOT the raw 78-byte UTF-16LE buffer this module's own docstring
    describes from Plaso's lower-level reading approach (Plaso reads
    registry values in a way that bypasses type-based decoding; this
    project's actual library, python-registry, does not). The original
    code assumed `raw` was always bytes needing a manual decode, and its
    `len(raw) != 78` check silently discarded every real entry (38 != 78)
    -- task_guids ended up completely empty on every real hive tested,
    with every single Tasks\\<GUID> entry falling back to its own raw
    identifier as task_path instead of a resolved human-readable path.
    100% of records were affected; 0 of them raised or logged anything,
    since an empty dict + fallback default is indistinguishable from
    "no Tree entry for this task" without independently checking Tree
    coverage. Caught only because a real image was available to test
    against -- exactly the kind of otherwise-invisible bug that checking
    against real data exists for. Handles both shapes rather than
    re-asserting one, since only python-registry's actual behavior is
    now confirmed, not every possible reading path a value could
    theoretically come through."""
    if isinstance(raw, str):
        cleaned = raw.rstrip("\x00").strip()
        return cleaned or None
    if isinstance(raw, (bytes, bytearray)):
        if len(raw) != 78:
            return None
        try:
            return raw.decode("utf-16-le").rstrip("\x00") or None
        except UnicodeDecodeError:
            return None
    return None


_TASKCACHE_TIMES = (
    ("last_registered_time", "Task Registered"),
    ("launch_time", "Task Last Run"),
    ("unknown_time", "Task Completed"),
)


def _parse_dynamic_info(raw: bytes) -> Optional[dict]:
    """DynamicInfo -- confirmed directly from Plaso's real dtFabric spec.
    See module docstring for why the separate Triggers registry value
    isn't decoded here."""
    if len(raw) == 28:
        _unknown1, last_registered_time, launch_time, unknown2, unknown3 = _DYNAMIC_INFO_28.unpack(raw)
        unknown_time = None
    elif len(raw) == 36:
        _unknown1, last_registered_time, launch_time, unknown2, unknown3, unknown_time = _DYNAMIC_INFO_36.unpack(raw)
    else:
        return None
    # RECmd names 0x14 TaskState and 0x18 LastActionResult; winreg-kb's
    # 28-byte sample has an HRESULT at 0x14. Every real 36-byte record here
    # has 0 at 0x14 and HRESULTs at 0x18, so only 0x18 is named, and only
    # for 36-byte records.
    return {
        "last_registered_time": _filetime_to_iso(last_registered_time),
        "launch_time": _filetime_to_iso(launch_time),
        "unknown_time": _filetime_to_iso(unknown_time) if unknown_time else None,
        "last_action_result": f"0x{unknown3:08x}" if len(raw) == 36 else None,
        "dynamic_info_0x14": f"0x{unknown2:08x}",
        "dynamic_info_0x18": f"0x{unknown3:08x}",
    }


_TASKCACHE_PATH = r"Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache"


def _parse_taskcache_registry(
    software_hive_path, computer_name: Optional[str], evidence_paths: Optional[dict] = None,
) -> tuple[list[dict], bool]:
    """Never raises -- a missing/corrupted SOFTWARE hive or a missing
    TaskCache key returns ([], False), not a crash."""
    records: list[dict] = []
    if software_hive_path is None:
        return records, False
    try:
        fh = software_hive_path.open("rb")
    except OSError as exc:
        log.warning("Could not open %s: %s", software_hive_path, exc)
        return records, False

    source_path = (evidence_paths or {}).get(str(software_hive_path), str(software_hive_path))

    ok = False
    try:
        try:
            registry = Registry.Registry(fh)
            taskcache_key = registry.open(_TASKCACHE_PATH)
        except Registry.RegistryKeyNotFoundException:
            log.debug("No TaskCache key -- Task Scheduler 2.0 not used, or SOFTWARE hive is incomplete")
            return records, False
        except Exception as exc:  # noqa: BLE001 -- a malformed SOFTWARE hive means
            # "skip this data source," not a crash, matching every other parser here.
            log.warning("Could not open %s: %s: %s", software_hive_path, type(exc).__name__, exc)
            return records, False

        try:
            tree_key = taskcache_key.subkey("Tree")
            tasks_key = taskcache_key.subkey("Tasks")
        except Registry.RegistryKeyNotFoundException:
            log.warning("TaskCache is missing a Tree or Tasks subkey")
            return records, False

        ok = True

        task_guids: dict[str, str] = {}
        tree_entries: dict[str, dict] = {}
        for full_path, id_value, tree_entry_key in _walk_tree_for_ids(tree_key, []):
            guid_string = _decode_task_guid_id(id_value.value())
            if guid_string is None:
                continue
            task_guids[guid_string] = full_path
            tree_entries[guid_string.upper()] = _tree_entry(tree_entry_key)
        seen_guids: set[str] = set()

        for task_key in tasks_key.subkeys():
            try:
                task_id = task_key.name()
            except Exception:  # noqa: BLE001
                continue
            task_path = task_guids.get(task_id, task_id)
            seen_guids.add(task_id.upper())

            try:
                dynamic_info_raw = task_key.value("DynamicInfo").value()
            except Registry.RegistryValueNotFoundException:
                dynamic_info_raw = None

            dynamic_info = _parse_dynamic_info(dynamic_info_raw) if dynamic_info_raw else None

            try:
                key_time = task_key.timestamp().strftime("%Y-%m-%dT%H:%M:%SZ")
            except Exception:  # noqa: BLE001
                key_time = None
            task_key_path = f"{_TASKCACHE_PATH}\\Tasks\\{task_id}"
            data = {
                "key_path": task_key_path,
                "task_path": task_path,
                "task_identifier": task_id,
                "last_registered_time": None,
                "launch_time": None,
                "unknown_time": None,
                "last_action_result": None,
                "dynamic_info_0x14": None,
                "dynamic_info_0x18": None,
                "key_last_write_time": key_time,
            }
            if dynamic_info:
                data.update(dynamic_info)
            data.update(tree_entries.get(task_id.upper(), {
                "tree_key_last_write_time": None, "tree_index": None, "tree_sd_present": None}))
            for value_name, field in (("Path", "registry_path"), ("URI", "uri"), ("Author", "author"),
                                      ("Description", "description"), ("Source", "source"),
                                      ("Version", "version"), ("Date", "date"), ("Schema", "schema"),
                                      ("SecurityDescriptor", "security_descriptor")):
                data[field] = _optional_value(task_key, value_name)
            task_hash = _optional_value(task_key, "Hash")
            data["hash"] = task_hash.hex() if isinstance(task_hash, (bytes, bytearray)) else task_hash
            actions_raw = _optional_value(task_key, "Actions")
            data.update({"actions_version": None, "actions_context": None, "actions": None, "actions_raw": None})
            if isinstance(actions_raw, (bytes, bytearray)) and actions_raw:
                try:
                    data.update(_parse_actions(actions_raw))
                except (struct.error, ValueError, UnicodeDecodeError) as exc:
                    log.warning("Could not decode Actions for task %s: %s", task_path, exc)
                    data["actions_raw"] = actions_raw.hex()

            records.append({
                "timestamp": key_time,
                "timestamp_desc": "Key Last Written" if key_time else None,
                "kind": "config",
                "artifact_type": "scheduled_task:registry_taskcache",
                "computer_name": computer_name,
                "user": None,
                "source_tool": SOURCE_TOOL,
                "source_path": source_path,
                "data": data,
            })
            # One event per DynamicInfo time (docs/REFERENCE.md, "A record's shape").
            # unknown_time is Plaso's name; RegRipper tasks.pl prints it as
            # "Task Completed".
            for field, desc in _TASKCACHE_TIMES:
                if data[field]:
                    records.append({
                        "timestamp": data[field],
                        "timestamp_desc": desc,
                        "kind": "event",
                        "artifact_type": "scheduled_task:taskcache_event",
                        "computer_name": computer_name,
                        "user": None,
                        "source_tool": SOURCE_TOOL,
                        "source_path": source_path,
                        "data": {"key_path": task_key_path, "task_path": task_path, "task_identifier": task_id,
                                 "time_field": field},
                    })

        # Tree entries whose Id has no Tasks\<GUID> key (Index 0 on every
        # real hive here: tasks Windows removed, Tree entry left behind).
        for guid_string, full_path in task_guids.items():
            if guid_string.upper() in seen_guids:
                continue
            tree = tree_entries[guid_string.upper()]
            records.append({
                "timestamp": tree["tree_key_last_write_time"],
                "timestamp_desc": "Key Last Written" if tree["tree_key_last_write_time"] else None,
                "kind": "config",
                "artifact_type": "scheduled_task:taskcache_tree_only",
                "computer_name": computer_name,
                "user": None,
                "source_tool": SOURCE_TOOL,
                "source_path": source_path,
                "data": {"key_path": f"{_TASKCACHE_PATH}\\Tree{full_path}", "task_path": full_path,
                         "task_identifier": guid_string, **tree,
                         "key_last_write_time": tree["tree_key_last_write_time"]},
            })
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not walk TaskCache in %s: %s: %s", software_hive_path, type(exc).__name__, exc)
    finally:
        fh.close()

    return records, ok


_SCHEDULING_AGENT_VALUES = ["OldName", "LogPath", "MaxLogSizeKB", "TasksFolder"]


def _systemtime_local(raw) -> Optional[str]:
    if not isinstance(raw, (bytes, bytearray)) or len(raw) < 16:
        return None
    year, month, _dow, day, hour, minute, second, _ms = struct.unpack("<8H", raw[:16])
    if not year:
        return None
    return f"{year:04d}-{month:02d}-{day:02d} {hour:02d}:{minute:02d}:{second:02d}"


def _parse_scheduling_agent(software_hive_path, computer_name: Optional[str],
                            evidence_paths: Optional[dict] = None) -> list[dict]:
    """Never raises."""
    if software_hive_path is None:
        return []
    source_path = (evidence_paths or {}).get(str(software_hive_path), str(software_hive_path))
    try:
        with software_hive_path.open("rb") as fh:
            key = Registry.Registry(fh).open(r"Microsoft\SchedulingAgent")
            data: dict = {"key_path": r"Microsoft\SchedulingAgent"}
            for name in _SCHEDULING_AGENT_VALUES:
                try:
                    data[name] = key.value(name).value()
                except Registry.RegistryValueNotFoundException:
                    data[name] = None
            try:
                raw = key.value("LastTaskRun").value()
                data["LastTaskRun_local"] = _systemtime_local(raw)
                data["LastTaskRun_raw"] = raw.hex() if isinstance(raw, (bytes, bytearray)) else raw
            except Registry.RegistryValueNotFoundException:
                data["LastTaskRun_local"] = data["LastTaskRun_raw"] = None
            try:
                key_time = key.timestamp().strftime("%Y-%m-%dT%H:%M:%SZ")
            except Exception:  # noqa: BLE001
                key_time = None
    except Registry.RegistryKeyNotFoundException:
        return []
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not read SchedulingAgent from %s: %s: %s", software_hive_path, type(exc).__name__, exc)
        return []
    data["key_last_write_time"] = key_time
    return [{
        "timestamp": key_time,
        "timestamp_desc": "Key Last Written" if key_time else None,
        "kind": "config",
        "artifact_type": "scheduled_task:scheduling_agent",
        "computer_name": computer_name,
        "user": None,
        "source_tool": SOURCE_TOOL,
        "source_path": source_path,
        "data": data,
    }]


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def run(
    scheduled_tasks_dir=None,
    software_hive_path=None,
    computer_name: Optional[str] = None,
    evidence_paths: Optional[dict] = None,
) -> tuple[list[dict], dict]:
    """Entry point matching this project's other parsers' run() signature.
    Both sources are independently optional -- a case with only one of
    the two still gets that source's records. Never raises."""
    xml_records, xml_ok = _parse_task_xml_files(scheduled_tasks_dir, computer_name, evidence_paths=evidence_paths)
    registry_records, registry_ok = _parse_taskcache_registry(
        software_hive_path, computer_name, evidence_paths=evidence_paths,
    )

    stats = {
        "ok": xml_ok or registry_ok,
        "xml_task_records": len(xml_records),
        "registry_taskcache_records": sum(1 for r in registry_records if r["artifact_type"] == "scheduled_task:registry_taskcache"),
        "xml_source_ok": xml_ok,
        "registry_source_ok": registry_ok,
    }
    agent_records = _parse_scheduling_agent(software_hive_path, computer_name, evidence_paths=evidence_paths)
    stats["scheduling_agent_records"] = len(agent_records)
    return xml_records + registry_records + agent_records, stats


def _summarize(count: int, problems: list[str], *outputs) -> None:
    """Completion line on stderr; real problems as WARNING lines."""
    for problem in problems:
        log.warning("%s", problem)
    where = ", ".join(str(o) for o in outputs if o)
    name = Path(sys.argv[0]).name
    print(f"{name}: {count} record{'' if count == 1 else 's'} -> {where}" if count else f"{name}: nothing found -> {where}", file=sys.stderr)


def main() -> None:
    parser = argparse.ArgumentParser(description="Parse Windows Scheduled Tasks (Task Scheduler 2.0 XML files + SOFTWARE hive TaskCache).")
    parser.add_argument("--tasks-dir", type=Path, default=None, help="Windows/System32/Tasks")
    parser.add_argument("--software-hive", type=Path, default=None, help="SOFTWARE hive, for TaskCache registry data")
    parser.add_argument("-o", "--output", type=Path, default=None)
    parser.add_argument("--comp-name", default=None)
    args = parser.parse_args()

    if args.tasks_dir is None and args.software_hive is None:
        sys.exit("At least one of --tasks-dir or --software-hive is required.")

    logging.basicConfig(level=logging.WARNING, format="%(levelname)s: %(message)s", stream=sys.stderr)
    records, stats = run(args.tasks_dir, args.software_hive, computer_name=args.comp_name)

    out = open(args.output, "w") if args.output else sys.stdout
    try:
        for rec in records:
            out.write(json.dumps(rec) + "\n")
    finally:
        if args.output:
            out.close()

    problems = []
    if not stats["ok"]:
        problems.append("Tasks directory and TaskCache could not be parsed")
    _summarize(len(records), problems, args.output or "stdout")
    if not stats["ok"]:
        sys.exit(1)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
r"""
useraccesslog_parser.py -- User Access Logging (Windows Server 2012+), $windir\System32\LogFiles\Sum\*.mdb.

Records: one useraccesslog:client_role_access event per CLIENTS row at its
LastAccess, plus a useraccesslog:client_role_first_access event at its
InsertDate (Plaso's Last/First Access Time).

Parses the CLIENTS table of Current.mdb and its {GUID}.mdb archives, with
each client address's hostnames from the DNS table (DNS.Address is text;
one IP can have several hostnames, all kept). Day1..Day366 counters are
kept as raw {day_of_year: count}, not resolved to dates. ROLE_ACCESS and
VIRTUALMACHINES are not parsed. KStrike's EUI-64 MAC derivation is not
reproduced.

Runs as a standalone script, installed as th_useraccesslog_parser.py.

Credits:
  - Table/column handling read against BriMor Labs' KStrike.py; output
    matches it field for field on its sample databases.
  - Field meanings per Microsoft's User Access Logging documentation.
  - ESE access via pyesedb from libyal's libesedb, Joachim Metz.

Usage:
    useraccesslog_parser.py <Sum dir or .mdb files...> -o out.jsonl [--format jsonl|json|csv] [--csv-output out.csv] [--comp-name NAME]
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import logging
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

try:
    from theramin_core.core.parsers.walk import walk_files
except ImportError:  # a standalone copy of this file: without the package, Path.rglob as before (an unreadable
    def walk_files(root, keep=None, skipped=None, logger=None):  # folder or file then stops it, as it used to)
        return iter([p for p in sorted(root.rglob("*")) if p.is_file() and (keep is None or keep(p))])

try:
    import pyesedb
except ImportError:
    sys.exit("Missing dependency: pyesedb (already used by webcache.py/search_index_parser.py). Install with:\n    pip install libesedb-python --break-system-packages")

log = logging.getLogger("useraccesslog_parser")
SOURCE_TOOL = "useraccesslog_parser.py (verified against BriMor Labs' real KStrike.py + Microsoft's official UAL docs)"

_FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)

_ROLE_GUID_NAMES = {
    "{10A9226F-50EE-49D8-A393-9A501D47CE04}": "File Server",
    "{4116A14D-3840-4F42-A67F-F2F9FF46EB4C}": "Windows Deployment Services",
    "{48EED6B2-9CDC-4358-B5A5-8DEA3B2F3F6A}": "DHCP Server",
    "{7CC4B071-292C-4732-97A1-CF9A7301195D}": "FAX Server",
    "{7FB09BD3-7FE6-435E-8348-7D8AEFB6CEA3}": "Print and Document Services",
    "{910CBAF9-B612-4782-A21F-F7C75105434A}": "BranchCache",
    "{952285D9-EDB7-4B6B-9D85-0C09E3DA0BBD}": "Remote Access",
    "{B4CDD739-089C-417E-878D-855F90081BE7}": "Active Directory Rights Management Service",
    "{BBD85B29-9DCC-4FD9-865D-3846DCBA75C7}": "Network Policy and Access Services",
    "{C23F1C6A-30A8-41B6-BBF7-F266563DFCD6}": "FTP Server",
    "{C50FCC83-BC8D-4DF5-8A3D-89D7F80F074B}": "Active Directory Certificate Services",
    "{D6256CF7-98FB-4EB4-AA18-303F1DA1F770}": "Web Server",
    "{D8DC1C8E-EA13-49CE-9A68-C9DCA8DB8B33}": "Windows Server Update Services",
    "{AD495FC3-0EAA-413D-BA7D-8B13FA7EC598}": "Active Directory Domain Services",
    "{BD7F7C0D-7C36-4721-AFA8-0BA700E26D9E}": "SQL Server Database Engine",
    "{DDE30B98-449E-4B93-84A6-EA86AF0B19FE}": "MSMQ",
    "{1479A8C1-9808-411E-9739-2D3C5923E86A}": "Windows Server 2016 Datacenter Remote Desktop Gateway",
    "{90E64AFA-70DB-4FEF-878B-7EB8C868F091}": "Windows Server Remote Desktop Services",
    "{2414BC1B-1572-4CD9-9CA5-65166D8DEF3D}": "SQL Server Analysis Services",
    "{8CC0AC85-40F7-4886-9DAB-021519800418}": "Reporting Services",
    "{4AD13311-EC3B-447E-9056-14EDE9FA7052}": "Active Directory Lightweight Directory Services",
}


def _json_safe_data(data):
    if isinstance(data, (bytes, bytearray)):
        return data.hex()
    if isinstance(data, dict):
        return {k: _json_safe_data(v) for k, v in data.items()}
    if isinstance(data, (list, tuple)):
        return [_json_safe_data(v) for v in data]
    return data


def _filetime_to_iso(value: Optional[int]) -> Optional[str]:
    if not value:
        return None
    try:
        return (_FILETIME_EPOCH + timedelta(microseconds=int(value) / 10)).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError, TypeError):
        return None


def _format_guid(raw: Optional[bytes]) -> Optional[str]:
    if not raw or len(raw) != 16:
        return None
    try:
        return "{" + str(uuid.UUID(bytes_le=raw)).upper() + "}"
    except ValueError:
        return None


def _format_address(raw: Optional[bytes]) -> Optional[str]:
    if not raw:
        return None
    try:
        if len(raw) == 4:
            return str(ipaddress.IPv4Address(raw))
        if len(raw) == 16:
            return str(ipaddress.IPv6Address(raw))
    except ValueError:
        pass
    return None


def _ese_value_for_column(record, index: int, col_type) -> object:
    try:
        if col_type in (pyesedb.column_types.BINARY_DATA, pyesedb.column_types.LARGE_BINARY_DATA, pyesedb.column_types.GUID):
            return record.get_value_data(index)
        if col_type in (pyesedb.column_types.TEXT, pyesedb.column_types.LARGE_TEXT):
            return record.get_value_data_as_string(index)
        if col_type in (
            pyesedb.column_types.INTEGER_8BIT_UNSIGNED, pyesedb.column_types.INTEGER_16BIT_SIGNED,
            pyesedb.column_types.INTEGER_16BIT_UNSIGNED, pyesedb.column_types.INTEGER_32BIT_SIGNED,
            pyesedb.column_types.INTEGER_32BIT_UNSIGNED, pyesedb.column_types.INTEGER_64BIT_SIGNED,
            pyesedb.column_types.CURRENCY, pyesedb.column_types.DATE_TIME,
        ):
            return record.get_value_data_as_integer(index)
        if col_type in (pyesedb.column_types.FLOAT_32BIT, pyesedb.column_types.DOUBLE_64BIT):
            return record.get_value_data_as_floating_point(index)
        return record.get_value_data(index)
    except (OSError, OverflowError) as exc:
        log.debug("Could not read column at index %d: %s", index, exc)
        return None


def _open_table(esedb_file, name: str):
    try:
        return esedb_file.get_table_by_name(name)
    except Exception:  # noqa: BLE001
        return None


def _normalize_dns_address(value) -> Optional[str]:
    if isinstance(value, (bytes, bytearray)):
        return _format_address(bytes(value))
    if isinstance(value, str):
        try:
            return str(ipaddress.ip_address(value.strip("\x00").strip()))
        except ValueError:
            return None
    return None


def _parse_dns_table(esedb_file) -> dict[str, list[str]]:
    """DNS table -> {normalized IP: [hostnames]}."""
    lookup: dict[str, list[str]] = {}
    table = _open_table(esedb_file, "DNS")
    if table is None:
        return lookup
    try:
        num_columns = table.get_number_of_columns()
        columns = [(i, table.get_column(i).get_name(), table.get_column(i).get_type()) for i in range(num_columns)]
        for row_i in range(table.get_number_of_records()):
            try:
                record = table.get_record(row_i)
            except Exception as exc:  # noqa: BLE001
                log.debug("Could not read DNS row %d: %s", row_i, exc)
                continue
            values = {name: _ese_value_for_column(record, idx, col_type) for idx, name, col_type in columns}
            ip = _normalize_dns_address(values.get("Address"))
            hostname = values.get("HostName")
            if ip and isinstance(hostname, str) and hostname:
                lookup.setdefault(ip, []).append(hostname)
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not fully parse DNS table: %s", exc)
    return lookup


_DAY_COLUMN_PREFIX = "Day"


def _parse_clients_table(esedb_file, dns_lookup: dict[str, list[str]], computer_name, source_path: str) -> list[dict]:
    """CLIENTS table rows -> records."""
    table = _open_table(esedb_file, "CLIENTS")
    if table is None:
        return []

    records: list[dict] = []
    try:
        num_columns = table.get_number_of_columns()
        columns = [(i, table.get_column(i).get_name(), table.get_column(i).get_type()) for i in range(num_columns)]

        for row_i in range(table.get_number_of_records()):
            try:
                record = table.get_record(row_i)
            except Exception as exc:  # noqa: BLE001
                log.debug("Could not read CLIENTS row %d: %s", row_i, exc)
                continue

            data: dict = {}
            daily_access_counts: dict[str, int] = {}
            for idx, name, col_type in columns:
                value = _ese_value_for_column(record, idx, col_type)

                if name.startswith(_DAY_COLUMN_PREFIX) and name[len(_DAY_COLUMN_PREFIX):].isdigit():
                    if isinstance(value, int) and value:
                        daily_access_counts[name[len(_DAY_COLUMN_PREFIX):]] = value
                    continue

                if name == "RoleGuid":
                    guid = _format_guid(value if isinstance(value, bytes) else None)
                    data["role_guid"] = guid
                    data["role_name"] = _ROLE_GUID_NAMES.get(guid) if guid else None
                elif name == "TenantId":
                    data["tenant_id"] = _format_guid(value if isinstance(value, bytes) else None)
                elif name in ("InsertDate", "LastAccess"):
                    key = "insert_date" if name == "InsertDate" else "last_access"
                    data[key] = _filetime_to_iso(value if isinstance(value, int) else None)
                elif name == "Address":
                    address = _format_address(value if isinstance(value, bytes) else None)
                    data["address"] = address
                    data["resolved_hostnames"] = dns_lookup.get(address, []) if address else []
                elif name == "TotalAccesses":
                    data["total_accesses"] = value
                elif name == "AuthenticatedUserName":
                    data["authenticated_user_name"] = value or None
                elif name == "ClientName":
                    data["client_name"] = value or None
                else:
                    data[name] = value

            data["daily_access_counts"] = daily_access_counts

            records.append({
                "timestamp": data.get("last_access"),
                "timestamp_desc": "Last Access Time" if data.get("last_access") else None,
                "kind": "event",
                "artifact_type": "useraccesslog:client_role_access",
                "computer_name": computer_name,
                "user": data.get("authenticated_user_name"),
                "source_tool": SOURCE_TOOL,
                "source_path": source_path,
                "data": _json_safe_data(data),
            })
            if data.get("insert_date"):
                records.append({
                    "timestamp": data["insert_date"],
                    "timestamp_desc": "First Access Time",
                    "kind": "event",
                    "artifact_type": "useraccesslog:client_role_first_access",
                    "computer_name": computer_name,
                    "user": data.get("authenticated_user_name"),
                    "source_tool": SOURCE_TOOL,
                    "source_path": source_path,
                    "data": _json_safe_data({k: data.get(k) for k in (
                        "role_guid", "role_name", "tenant_id", "address", "authenticated_user_name", "client_name",
                    )}),
                })
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not fully parse CLIENTS table: %s", exc)

    return records


def parse_file(
    db_path: Path, computer_name: Optional[str] = None, evidence_paths: Optional[dict] = None,
) -> tuple[list[dict], dict]:
    """Parse one UAL .mdb. Never raises."""
    stats = {"ok": False, "client_access_records": 0}
    try:
        fh = db_path.open("rb")
        esedb_file = pyesedb.file()
        esedb_file.open_file_object(fh)
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not open %s: %s: %s", db_path, type(exc).__name__, exc)
        return [], stats

    source_path = (evidence_paths or {}).get(str(db_path), str(db_path))
    try:
        dns_lookup = _parse_dns_table(esedb_file)
        records = _parse_clients_table(esedb_file, dns_lookup, computer_name, source_path)
        if not records and _open_table(esedb_file, "CLIENTS") is None:
            return [], stats
    finally:
        esedb_file.close()
        fh.close()

    stats["ok"] = True
    stats["client_access_records"] = sum(r["artifact_type"] == "useraccesslog:client_role_access" for r in records)
    return records, stats


def run(
    useraccesslog_files: list, computer_name: Optional[str] = None, evidence_paths: Optional[dict] = None,
) -> tuple[list[dict], dict]:
    """Parse a list of UAL .mdb files."""
    all_records: list[dict] = []
    total_stats: dict = {"ok": False, "files_parsed": 0, "client_access_records": 0}

    for db_path in useraccesslog_files or []:
        records, stats = parse_file(db_path, computer_name=computer_name, evidence_paths=evidence_paths)
        all_records.extend(records)
        if stats["ok"]:
            total_stats["ok"] = True
            total_stats["files_parsed"] += 1
            total_stats["client_access_records"] += stats["client_access_records"]

    return all_records, total_stats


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


def _find_ual_files(paths: list[Path]) -> list[Path]:
    found: list[Path] = []
    for path in paths:
        try:
            is_dir = path.is_dir()
        except OSError as exc:      # a damaged image: OSError [Errno 5] Input/output error
            log.warning("Could not read %s: %s", path, exc)
            continue
        if is_dir:
            # its own folder only (not below); an entry that can't be read is noted and the rest kept
            found.extend(walk_files(path, lambda p: p.parent == path and p.suffix.lower() == ".mdb"
                                    and p.name.lower() != "systemidentity.mdb", logger=log))
        else:
            found.append(path)
    return found


def _summarize(count: int, problems: list[str], *outputs) -> None:
    """Completion line on stderr; real problems as WARNING lines."""
    for problem in problems:
        log.warning("%s", problem)
    where = ", ".join(str(o) for o in outputs if o)
    name = Path(sys.argv[0]).name
    print(f"{name}: {count} record{'' if count == 1 else 's'} -> {where}" if count else f"{name}: nothing found -> {where}", file=sys.stderr)


def main() -> None:
    parser = argparse.ArgumentParser(description="Parse User Access Logging (Current.mdb / {GUID}.mdb).")
    parser.add_argument("paths", type=Path, nargs="+", help="UAL .mdb files, or the Sum directory holding them")
    parser.add_argument("--format", choices=["jsonl", "json", "csv"], default="jsonl")
    parser.add_argument("-o", "--output", type=Path, default=None)
    parser.add_argument("--csv-output", type=Path, default=None,
                        help="Also write CSV to this path from the same parse.")
    parser.add_argument("--comp-name", default=None)
    args = parser.parse_args()

    logging.basicConfig(level=logging.WARNING, format="%(levelname)s: %(message)s", stream=sys.stderr)

    files = _find_ual_files(args.paths)
    if not files:
        log.warning("No UAL .mdb files found in %s", [str(p) for p in args.paths])
        sys.exit(1)
    records, stats = run(files, computer_name=args.comp_name)

    out = open(args.output, "w", newline="" if args.format == "csv" else None) if args.output else sys.stdout
    try:
        {"jsonl": _write_jsonl, "json": _write_json, "csv": _write_csv}[args.format](records, out)
    finally:
        if args.output:
            out.close()
    if args.csv_output:
        with open(args.csv_output, "w", newline="") as csv_out:
            _write_csv(records, csv_out)

    problems = []
    if not stats["ok"]:
        problems.append("no UAL .mdb file could be parsed")
    _summarize(len(records), problems, args.output or "stdout", args.csv_output)
    if not stats["ok"]:
        sys.exit(1)


if __name__ == "__main__":
    main()

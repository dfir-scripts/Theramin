#!/usr/bin/env python3
r"""
adcs_parser.py
================
Active Directory Certificate Services: the CA database,
%windir%\System32\CertLog\<CA name>.edb (ESE, read with pyesedb).

One record per request (Requests joined to Certificates and
RequestAttributes by RequestID): who asked (RequesterName, CallerName), what
for (the CertificateTemplate request attribute, else the certificate's
template), what the CA did (Disposition, as certsrv.h numbers it: 8 active,
9 pending, 12 foreign, 15 CA certificate, 16 CA chain, 17 KRA certificate,
20 issued, 21 revoked, 30 error, 31 denied; its DispositionMessage), and the
issued certificate read from its own DER (RawCertificate): subject, SANs
(DNS names, UPNs -- otherName 1.3.6.1.4.1.311.20.2.3), EKUs, serial, validity.
Times are FILETIMEs stored in the date columns. Revocation reasons are RFC
5280's CRLReason codes.

A request is a config record (timed by the database file's modified time);
its submitted, resolved and revoked times are small adcs:request_event
records pointing back to it.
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

log = logging.getLogger("adcs_parser")
SOURCE_TOOL = "adcs_parser.py (pyesedb)"

DISPOSITIONS = {8: "active", 9: "pending", 12: "foreign", 15: "CA certificate", 16: "CA certificate chain",
                17: "KRA certificate", 20: "issued", 21: "revoked", 30: "error", 31: "denied"}
CRL_REASONS = {0: "unspecified", 1: "keyCompromise", 2: "cACompromise", 3: "affiliationChanged", 4: "superseded",
               5: "cessationOfOperation", 6: "certificateHold", 8: "removeFromCRL", 9: "privilegeWithdrawn", 10: "aACompromise"}
_UPN_OID = "1.3.6.1.4.1.311.20.2.3"
_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)


def _filetime(raw: Optional[bytes]) -> Optional[str]:
    if not raw or len(raw) != 8:
        return None
    v = struct.unpack("<Q", raw)[0]
    if v == 0:
        return None
    try:
        return (_EPOCH + timedelta(microseconds=v // 10)).strftime("%Y-%m-%dT%H:%M:%SZ")
    except OverflowError:
        return None


class _Row:
    """One ESE record's values by column name; long values read through pyesedb's long-value API."""

    def __init__(self, record, columns: dict):
        self.r, self.c = record, columns

    def raw(self, name) -> Optional[bytes]:
        j = self.c.get(name)
        if j is None:
            return None
        try:
            if self.r.is_long_value(j):
                # None: flagged as a long value that isn't there (as in a real Windows.edb, 2026-11-12)
                lv = self.r.get_value_data_as_long_value(j)
                return lv.get_data() if lv is not None else None
            return self.r.get_value_data(j)
        except (IOError, OSError) as exc:
            log.debug("Could not read %s: %s", name, exc)
            return None

    def int(self, name) -> Optional[int]:
        j = self.c.get(name)
        if j is None or not self.r.get_value_data(j):
            return None
        return self.r.get_value_data_as_integer(j)

    def text(self, name) -> Optional[str]:
        j = self.c.get(name)
        if j is None or not self.r.get_value_data(j):
            return None
        try:
            if self.r.is_long_value(j):
                lv = self.r.get_value_data_as_long_value(j)
                return lv.get_data().decode("utf-16-le", errors="replace").rstrip("\x00") if lv is not None else None
            return self.r.get_value_data_as_string(j)
        except (IOError, OSError, UnicodeDecodeError) as exc:
            log.debug("Could not read %s: %s", name, exc)
            return None


def _rows(db, table: str):
    try:
        tb = db.get_table_by_name(table)
    except (IOError, OSError):
        tb = None
    if tb is None:
        return
    columns = {tb.get_column(j).name: j for j in range(tb.number_of_columns)}
    for i in range(tb.number_of_records):
        try:
            yield _Row(tb.get_record(i), columns)
        except (IOError, OSError) as exc:
            log.warning("Could not read %s record %d: %s", table, i, exc)


def _der_string(value: bytes) -> Optional[str]:
    """A UTF8String (tag 0x0C) as a SAN otherName holds a UPN; None for anything else."""
    if len(value) >= 2 and value[0] == 0x0C:
        n, off = value[1], 2
        if n & 0x80:
            k = n & 0x7F
            n, off = int.from_bytes(value[2:2 + k], "big"), 2 + k
        return value[off:off + n].decode("utf-8", errors="replace")
    return None


def certificate(der: Optional[bytes]) -> Optional[dict]:
    """Subject, issuer, SANs, EKUs and validity of a DER certificate."""
    if not der:
        return None
    try:
        from cryptography import x509
        cert = x509.load_der_x509_certificate(der)
    except Exception as exc:  # noqa: BLE001 -- one malformed certificate leaves its request without one
        log.debug("Certificate not parseable: %s", exc)
        return None
    out = {"subject": cert.subject.rfc4514_string(), "issuer": cert.issuer.rfc4514_string(),
           "san_dns": [], "san_upn": [], "san_other": [], "eku": []}
    try:
        for g in cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value:
            if isinstance(g, x509.OtherName):
                if g.type_id.dotted_string == _UPN_OID and _der_string(g.value):
                    out["san_upn"].append(_der_string(g.value))
                else:
                    out["san_other"].append(f"{g.type_id.dotted_string}={g.value.hex()}")
            elif isinstance(g, x509.DNSName):
                out["san_dns"].append(g.value)
            else:
                out["san_other"].append(f"{type(g).__name__}={g.value}")
    except x509.ExtensionNotFound:
        pass
    except Exception as exc:  # noqa: BLE001
        log.debug("SAN not parseable: %s", exc)
    try:
        out["eku"] = [o._name if o._name != "Unknown OID" else o.dotted_string
                      for o in cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value]
    except x509.ExtensionNotFound:
        pass
    except Exception as exc:  # noqa: BLE001
        log.debug("EKU not parseable: %s", exc)
    return out


def _attributes(text: Optional[str]) -> dict:
    """$RequestAttributes: "name:value" lines."""
    out = {}
    for line in (text or "").splitlines():
        name, sep, value = line.partition(":")
        if sep and name.strip():
            out[name.strip()] = value.strip()
    return out


def parse_database(db_path, computer_name=None, evidence_paths: Optional[dict] = None,
                   source_macb_lookup: Optional[dict] = None) -> tuple[list[dict], dict]:
    stats = {"ok": False, "requests": 0, "certificates": 0}
    try:
        import pyesedb
    except ImportError:
        log.warning("pyesedb is not installed")
        return [], stats
    source_path = (evidence_paths or {}).get(str(db_path), str(db_path))
    db = pyesedb.file()
    try:
        fh = db_path.open("rb")
        db.open_file_object(fh)
    except (IOError, OSError) as exc:
        log.warning("Could not open %s: %s", db_path, exc)
        return [], stats
    macb = (source_macb_lookup or {}).get(str(db_path))
    modified = getattr(macb, "modified", None) if macb is not None else None
    if macb is None:
        try:
            modified = datetime.fromtimestamp(db_path.stat().st_mtime, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        except (OSError, ValueError, OverflowError):
            modified = None
    ca = Path(str(db_path)).stem
    try:
        certs = {}
        for row in _rows(db, "Certificates"):
            rid = row.int("RequestID")
            if rid is None:
                continue
            certs[rid] = {"serial": row.text("$SerialNumber"), "template": row.text("$CertificateTemplate"),
                          "not_before": _filetime(row.raw("NotBefore")), "not_after": _filetime(row.raw("NotAfter")),
                          "common_name": row.text("$CommonName"), "upn": row.text("$UPN"), "hash": row.text("$CertificateHash2"),
                          **(certificate(row.raw("RawCertificate")) or {})}
        stats["certificates"] = len(certs)
        records = []
        for row in _rows(db, "Requests"):
            rid = row.int("RequestID")
            disp = row.int("Disposition")
            attrs = _attributes(row.text("$RequestAttributes"))
            cert = certs.get(rid)
            reason = row.int("RevokedReason")
            data = {
                "ca": ca, "request_id": rid, "request_type": row.int("RequestType"), "disposition": disp,
                "disposition_name": DISPOSITIONS.get(disp), "status_code": row.int("StatusCode"),
                "requester_name": row.text("$RequesterName"), "caller_name": row.text("$CallerName"),
                "disposition_message": (row.text("$DispositionMessage") or "").strip() or None,
                "request_attributes": attrs, "template": attrs.get("CertificateTemplate") or (cert or {}).get("template"),
                "request_common_name": row.text("$CommonName"),
                "submitted": _filetime(row.raw("SubmittedWhen")), "resolved": _filetime(row.raw("ResolvedWhen")),
                "revoked": _filetime(row.raw("RevokedWhen")), "revoked_reason": reason,
                "revoked_reason_name": CRL_REASONS.get(reason) if reason is not None and row.raw("RevokedWhen") else None,
                "certificate": cert,
            }
            records.append({"timestamp": modified, "timestamp_desc": "Content Modification Time" if modified else None,
                            "kind": "config", "artifact_type": "adcs:request", "computer_name": computer_name, "user": None,
                            "source_tool": SOURCE_TOOL, "source_path": source_path, "data": data})
            ref = {k: data[k] for k in ("ca", "request_id", "requester_name", "template", "disposition_name")}
            ref["subject"] = (cert or {}).get("subject")
            for event, desc in (("submitted", "Creation Time"), ("resolved", "Modification Time"), ("revoked", "Deletion Time")):
                if data[event]:
                    records.append({"timestamp": data[event], "timestamp_desc": desc, "kind": "event",
                                    "artifact_type": "adcs:request_event", "computer_name": computer_name, "user": None,
                                    "source_tool": SOURCE_TOOL, "source_path": source_path, "data": {"event": event, **ref}})
            stats["requests"] += 1
    finally:
        db.close()
        fh.close()
    stats["ok"] = True
    return records, stats


def run(certlog_dir=None, computer_name: Optional[str] = None, evidence_paths: Optional[dict] = None,
        source_macb_lookup: Optional[dict] = None) -> tuple[list[dict], dict]:
    """Every CA database in CertLog (tmp.edb, the ESE scratch file, left out)."""
    stats: dict = {"ok": False, "databases": 0, "databases_failed": 0, "requests": 0}
    records: list[dict] = []
    if certlog_dir is None:
        return records, stats
    try:
        files = sorted(f for f in certlog_dir.iterdir() if f.name.lower().endswith(".edb") and f.name.lower() != "tmp.edb")
    except OSError as exc:
        log.warning("Could not list %s: %s", certlog_dir, exc)
        return records, stats
    for f in files:
        recs, st = parse_database(f, computer_name, evidence_paths, source_macb_lookup)
        stats["databases"] += 1
        if not st["ok"]:
            stats["databases_failed"] += 1
        stats["requests"] += st["requests"]
        records += recs
    stats["ok"] = stats["databases"] > stats["databases_failed"]
    return records, stats


def _summarize(count: int, problems: list[str], *outputs) -> None:
    """Completion line on stderr; real problems as WARNING lines."""
    for problem in problems:
        log.warning("%s", problem)
    where = ", ".join(str(o) for o in outputs if o)
    name = Path(sys.argv[0]).name
    print(f"{name}: {count} record{'' if count == 1 else 's'} -> {where}" if count else f"{name}: nothing found -> {where}", file=sys.stderr)


def main() -> None:
    parser = argparse.ArgumentParser(description="AD Certificate Services CA database (CertLog\\<CA>.edb): requests and issued certificates.")
    parser.add_argument("certlog", type=Path, help="Windows/System32/CertLog, or one <CA>.edb")
    parser.add_argument("-o", "--output", type=Path, default=None)
    parser.add_argument("--comp-name", default=None)
    args = parser.parse_args()

    logging.basicConfig(level=logging.WARNING, format="%(levelname)s: %(message)s", stream=sys.stderr)
    if args.certlog.is_file():
        records, st = parse_database(args.certlog, args.comp_name)
        stats = {"ok": st["ok"], "databases": 1, "databases_failed": 0 if st["ok"] else 1}
    else:
        records, stats = run(args.certlog, computer_name=args.comp_name)
    out = open(args.output, "w") if args.output else sys.stdout
    try:
        for rec in records:
            out.write(json.dumps(rec) + "\n")
    finally:
        if args.output:
            out.close()
    problems = [f"{stats['databases_failed']} CA database(s) could not be read"] if stats.get("databases_failed") else []
    if not stats.get("databases"):
        problems.append(f"no CA database (*.edb) in {args.certlog}")
    _summarize(len(records), problems, args.output or "stdout")


if __name__ == "__main__":
    main()

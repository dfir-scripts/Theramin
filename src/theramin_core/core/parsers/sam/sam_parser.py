#!/usr/bin/env python3
r"""
sam_parser.py -- SAM user accounts, NTLM/LM hashes and local group membership.

The SYSTEM hive supplies the SYSKEY bootkey that decrypts the hashes. Only
the Vista+ AES format is decrypted; the legacy RC4 format is detected and
reported, not decrypted. Per user: SID, names, comments, account creation
(Names\<user> key time), logon/password times and counts, flags, country
code, security questions (ResetData), password hint, and the local groups
it belongs to. Per group ("alias"): name, comment, member SIDs (its "C"
value) and key last-write time, plus membership from Aliases\Members.

Runs as a standalone script, installed as th_sam_parser.py.

Credits:
  - Structures, bootkey permutation and hash decryption (AES, then the
    per-RID DES layer of MS-SAMR 2.2.11.1) from Impacket's secretsdump.py
    (fortra/impacket).
  - User/group fields as reported by RegRipper's samparse.pl (H. Carvey);
    V/F offsets also checked against dissect.target's sam.py (Fox-IT).
  - Bootkey key class names via dissect.regf (Fox-IT); everything else via
    python-registry, Willi Ballenthin.
  - Well-known RIDs per Microsoft's published list.

Usage:
    sam_parser.py SAM SYSTEM -o out.jsonl [--format jsonl|json|csv] [--comp-name NAME]
"""
from __future__ import annotations

import argparse
import json
import logging
import struct
import sys
from binascii import unhexlify
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

try:
    from Registry import Registry
except ImportError:
    sys.exit("Missing dependency: python-registry. Install with:\n    pip install python-registry --break-system-packages")

try:
    from dissect.regf import RegistryHive as DissectRegistryHive
except ImportError:
    sys.exit("Missing dependency: dissect.regf. Install with:\n    pip install dissect.regf --break-system-packages")

try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
except ImportError:
    sys.exit("Missing dependency: cryptography. Install with:\n    pip install cryptography --break-system-packages")
try:
    from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
except ImportError:
    TripleDES = algorithms.TripleDES

log = logging.getLogger("sam_parser")
SOURCE_TOOL = "sam_parser.py (verified against Impacket secretsdump.py)"

_BOOTKEY_TRANSFORM = [8, 5, 4, 2, 11, 9, 13, 3, 0, 6, 1, 12, 14, 10, 15, 7]

_FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)


def _filetime_to_iso(raw_8_bytes: bytes) -> Optional[str]:
    if len(raw_8_bytes) < 8:
        return None
    value = struct.unpack("<Q", raw_8_bytes)[0]
    if value in (0, 0x7FFFFFFFFFFFFFFF):
        return None
    try:
        from datetime import timedelta
        return (_FILETIME_EPOCH + timedelta(microseconds=value / 10)).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return None


def _get_current_control_set_name(system_hive_path: Path) -> str:
    try:
        fh = system_hive_path.open("rb")
        registry = Registry.Registry(fh)
        select = registry.open("Select")
        current = select.value("Current").value()
        return f"ControlSet{int(current):03d}"
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not resolve current control set, defaulting to ControlSet001: %s", exc)
        return "ControlSet001"


def get_boot_key(system_hive_path: Path) -> Optional[bytes]:
    """SYSKEY bootkey from the Lsa JD/Skew1/GBG/Data key class names (Impacket's getBootKey)."""
    control_set = _get_current_control_set_name(system_hive_path)
    try:
        with system_hive_path.open("rb") as fh:
            hive = DissectRegistryHive(fh)
            lsa_path = f"{control_set}\\Control\\Lsa"
            lsa_key = hive.open(lsa_path)

            class_name_hex = ""
            for subkey_name in ["JD", "Skew1", "GBG", "Data"]:
                subkey = lsa_key.subkey(subkey_name)
                if subkey.class_name is None:
                    log.warning("Subkey %s\\%s has no class name -- cannot recover bootkey", lsa_path, subkey_name)
                    return None
                class_name_hex += subkey.class_name

            raw = unhexlify(class_name_hex)
            if len(raw) != 16:
                log.warning("Assembled bootkey material is %d bytes, expected 16 -- hive may be malformed", len(raw))
                return None

            boot_key = bytes(raw[_BOOTKEY_TRANSFORM[i]] for i in range(16))
            return boot_key
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not recover bootkey from %s: %s: %s", system_hive_path, type(exc).__name__, exc)
        return None


def _aes_cbc_decrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    if len(data) % 16:
        data += b"\x00" * (16 - len(data) % 16)
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    decryptor = cipher.decryptor()
    return decryptor.update(data) + decryptor.finalize()


def get_hashed_boot_key(sam_hive_path: Path, boot_key: bytes) -> tuple[Optional[bytes], dict]:
    """Decrypt the SAM domain key with the bootkey (AES only)."""
    stats = {"format": None}
    try:
        fh = sam_hive_path.open("rb")
        registry = Registry.Registry(fh)
        f_key = registry.open("SAM\\Domains\\Account")
        f_value = f_key.value("F").value()
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not read SAM\\Domains\\Account\\F: %s: %s", type(exc).__name__, exc)
        return None, stats

    key0 = f_value[104:]
    if len(key0) < 8:
        stats["format"] = "unknown (F value too short)"
        return None, stats

    revision = struct.unpack_from("<L", key0, 0)[0]
    if revision == 1:
        stats["format"] = "legacy (RC4) -- not decrypted, see module docstring"
        log.warning("SAM uses the legacy RC4 format -- hash decryption not supported for this format.")
        return None, stats
    if revision not in (2, 3):
        stats["format"] = f"unrecognized (revision={revision})"
        log.warning("Unrecognized SAM key data revision %d", revision)
        return None, stats

    stats["format"] = "AES (modern)"
    try:
        data_len = struct.unpack_from("<L", key0, 12)[0]
        salt = key0[16:32]
        data = key0[32:32 + data_len]
        hbootkey_block = _aes_cbc_decrypt(boot_key, salt, data)
        return hbootkey_block[:16], stats
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not decrypt hashed bootkey: %s: %s", type(exc).__name__, exc)
        return None, stats


def _transform_key(key7: bytes) -> bytes:
    """7-byte key -> 8-byte DES key (Impacket crypto.transformKey)."""
    k = key7
    out = [
        k[0] >> 1,
        ((k[0] & 0x01) << 6) | (k[1] >> 2),
        ((k[1] & 0x03) << 5) | (k[2] >> 3),
        ((k[2] & 0x07) << 4) | (k[3] >> 4),
        ((k[3] & 0x0F) << 3) | (k[4] >> 5),
        ((k[4] & 0x1F) << 2) | (k[5] >> 6),
        ((k[5] & 0x3F) << 1) | (k[6] >> 7),
        k[6] & 0x7F,
    ]
    return bytes((b << 1) & 0xFE for b in out)


def _des_ecb_decrypt(key8: bytes, block: bytes) -> bytes:
    decryptor = Cipher(TripleDES(key8 * 3), modes.ECB()).decryptor()
    return decryptor.update(block) + decryptor.finalize()


def _remove_rid_des(rid: int, data16: bytes) -> bytes:
    """MS-SAMR 2.2.11.1.3 key derivation from the RID (Impacket deriveKey)."""
    k = struct.pack("<L", rid)
    key1 = _transform_key(bytes([k[0], k[1], k[2], k[3], k[0], k[1], k[2]]))
    key2 = _transform_key(bytes([k[3], k[0], k[1], k[2], k[3], k[0], k[1]]))
    return _des_ecb_decrypt(key1, data16[:8]) + _des_ecb_decrypt(key2, data16[8:16])


def _decrypt_user_hash(hashed_boot_key: bytes, hash_blob: bytes, rid: int) -> tuple[Optional[bytes], str]:
    if len(hash_blob) < 4:
        return None, "not stored"
    if hash_blob[2:3] == b"\x01":
        return None, "legacy (RC4) -- not decrypted"
    try:
        salt = hash_blob[8:24]
        hash_data = hash_blob[24:]
        if not hash_data:
            return None, "not stored"
        decrypted = _aes_cbc_decrypt(hashed_boot_key, salt, hash_data)[:16]
        return _remove_rid_des(rid, decrypted), "AES (modern)"
    except Exception as exc:  # noqa: BLE001
        return None, f"decrypt failed: {type(exc).__name__}: {exc}"


_ACCOUNT_TYPES = {0xBC: "Default Admin User", 0xD4: "Custom Limited Acct", 0xB0: "Default Guest Acct"}


def _parse_user_v(v_bytes: bytes) -> dict:
    data = v_bytes[0xCC:]

    def _field(offset_field_pos: int) -> bytes:
        try:
            off, length = struct.unpack_from("<LL", v_bytes, offset_field_pos)
            return data[off:off + length]
        except struct.error:
            return b""

    def _text(offset_field_pos: int) -> Optional[str]:
        raw = _field(offset_field_pos)
        if not raw:
            return None
        try:
            return raw.decode("utf-16-le")
        except UnicodeDecodeError:
            return None

    type_raw = struct.unpack_from("<L", v_bytes, 4)[0] if len(v_bytes) >= 8 else None
    return {
        "username": _text(12),
        "full_name": _text(24),
        "comment": _text(36),
        "user_comment": _text(48),
        "home_directory": _text(72),
        "home_directory_drive": _text(84),
        "logon_script": _text(96),
        "profile_path": _text(108),
        "account_type": _ACCOUNT_TYPES.get(type_raw),
        "lm_hash_blob": _field(156),
        "nt_hash_blob": _field(168),
    }


_ACB_FLAGS = {
    0x0001: "disabled", 0x0002: "home_directory_required", 0x0004: "password_not_required",
    0x0008: "temp_duplicate_account", 0x0010: "normal_account", 0x0020: "mns_logon_account",
    0x0040: "interdomain_trust_account", 0x0080: "workstation_trust_account",
    0x0100: "server_trust_account", 0x0200: "password_does_not_expire", 0x0400: "account_auto_locked",
}


def _parse_user_f(f_bytes: bytes) -> dict:
    if len(f_bytes) < 68:
        return {}
    acb_raw = struct.unpack_from("<H", f_bytes, 56)[0]
    return {
        "last_logon": _filetime_to_iso(f_bytes[8:16]),
        "password_last_set": _filetime_to_iso(f_bytes[24:32]),
        "account_expires": _filetime_to_iso(f_bytes[32:40]),
        "last_incorrect_password": _filetime_to_iso(f_bytes[40:48]),
        "country_code": struct.unpack_from("<H", f_bytes, 60)[0],
        "invalid_password_count": struct.unpack_from("<H", f_bytes, 64)[0],
        "number_of_logons": struct.unpack_from("<H", f_bytes, 66)[0],
        "account_control_flags_raw": acb_raw,
        "account_control_flags": [name for bit, name in _ACB_FLAGS.items() if bit & acb_raw],
    }


def _sid_from_bytes(raw: bytes) -> Optional[str]:
    """Binary SID: revision, sub-authority count, 6-byte authority, 4-byte sub-authorities."""
    if len(raw) < 8:
        return None
    count = raw[1]
    if len(raw) < 8 + 4 * count:
        return None
    authority = int.from_bytes(raw[2:8], "big")
    subs = struct.unpack_from(f"<{count}L", raw, 8)
    return "-".join(["S", str(raw[0]), str(authority), *map(str, subs)])


def get_domain_sid(registry) -> Optional[str]:
    """Machine SID: the last 12 bytes of SAM\\Domains\\Account\\V (Impacket DOMAIN_ACCOUNT_V)."""
    try:
        v = registry.open("SAM\\Domains\\Account").value("V").value()
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not read SAM\\Domains\\Account\\V: %s", exc)
        return None
    if len(v) < 12:
        return None
    return "S-1-5-21-" + "-".join(str(x) for x in struct.unpack("<3L", v[-12:]))


def _text_value(key, name: str) -> Optional[str]:
    try:
        raw = key.value(name).raw_data()
    except Exception:  # noqa: BLE001
        return None
    text = raw.decode("utf-16-le", errors="replace").rstrip("\x00")
    return text or None


def _security_questions(key) -> Optional[list[dict]]:
    """ResetData: UTF-16LE JSON {"version":1,"questions":[{"question","answer"},...]}."""
    try:
        raw = key.value("ResetData").raw_data()
    except Exception:  # noqa: BLE001
        return None
    try:
        parsed = json.loads(raw.decode("utf-16-le").rstrip("\x00"))
        return [{"question": q.get("question"), "answer": q.get("answer")} for q in parsed.get("questions", [])]
    except (UnicodeDecodeError, ValueError, AttributeError) as exc:
        log.warning("Could not decode ResetData under %s: %s", key.name(), exc)
        return None


_KNOWN_USER_VALUES = {"F", "V", "SupplementalCredentials", "ResetData", "GivenName", "SurName",
                      "InternetUserName", "UserPasswordHint"}


def _other_values(key) -> dict:
    """Small extra values (UserDontShowInLogonUI, ForcePasswordReset, ...) as raw integers or hex."""
    out = {}
    try:
        values = list(key.values())
    except Exception:  # noqa: BLE001
        return out
    for value in values:
        if value.name() in _KNOWN_USER_VALUES:
            continue
        try:
            raw = value.raw_data()
        except Exception:  # noqa: BLE001
            continue
        out[value.name()] = struct.unpack("<L", raw)[0] if len(raw) == 4 else raw.hex()
    return out


def parse_users(
    sam_hive_path: Path,
    hashed_boot_key: Optional[bytes],
    computer_name: Optional[str] = None,
    evidence_paths: Optional[dict] = None,
) -> tuple[list[dict], dict]:
    """User accounts and decrypted hashes."""
    stats = {"ok": False, "users_found": 0, "hashes_decrypted": 0}
    source_path = (evidence_paths or {}).get(str(sam_hive_path), str(sam_hive_path))
    try:
        fh = sam_hive_path.open("rb")
        registry = Registry.Registry(fh)
        users_key = registry.open("SAM\\Domains\\Account\\Users")
        subkeys = list(users_key.subkeys())
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not read SAM\\Domains\\Account\\Users: %s: %s", type(exc).__name__, exc)
        return [], stats

    domain_sid = get_domain_sid(registry)
    created_by_name: dict[str, str] = {}
    try:
        for name_key in users_key.subkey("Names").subkeys():
            created_by_name[name_key.name().lower()] = name_key.timestamp().strftime("%Y-%m-%dT%H:%M:%SZ")
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not read SAM\\Domains\\Account\\Users\\Names: %s", exc)

    records: list[dict] = []
    for subkey in subkeys:
        try:
            rid_hex = subkey.name()
            if rid_hex == "Names":
                continue
            rid = int(rid_hex, 16)

            v_bytes = subkey.value("V").value()
            f_bytes = subkey.value("F").value()
        except Exception as exc:  # noqa: BLE001
            log.warning("Could not read a user entry: %s", exc)
            continue

        v_fields = _parse_user_v(v_bytes)
        f_fields = _parse_user_f(f_bytes)

        nt_hash_hex, nt_format = None, "not attempted (no bootkey)"
        lm_hash_hex, lm_format = None, "not attempted (no bootkey)"
        if hashed_boot_key is not None:
            nt_raw, nt_format = _decrypt_user_hash(hashed_boot_key, v_fields["nt_hash_blob"], rid)
            lm_raw, lm_format = _decrypt_user_hash(hashed_boot_key, v_fields["lm_hash_blob"], rid)
            if nt_raw:
                nt_hash_hex = nt_raw.hex()
                stats["hashes_decrypted"] += 1
            if lm_raw:
                lm_hash_hex = lm_raw.hex()

        username = v_fields.get("username")
        given, surname = _text_value(subkey, "GivenName"), _text_value(subkey, "SurName")
        key_last_write_time = subkey.timestamp().strftime("%Y-%m-%dT%H:%M:%SZ")
        account_created = created_by_name.get((username or "").lower())
        sid = f"{domain_sid}-{rid}" if domain_sid else None
        records.append({
            "timestamp": key_last_write_time,
            "timestamp_desc": "Key Last Written",
            "kind": "config",
            "artifact_type": "sam:user_account",
            "computer_name": computer_name,
            "user": username,
            "source_tool": SOURCE_TOOL,
            "source_path": source_path,
            "data": {
                "key_path": f"SAM\\Domains\\Account\\Users\\{rid_hex}",
                "rid": rid,
                "sid": sid,
                "username": username,
                "full_name": v_fields.get("full_name"),
                "comment": v_fields.get("comment"),
                "user_comment": v_fields.get("user_comment"),
                "account_type": v_fields.get("account_type"),
                "account_created": account_created,
                "name": " ".join(n for n in (given, surname) if n) or None,
                "internet_user_name": _text_value(subkey, "InternetUserName"),
                "password_hint": _text_value(subkey, "UserPasswordHint"),
                "security_questions": _security_questions(subkey),
                "home_directory": v_fields.get("home_directory"),
                "home_directory_drive": v_fields.get("home_directory_drive"),
                "logon_script": v_fields.get("logon_script"),
                "profile_path": v_fields.get("profile_path"),
                **f_fields,
                "groups": [],
                "nt_hash": nt_hash_hex,
                "nt_hash_format": nt_format,
                "lm_hash": lm_hash_hex,
                "lm_hash_format": lm_format,
                "other_values": _other_values(subkey),
                "key_last_write_time": key_last_write_time,
            },
        })
        # One event record per account time, for the timeline (docs/REFERENCE.md, "A record's shape").
        for event, when, desc in (
            ("account_created", account_created, "Account Created"),
            ("last_logon", f_fields.get("last_logon"), "Last Logon"),
            ("password_last_set", f_fields.get("password_last_set"), "Password Last Set"),
            ("last_incorrect_password", f_fields.get("last_incorrect_password"), "Last Incorrect Password"),
        ):
            if when:
                records.append({
                    "timestamp": when,
                    "timestamp_desc": desc,
                    "kind": "event",
                    "artifact_type": "sam:user_event",
                    "computer_name": computer_name,
                    "user": username,
                    "source_tool": SOURCE_TOOL,
                    "source_path": source_path,
                    "data": {"key_path": f"SAM\\Domains\\Account\\Users\\{rid_hex}", "event": event, "rid": rid,
                             "sid": sid, "username": username},
                })
        stats["users_found"] += 1

    stats["ok"] = True
    return records, stats


def _parse_alias_c(c_bytes: bytes) -> dict:
    """Alias "C" value (Impacket BUILTIN_GROUP_C, RegRipper parseC): name, comment, member SIDs."""
    if len(c_bytes) < 0x34:
        return {}
    name_ofs, name_len, _, comment_ofs, comment_len, _, users_ofs, _, user_count = struct.unpack_from("<9L", c_bytes, 16)
    data = c_bytes[0x34:]

    def _text(ofs: int, length: int) -> Optional[str]:
        raw = data[ofs:ofs + length]
        return raw.decode("utf-16-le", errors="replace") if raw else None

    members = []
    pos = users_ofs
    for _ in range(user_count):
        sid = _sid_from_bytes(data[pos:])
        if sid is None:
            log.warning("Could not decode member %d of %d in alias C value", len(members) + 1, user_count)
            break
        members.append(sid)
        pos += 8 + 4 * data[pos + 1]
    return {"name": _text(name_ofs, name_len), "comment": _text(comment_ofs, comment_len),
            "member_count": user_count, "member_sids": members}


_ALIAS_DOMAINS = (("Builtin", "SAM\\Domains\\Builtin"), ("Account", "SAM\\Domains\\Account"))


def _parse_alias_names(domain_key) -> dict[int, str]:
    rid_to_name: dict[int, str] = {}
    try:
        names_key = domain_key.subkey("Aliases").subkey("Names")
    except Registry.RegistryKeyNotFoundException:
        return rid_to_name
    for sk in names_key.subkeys():
        try:
            rid_to_name[sk.value("(default)").value_type()] = sk.name()
        except Exception as exc:  # noqa: BLE001
            log.warning("Could not read alias Names entry %r: %s", sk.name(), exc)
    return rid_to_name


def _parse_alias_members(domain_key) -> list[tuple[str, int, str]]:
    """(member SID, alias RID, the member key's path under the domain key)."""
    memberships: list[tuple[str, int, str]] = []
    try:
        members_key = domain_key.subkey("Aliases").subkey("Members")
    except Registry.RegistryKeyNotFoundException:
        return memberships
    for prefix_key in members_key.subkeys():
        sid_prefix = prefix_key.name()
        for leaf in prefix_key.subkeys():
            try:
                member_sid = f"{sid_prefix}-{int(leaf.name(), 16)}"
            except ValueError as exc:
                log.warning("Could not parse alias member RID %r under %s: %s", leaf.name(), sid_prefix, exc)
                continue
            try:
                leaf_values = list(leaf.values())
            except Exception as exc:  # noqa: BLE001
                log.warning("Could not enumerate alias member values for %s: %s", member_sid, exc)
                continue
            for value in leaf_values:
                try:
                    raw = value.raw_data()
                    if len(raw) < 4:
                        continue
                    alias_rid = struct.unpack_from("<I", raw, 0)[0]
                    memberships.append((member_sid, alias_rid, f"Aliases\\Members\\{sid_prefix}\\{leaf.name()}"))
                except Exception as exc:  # noqa: BLE001
                    log.warning("Could not read an alias membership value for %s: %s", member_sid, exc)
    return memberships


def parse_aliases(
    sam_hive_path: Path, computer_name: Optional[str] = None, evidence_paths: Optional[dict] = None,
) -> tuple[list[dict], dict]:
    """Local groups (Builtin and Account aliases) and their member SIDs."""
    stats = {"ok": False, "aliases_found": 0, "memberships_found": 0}
    source_path = (evidence_paths or {}).get(str(sam_hive_path), str(sam_hive_path))
    try:
        fh = sam_hive_path.open("rb")
        registry = Registry.Registry(fh)
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not open %s: %s: %s", sam_hive_path, type(exc).__name__, exc)
        return [], stats

    records: list[dict] = []
    for domain_label, domain_path in _ALIAS_DOMAINS:
        try:
            domain_key = registry.open(domain_path)
        except Registry.RegistryKeyNotFoundException:
            continue

        rid_to_name = _parse_alias_names(domain_key)
        for rid, name in rid_to_name.items():
            c_fields: dict = {}
            last_write = None
            key_path = f"{domain_path}\\Aliases\\Names\\{name}"
            try:
                alias_key = domain_key.subkey("Aliases").subkey(f"{rid:08X}")
                key_path = f"{domain_path}\\Aliases\\{alias_key.name()}"
                last_write = alias_key.timestamp().strftime("%Y-%m-%dT%H:%M:%SZ")
                c_fields = _parse_alias_c(alias_key.value("C").value())
            except Exception as exc:  # noqa: BLE001
                log.debug("No C value for alias %s (%d): %s", name, rid, exc)
            records.append({
                "timestamp": last_write,
                "timestamp_desc": "Key Last Written" if last_write else None,
                "kind": "config",
                "artifact_type": "sam:alias",
                "computer_name": computer_name,
                "user": None,
                "source_tool": SOURCE_TOOL,
                "source_path": source_path,
                "data": {
                    "key_path": key_path,
                    "domain": domain_label, "rid": rid, "name": name,
                    "comment": c_fields.get("comment"),
                    "member_count": c_fields.get("member_count"),
                    "member_sids": c_fields.get("member_sids"),
                    "key_last_write_time": last_write,
                },
            })
            stats["aliases_found"] += 1

        for member_sid, alias_rid, member_path in _parse_alias_members(domain_key):
            records.append({
                "timestamp": None,
                "timestamp_desc": None,
                "kind": "config",
                "artifact_type": "sam:alias_member",
                "computer_name": computer_name,
                "user": None,
                "source_tool": SOURCE_TOOL,
                "source_path": source_path,
                "data": {
                    "key_path": f"{domain_path}\\{member_path}",
                    "domain": domain_label,
                    "alias_rid": alias_rid,
                    "alias_name": rid_to_name.get(alias_rid),
                    "member_sid": member_sid,
                },
            })
            stats["memberships_found"] += 1

    stats["ok"] = True
    return records, stats


def run(
    sam_hive_path: Path,
    system_hive_path: Path,
    computer_name: Optional[str] = None,
    evidence_paths: Optional[dict] = None,
) -> tuple[list[dict], dict]:
    """Parse SAM with SYSTEM for the bootkey. Never raises."""
    boot_key = get_boot_key(system_hive_path)
    hashed_boot_key = None
    hbootkey_stats: dict = {"format": None}
    if boot_key is not None:
        hashed_boot_key, hbootkey_stats = get_hashed_boot_key(sam_hive_path, boot_key)

    records, stats = parse_users(sam_hive_path, hashed_boot_key, computer_name=computer_name, evidence_paths=evidence_paths)
    stats["boot_key_recovered"] = boot_key is not None
    stats["sam_format"] = hbootkey_stats["format"]

    alias_records, alias_stats = parse_aliases(sam_hive_path, computer_name=computer_name, evidence_paths=evidence_paths)
    groups_by_sid: dict[str, set] = {}
    for rec in alias_records:
        if rec["artifact_type"] == "sam:alias":
            for sid in rec["data"].get("member_sids") or []:
                groups_by_sid.setdefault(sid, set()).add(rec["data"]["name"])
        elif rec["artifact_type"] == "sam:alias_member" and rec["data"].get("alias_name"):
            groups_by_sid.setdefault(rec["data"]["member_sid"], set()).add(rec["data"]["alias_name"])
    for rec in records:
        if rec["artifact_type"] == "sam:user_account":
            rec["data"]["groups"] = sorted(groups_by_sid.get(rec["data"].get("sid"), ()))
    records.extend(alias_records)
    stats["aliases_found"] = alias_stats["aliases_found"]
    stats["alias_memberships_found"] = alias_stats["memberships_found"]

    return records, stats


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
    parser = argparse.ArgumentParser(description="Extract SAM user accounts and password hashes.")
    parser.add_argument("sam_hive", type=Path)
    parser.add_argument("system_hive", type=Path)
    parser.add_argument("--format", choices=["jsonl", "json", "csv"], default="jsonl")
    parser.add_argument("-o", "--output", type=Path, default=None)
    parser.add_argument("--comp-name", default=None)
    args = parser.parse_args()

    logging.basicConfig(level=logging.WARNING, format="%(levelname)s: %(message)s", stream=sys.stderr)
    records, stats = run(args.sam_hive, args.system_hive, computer_name=args.comp_name)

    out = open(args.output, "w") if args.output else sys.stdout
    try:
        {"jsonl": _write_jsonl, "json": _write_json, "csv": _write_csv}[args.format](records, out)
    finally:
        if args.output:
            out.close()

    problems = []
    if not stats["ok"]:
        problems.append("SAM hive could not be parsed")
    if not stats["boot_key_recovered"]:
        problems.append("bootkey not recovered from SYSTEM: hashes not decrypted")
    if stats["boot_key_recovered"] and not (stats["sam_format"] or "").startswith("AES"):
        problems.append(f"hashes not decrypted: SAM format {stats['sam_format']}")
    _summarize(len(records), problems, args.output or "stdout")


if __name__ == "__main__":
    main()

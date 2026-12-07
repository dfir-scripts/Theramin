r"""
appx_parser.py -- Microsoft Store and other AppX/MSIX packages: what is installed, for which user, when, and from where.

Sources:
  ProgramData\Microsoft\Windows\AppRepository\StateRepository-Machine.srd (SQLite, WAL; read from a copy with its -wal
    and -shm so the log is applied): Package (PackageFullName, IsInbox, PackageType, PackageOrigin, SignatureOrigin,
    DisplayName, ...), PackageFamily, PackageLocation (InstalledLocation), User (UserSid, a binary SID) and PackageUser
    (Package, User, InstallTime: a FILETIME, IsExplicitlyInstalled). Columns are chosen by name: they differ between
    Windows versions (Server 2019's Package has _Created/_Modified, Windows 11's doesn't). _Created is not a time: -2
    in every row on Server 2019 (TESTSRV01), so packages carry no time of their own; installs do (PackageUser.InstallTime).
  SOFTWARE Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore: Applications (packages provisioned for every new
    user: in the image), Deprovisioned (provisioned packages removed), one key per user SID (packages registered for
    that user; read only when there is no StateRepository database, a triage collection without ProgramData's
    AppRepository) -- and ProfileList, to name each SID's user.

Meanings, checked:
  PackageOrigin is Windows' PackageOrigin enumeration (appmodel.h; values read from mingw-w64 11.0.1's copy):
    0 Unknown, 1 Unsigned, 2 Inbox, 3 Store, 4 DeveloperUnsigned, 5 DeveloperSigned, 6 LineOfBusiness. On a real
    Windows 11 database (TESTPC03): Windows' own packages 2 (with IsInbox 1), Store apps 3, Edge and Teams 5.
  PackageType: Windows.Management.Deployment.PackageTypes (Microsoft's documentation): 1 Main, 2 Framework,
    4 Resource, 8 Bundle, 16 Xap, 32 Optional.
  Version: four 16-bit parts, major first (equal to the version in every package full name on TESTPC03).
  InstallTime: when the package was registered for the user. TESTPC03's Kali Linux: 2023-02-21 18:41:46.358 UTC; the
    AppXDeploymentServer/Operational log's event 400 (deployment finished) 18:41:45.938, 0.4 s before.
  SignatureOrigin: the AppX deployment provider's AppxSignatureOriginEnumMap (its manifest, read from TESTPC03's
    AppXDeploymentServer.dll): 0 Not Validated, 1 Unknown, 2 Windows Store, 3 Windows Component. On TESTPC03 Store apps
    2, Windows' own 3, Edge 1. The same manifest's AppxPackageOriginEnumMap equals PackageOrigin above.

How each package came ("how"):
  Inbox -- part of Windows (IsInbox, or PackageOrigin Inbox).
  Store, provisioned -- from the Store and in AppxAllUserStore\Applications: in the image, every new user gets it.
  Store, installed by a user -- from the Store, not provisioned. On TESTPC03: Kali Linux, Windows Subsystem for Linux and
    the frameworks they need; every other Store app there is provisioned.
  Store -- from the Store; whether provisioned isn't known (no SOFTWARE hive given).
  Sideloaded (developer-signed / unsigned), Line of business, Unsigned -- PackageOrigin 5/4, 6, 1; "provisioned" is
    added when it is (Edge and Teams are developer-signed and provisioned on TESTPC03).

Records (the parsers' envelope):
  appx:package          one per package (every type), with its users (SID, name, install time, explicitly installed)
  appx:install          one per main or framework package and user: timestamp = InstallTime, "Installed for user"
  appx:provisioned      one per AppxAllUserStore\Applications subkey (key last written)
  appx:deprovisioned    one per AppxAllUserStore\Deprovisioned subkey (key last written)
  appx:user_registered  one per package under a user's SID key -- only without a StateRepository database
"""
from __future__ import annotations

import argparse
import json
import logging
import shutil
import sqlite3
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

log = logging.getLogger("appx_parser")
SOURCE_TOOL = "appx_parser.py"

PACKAGE_ORIGIN = {0: "Unknown", 1: "Unsigned", 2: "Inbox", 3: "Store", 4: "DeveloperUnsigned", 5: "DeveloperSigned",
                  6: "LineOfBusiness"}
SIGNATURE_ORIGIN = {0: "Not Validated", 1: "Unknown", 2: "Windows Store", 3: "Windows Component"}
PACKAGE_TYPES = ((1, "Main"), (2, "Framework"), (4, "Resource"), (8, "Bundle"), (16, "Xap"), (32, "Optional"))
WELL_KNOWN_SIDS = {"S-1-0-0": "Null SID", "S-1-5-18": "SYSTEM", "S-1-5-19": "LOCAL SERVICE", "S-1-5-20": "NETWORK SERVICE"}
APPX_STORE = r"Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore"
PROFILE_LIST = r"Microsoft\Windows NT\CurrentVersion\ProfileList"


def _record(at: str, kind: str, data: dict, computer_name, source_path: str, user: Optional[str] = None,
            timestamp: Optional[str] = None, desc: Optional[str] = None) -> dict:
    return {"timestamp": timestamp, "timestamp_desc": desc if timestamp else None, "kind": kind,
            "artifact_type": f"appx:{at}", "computer_name": computer_name, "user": user,
            "source_tool": SOURCE_TOOL, "source_path": source_path, "data": data}


def filetime(value) -> Optional[str]:
    """A FILETIME (100 ns since 1601) as ISO UTC; None for 0, empty or out of range."""
    try:
        v = int(value)
    except (TypeError, ValueError):
        return None
    if v <= 0:
        return None
    try:
        t = datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=v // 10)
    except OverflowError:
        return None
    return t.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z" if 1990 < t.year < 2200 else None


def sid_text(raw) -> Optional[str]:
    """A binary SID (revision, sub-authority count, 6-byte big-endian authority, little-endian sub-authorities)."""
    if not isinstance(raw, (bytes, bytearray)) or len(raw) < 8:
        return raw if isinstance(raw, str) else None
    count = raw[1]
    if len(raw) < 8 + 4 * count:
        return None
    authority = int.from_bytes(raw[2:8], "big")
    subs = [int.from_bytes(raw[8 + 4 * i:12 + 4 * i], "little") for i in range(count)]
    return "S-%d-%d" % (raw[0], authority) + "".join(f"-{s}" for s in subs)


def version_text(value) -> Optional[str]:
    try:
        v = int(value)
    except (TypeError, ValueError):
        return None
    return ".".join(str((v >> shift) & 0xFFFF) for shift in (48, 32, 16, 0))


def split_full_name(full: str) -> dict:
    """Name_Version_Architecture_ResourceId_PublisherId (a package name has no underscore)."""
    parts = (full or "").split("_")
    if len(parts) < 5:
        return {"name": full, "family": None}
    name, version, arch, resource, publisher_id = parts[0], parts[1], parts[2], "_".join(parts[3:-1]), parts[-1]
    return {"name": name, "version": version, "architecture": arch, "resource_id": resource or None,
            "publisher_id": publisher_id, "family": f"{name}_{publisher_id}"}


def type_names(value) -> list[str]:
    try:
        v = int(value)
    except (TypeError, ValueError):
        return []
    return [n for bit, n in PACKAGE_TYPES if v & bit]


def how(origin: Optional[int], inbox: bool, provisioned: Optional[bool]) -> str:
    if inbox or origin == 2:
        return "Inbox"
    if origin == 3:
        return "Store" if provisioned is None else ("Store, provisioned" if provisioned else "Store, installed by a user")
    base = {5: "Sideloaded (developer-signed)", 4: "Sideloaded (developer, unsigned)", 1: "Unsigned",
            6: "Line of business"}.get(origin, "Origin unknown")
    return base + (", provisioned" if provisioned else "")


# ---- StateRepository ----

def _columns(con: sqlite3.Connection, table: str) -> set[str]:
    return {r[1] for r in con.execute(f'pragma table_info("{table}")')}


def _pick(cols: set[str], *names: str) -> str:
    """The SELECT list of the named columns this database has (others as NULL, under the same names)."""
    return ", ".join(f'"{n}"' if n in cols else f'NULL AS "{n}"' for n in names)


def read_state_repository(db: Path) -> dict:
    """{"packages": {id: {...}}, "users": {id: sid}, "package_users": [...]} from a copy of the database and its log."""
    with tempfile.TemporaryDirectory(prefix="th-appx-") as tmp:
        copy = Path(tmp) / db.name
        shutil.copyfile(db, copy)
        for suffix in ("-wal", "-shm"):
            side = db.with_name(db.name + suffix)
            if side.is_file():
                shutil.copyfile(side, Path(tmp) / side.name)
        con = sqlite3.connect(copy)   # opens the copy normally: SQLite applies the -wal it finds beside it
        try:
            return _read(con)
        finally:
            con.close()


def _read(con: sqlite3.Connection) -> dict:
    tables = {r[0] for r in con.execute("select name from sqlite_master where type='table'")}
    for need in ("Package", "PackageFamily", "PackageUser", "User"):
        if need not in tables:
            raise ValueError(f"not a StateRepository database (no {need} table)")
    pc = _columns(con, "Package")
    families = {fid: {"family": pfn, "family_name": name, "publisher": pub}
                for fid, name, pub, pfn in con.execute(
                    f'select _PackageFamilyID, {_pick(_columns(con, "PackageFamily"), "Name", "Publisher", "PackageFamilyName")} '
                    f'from PackageFamily')}
    locations = {}
    if "PackageLocation" in tables:
        for pkg, loc in con.execute('select Package, InstalledLocation from PackageLocation'):
            locations.setdefault(pkg, loc)
    packages = {}
    fields = ("PackageFamily", "PackageFullName", "Version", "IsInbox", "PackageType", "PackageOrigin",
              "SignatureOrigin", "DisplayName", "PublisherDisplayName")
    for row in con.execute(f'select _PackageID, {_pick(pc, *fields)} from Package'):
        pid, fam, full, ver, inbox, ptype, origin, sig, display, pubdisplay = row
        packages[pid] = {
            "full_name": full, **{k: v for k, v in split_full_name(full).items() if k != "family"},
            "family": (families.get(fam) or {}).get("family") or split_full_name(full).get("family"),
            "publisher": (families.get(fam) or {}).get("publisher"),
            "version": version_text(ver) or split_full_name(full).get("version"),
            "package_type": type_names(ptype), "package_type_code": ptype,
            "origin": PACKAGE_ORIGIN.get(origin, "Unknown") if origin is not None else None, "origin_code": origin,
            "signature_origin": SIGNATURE_ORIGIN.get(sig) if sig is not None else None, "signature_origin_code": sig,
            "is_inbox": bool(inbox),
            "display_name": display, "publisher_display_name": pubdisplay,
            "install_location": locations.get(pid),
        }
    users = {uid: sid_text(sid) for uid, sid in con.execute("select _UserID, UserSid from User")}
    uc = _columns(con, "PackageUser")
    package_users = [{"package": pkg, "user": uid, "install_time": filetime(t), "explicit": None if e is None else bool(e),
                      "deployment_state": st}
                     for pkg, uid, t, e, st in con.execute(
                         f'select {_pick(uc, "Package", "User", "InstallTime", "IsExplicitlyInstalled", "DeploymentState")} '
                         f'from PackageUser')]
    return {"packages": packages, "users": users, "package_users": package_users}


# ---- SOFTWARE ----

def read_software(hive: Path) -> dict:
    """AppxAllUserStore (provisioned, deprovisioned, per-SID lists) and ProfileList (SID -> profile folder)."""
    from Registry import Registry
    reg = Registry.Registry(str(hive))
    out = {"provisioned": {}, "deprovisioned": {}, "per_user": {}, "profiles": {}, "found": False}
    try:
        store = reg.open(APPX_STORE)
        out["found"] = True
    except Registry.RegistryKeyNotFoundException:
        store = None

    def keyed(key) -> dict:
        items = {}
        for sub in key.subkeys():
            values = {}
            for v in sub.values():
                try:
                    values[v.name()] = v.value() if not isinstance(v.value(), bytes) else v.value().hex()
                except Exception:   # a damaged value: skip it, keep the key
                    continue
            items[sub.name()] = {"key_time": _iso(sub.timestamp()), "values": values}
        return items

    if store is not None:
        for sub in store.subkeys():
            if sub.name() == "Applications":
                out["provisioned"] = keyed(sub)
            elif sub.name() == "Deprovisioned":
                out["deprovisioned"] = keyed(sub)
            elif sub.name().startswith("S-1-"):
                out["per_user"][sub.name()] = keyed(sub)
    try:
        for sub in reg.open(PROFILE_LIST).subkeys():
            try:
                out["profiles"][sub.name()] = str(sub.value("ProfileImagePath").value())
            except Registry.RegistryValueNotFoundException:
                pass
    except Registry.RegistryKeyNotFoundException:
        pass
    return out


def _iso(t) -> Optional[str]:
    return t.replace(tzinfo=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z" if t else None


def user_name(sid: Optional[str], profiles: dict) -> Optional[str]:
    if not sid:
        return None
    if sid in WELL_KNOWN_SIDS:
        return WELL_KNOWN_SIDS[sid]
    path = profiles.get(sid)
    return path.replace("/", "\\").rstrip("\\").split("\\")[-1] if path else None


# ---- records ----

def run(state_repository: Optional[Path] = None, software_hive: Optional[Path] = None,
        computer_name: Optional[str] = None) -> tuple[list[dict], dict]:
    stats = {"packages": 0, "installs": 0, "users": 0, "provisioned": 0, "deprovisioned": 0, "user_registered": 0,
             "store_installed_by_user": 0, "sideloaded": 0, "state_repository": None, "software_hive": None}
    records: list[dict] = []
    reg = None
    if software_hive and software_hive.is_file():
        try:
            reg = read_software(software_hive)
            stats["software_hive"] = str(software_hive)
        except Exception as exc:   # a hive python-registry can't read: the database alone still says most
            log.warning("%s: AppxAllUserStore not read: %s", software_hive, exc)
    profiles = (reg or {}).get("profiles", {})
    provisioned_families = {split_full_name(k).get("family") for k in (reg or {}).get("provisioned", {})}
    src_hive = str(software_hive) if software_hive else ""

    db = None
    if state_repository and state_repository.is_file():
        try:
            db = read_state_repository(state_repository)
            stats["state_repository"] = str(state_repository)
        except (sqlite3.DatabaseError, ValueError, OSError) as exc:
            log.warning("%s: not read: %s", state_repository, exc)
    if db:
        src = str(state_repository)
        by_package: dict = {}
        for pu in db["package_users"]:
            by_package.setdefault(pu["package"], []).append(pu)
        seen_users = set()
        for pid, p in sorted(db["packages"].items(), key=lambda kv: (kv[1]["full_name"] or "")):
            prov = None if reg is None or not reg.get("found") else (p["family"] in provisioned_families)
            came = how(p["origin_code"], p["is_inbox"], prov)
            users = []
            for pu in sorted(by_package.get(pid, []), key=lambda x: x["install_time"] or ""):
                sid = db["users"].get(pu["user"])
                name = user_name(sid, profiles)
                seen_users.add(sid)
                users.append({"sid": sid, "user": name, "in_profile_list": sid in profiles if reg else None,
                              "install_time": pu["install_time"], "explicitly_installed": pu["explicit"]})
                if set(p["package_type"]) & {"Main", "Framework"}:
                    records.append(_record("install", "event", {
                        "full_name": p["full_name"], "family": p["family"], "name": p["name"], "version": p["version"],
                        "package_type": p["package_type"], "origin": p["origin"], "how": came, "sid": sid,
                        "in_profile_list": sid in profiles if reg else None,
                        "explicitly_installed": pu["explicit"], "install_location": p["install_location"],
                    }, computer_name, src, user=name, timestamp=pu["install_time"], desc="Installed for user"))
                    stats["installs"] += 1
            records.append(_record("package", "config", {**p, "how": came, "provisioned": prov, "users": users},
                                   computer_name, src))
            stats["packages"] += 1
            if "Main" in p["package_type"]:
                stats["store_installed_by_user"] += came == "Store, installed by a user"
                stats["sideloaded"] += came.startswith(("Sideloaded", "Unsigned")) and not prov   # not Edge/Teams
        stats["users"] = len(seen_users)

    if reg and reg.get("found"):
        for kind, items in (("provisioned", reg["provisioned"]), ("deprovisioned", reg["deprovisioned"])):
            for full, item in sorted(items.items()):
                records.append(_record(kind, "config", {**split_full_name(full), "full_name": full,
                                                        "key_path": f"{APPX_STORE}\\{'Applications' if kind == 'provisioned' else 'Deprovisioned'}\\{full}",
                                                        "values": item["values"], "key_last_write_time": item["key_time"]},
                                       computer_name, src_hive, timestamp=item["key_time"], desc="Key Last Written"))
                stats[kind] += 1
        if not db:   # a collection without ProgramData's AppRepository: the per-user lists are what there is
            for sid, items in sorted(reg["per_user"].items()):
                name = user_name(sid, profiles)
                for full, item in sorted(items.items()):
                    parts = split_full_name(full)
                    records.append(_record("user_registered", "config", {
                        **parts, "full_name": full, "sid": sid, "in_profile_list": sid in profiles,
                        "provisioned": parts.get("family") in provisioned_families,
                        "key_path": f"{APPX_STORE}\\{sid}\\{full}", "values": item["values"],
                        "key_last_write_time": item["key_time"]}, computer_name, src_hive, user=name,
                        timestamp=item["key_time"], desc="Key Last Written"))
                    stats["user_registered"] += 1
    return records, stats


def main() -> None:
    parser = argparse.ArgumentParser(description="Microsoft Store and other AppX/MSIX packages: StateRepository-Machine.srd "
                                                 "(each package, its users and install times) and SOFTWARE's AppxAllUserStore "
                                                 "(provisioned and deprovisioned packages).")
    parser.add_argument("--state-repository", type=Path, default=None,
                        help="ProgramData\\Microsoft\\Windows\\AppRepository\\StateRepository-Machine.srd (its -wal/-shm beside it)")
    parser.add_argument("--software-hive", type=Path, default=None, help="SOFTWARE (AppxAllUserStore, ProfileList)")
    parser.add_argument("-o", "--output", type=Path, default=None)
    parser.add_argument("--comp-name", default=None)
    args = parser.parse_args()
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s: %(message)s", stream=sys.stderr)
    records, stats = run(args.state_repository, args.software_hive, args.comp_name)
    out = open(args.output, "w") if args.output else sys.stdout
    try:
        for rec in records:
            out.write(json.dumps(rec, default=str) + "\n")
    finally:
        if args.output:
            out.close()
    name, where = Path(sys.argv[0]).name, args.output or "stdout"
    if not records:
        print(f"{name}: nothing found -> {where}", file=sys.stderr)
    else:
        print(f"{name}: {len(records)} records ({stats['packages']} packages, {stats['installs']} installs for "
              f"{stats['users']} user(s), {stats['provisioned']} provisioned, {stats['store_installed_by_user']} Store apps "
              f"installed by a user, {stats['sideloaded']} sideloaded) -> {where}", file=sys.stderr)


if __name__ == "__main__":
    main()

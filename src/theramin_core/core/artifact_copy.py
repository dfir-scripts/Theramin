r"""th_artifact_copy.py: a Windows volume's source artifacts zipped into the case, laid out as on the volume, with a
manifest -- so the case server's Case files page can hand them out and another tool can reopen them. Nothing is
unpacked on disk: the files go straight from the volume into the zip.

    th_artifact_copy.py --volume-root <C> -o <case>/<HOST>/Artifact [--comp-name HOST] [--max-file-mb 2048]
    th_artifact_copy.py --volume-root <C> -o <case>/<HOST>/Artifact --no-registry   (the hives go to registry_<HOST>.zip)
    th_artifact_copy.py --pack-registry <case>/<HOST>/Artifact [--volume-root <C>]  (after the last registry parser)

writes <out>/files_<HOST>.zip, <out>/credentials_<HOST>.zip (credential material, kept apart so the case server can
refuse it: jsonl_browse.is_secret) and <out>/files_<HOST>-manifest.jsonl, one line per file found: zip, path
(in the zip), source (the volume path, Windows style), category, size, mtime (UTC), sha256 (of the file itself), or
skipped/error. The manifest is also the last member of each zip. Deflate, zip64; each member keeps the file's
modification time (zip's 2-second, zone-less resolution; the manifest has the exact one in UTC).

--pack-registry zips theramin's replayed hives (Artifact/Registry, which the registry parsers read during the run)
under Replayed/ and, given --volume-root, the volume's own registry files (every hive as it was on the disk, with its
.LOG/.LOG1/.LOG2 files and transaction files: the REGISTRY patterns) under Original/, laid out as on the volume, into
registry_<HOST>.zip and registry_credentials_<HOST>.zip (SAM, SECURITY), with registry_<HOST>-manifest.jsonl; reads both zips back (every
member's CRC, and the count), and only then deletes Artifact/Registry. With the originals there, collect() leaves
them out of files_<HOST>.zip (--no-registry): one copy of each file, and one zip holding the whole registry.

What is zipped (ARTIFACTS): $MFT (never skipped for size: it was always kept), the original registry hives with their transaction logs (unless
--no-registry: registry_<HOST>.zip holds them then), RegBack, Amcache; every event log (winevt/Logs/*.evtx: they compress well); Prefetch, RecentFileCache, PCA,
scheduled tasks, drivers/etc, setupapi logs, IIS applicationHost.config, the Group Policy caches, SRUM, BITS,
EventTranscript, User Access Logging, the Windows Search index (top-level files), AD CS's CertLog, $LogFile, users'
Recent folder (LNK and jump lists), the WMI repository (OBJECTS.DATA, INDEX.BTR, MAPPING*.MAP), Recycle Bin $I files (not $R: the deleted files themselves), browser history
databases, the AppX StateRepository, WebCache, ActivitiesCache, PowerShell console history, the RDP bitmap cache (Terminal Server Client\Cache);
SYSVOL's domain folder, the DNS server folder, .ssh, the Chromium profile files Hindsight reads (cookies, web data,
preferences, bookmarks, extension manifests), Firefox's form history, cookies and extensions, .lnk files on users' Desktop,
Downloads and Documents, the Start Menus, Quick Launch and Office's Recent, Startup folders, the service profiles' hives, Defender's logs and detection history, AnyDesk and TeamViewer
logs, the firewall log, WER reports (.wer), the notifications database. Into credentials_<HOST>.zip besides SAM and SECURITY:
ssh private keys, Chromium's Local State and Login Data, Firefox's logins and key databases, NTDS, DPAPI master keys and
credential files. Never $UsnJrnl ($J is often gigabytes), pagefile, hiberfil, swapfile, memory dumps, Defender's
Quarantine or WER's dumps.

Paths are matched case-insensitively (collections spell AppData, Appdata, PSReadline...), links are never followed,
a file over --max-file-mb is skipped and recorded. A re-run writes new zips beside the old ones and renames them into
place."""
from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import os
import shutil
import zipfile
import sys
import time
from pathlib import Path
from typing import Iterator, Optional

# Each zip is named after its host, so one copied out of the case still says whose it is:
# files_<HOST>.zip, credentials_<HOST>.zip, registry_<HOST>.zip, registry_credentials_<HOST>.zip, and the manifests
# files_<HOST>-manifest.jsonl, registry_<HOST>-manifest.jsonl. Hosts processed before 2026-11-22 have the old names
# (OLD_NAMES), which a new run's zips replace.
OLD_NAMES = {"files": ("Files.zip", "Credentials.zip", "Files-manifest.jsonl"),
             "registry": ("Registry.zip", "Registry-Credentials.zip", "Registry-manifest.jsonl")}


def zip_name(kind: str, host: str) -> str:
    """kind: files, credentials, registry or registry_credentials."""
    return f"{kind}_{host}.zip"


def manifest_name(kind: str, host: str) -> str:
    """kind: files or registry."""
    return f"{kind}_{host}-manifest.jsonl"


_KINDS = ("registry_credentials", "credentials", "registry", "files")   # the longest prefix first
_OLD_KINDS = {"files.zip": "files", "credentials.zip": "credentials", "registry.zip": "registry",
              "registry-credentials.zip": "registry_credentials"}


def zip_kind(name: str) -> Optional[str]:
    """files, credentials, registry or registry_credentials for one of these zips' names (new or old), else None."""
    low = name.lower()
    if low in _OLD_KINDS:
        return _OLD_KINDS[low]
    if low.endswith(".zip"):
        for kind in _KINDS:
            if low.startswith(kind + "_") and len(low) > len(kind) + 5:
                return kind
    return None


def zip_manifest(name: str) -> Optional[str]:
    """The manifest beside a zip of these names (both zips of a kind share it), else None."""
    kind = zip_kind(name)
    if kind is None:
        return None
    base = "registry" if kind.startswith("registry") else "files"
    if name.lower() in _OLD_KINDS:
        return OLD_NAMES[base][2]
    return manifest_name(base, name[len(kind) + 1:-4])


def _host(folder: Path, host: Optional[str]) -> str:
    """The host's name: given, else its folder's (<case>/<HOST>/Artifact)."""
    return host or folder.resolve().parent.name


def _drop_old(out: Path, kind: str) -> None:
    """The old-named zips and manifest of `kind`, once the new ones are written."""
    for name in OLD_NAMES[kind]:
        try:
            (out / name).unlink()
        except FileNotFoundError:
            pass


# The hives credentials come straight out of (the case server's jsonl_browse.SECRET_NAMES, without secretsdump's file)
_CREDENTIAL_NAMES = ("sam", "sam.log*", "security", "security.log*")
# Kept whatever their size: $MFT (theramin always kept it; a server's is often over 2 GB) and everything in a domain
# controller's NTDS folder (a large domain's ntds.dit is gigabytes, and the database is no use without its logs)
NO_SIZE_LIMIT = {"$mft"}
NO_SIZE_LIMIT_FOLDERS = ("windows/ntds/",)


def _no_size_limit(member: str) -> bool:
    low = member.lower()
    return os.path.basename(low) in NO_SIZE_LIMIT or low.startswith(NO_SIZE_LIMIT_FOLDERS)
REGISTRY_DIR = "Registry"
REPLAYED, ORIGINAL = "Replayed/", "Original/"  # registry_<HOST>.zip's two folders
CHUNK = 4 * 2**20
DEFAULT_MAX_MB = 2048

_HIVES = ("SYSTEM", "SOFTWARE", "SAM", "SECURITY", "DEFAULT")
_CHROMIUM = ("Google/Chrome", "Microsoft/Edge", "BraveSoftware/Brave-Browser")
# A Chromium profile's files besides History that Hindsight reads (not its caches)
_CHROMIUM_FILES = ("Cookies*", "Network/Cookies*", "Web Data*", "Preferences", "Secure Preferences", "Bookmarks*",
                   "Shortcuts*", "Top Sites*", "Favicons*", "Network Action Predictor*")
_FIREFOX_FILES = ("formhistory.sqlite*", "cookies.sqlite*", "extensions.json", "downloads.json")

# (category, pattern relative to the volume root): "/"-separated, each part a case-insensitive glob; "**" as the last
# part is every file below, elsewhere any number of folders (none included). A pattern's last part matches files only.
# The first pattern to match a file names its category; category "credentials" goes to credentials_<HOST>.zip, so a
# narrower pattern for what isn't secret (.ssh's public keys) comes before the folder's catch-all.
ARTIFACTS: tuple[tuple[str, str], ...] = (
    ("file_system", "$MFT"),
    # The registry (REGISTRY below): every file in config (each hive -- SYSTEM, SOFTWARE, SAM, SECURITY, DEFAULT,
    # COMPONENTS, DRIVERS, ELAM, BBI... -- with its .LOG/.LOG1/.LOG2, .blf and .regtrans-ms files), its TxR and
    # RegBack folders, Amcache, the users' NTUSER.DAT and UsrClass.dat with theirs
    ("registry", "Windows/System32/config/*"),
    ("registry", "Windows/System32/config/TxR/*"),
    ("registry", "Windows/System32/config/RegBack/*"),
    ("registry", "Windows/AppCompat/Programs/Amcache.hve*"),
    ("registry", "Users/*/NTUSER.DAT*"),
    ("registry", "Users/*/AppData/Local/Microsoft/Windows/UsrClass.dat*"),
    ("event_logs", "Windows/System32/winevt/Logs/*.evtx"),
    ("prefetch", "Windows/Prefetch/*.pf"),
    ("execution", "Windows/AppCompat/Programs/RecentFileCache.bcf"),
    ("execution", "Windows/AppCompat/pca/*"),
    ("scheduled_tasks", "Windows/System32/Tasks/**"),
    ("scheduled_tasks", "Windows/Tasks/*"),
    ("config", "Windows/System32/drivers/etc/*"),
    ("config", "Windows/INF/setupapi*.log"),
    ("config", "Windows/System32/inetsrv/config/applicationHost.config"),
    ("group_policy", "ProgramData/Microsoft/Group Policy/History/**"),
    ("group_policy", "Windows/System32/GroupPolicy/**"),
    ("databases", "Windows/System32/sru/*"),
    ("databases", "ProgramData/Microsoft/Network/Downloader/*"),
    ("databases", "ProgramData/Microsoft/Diagnosis/EventTranscript/*"),
    ("databases", "Windows/System32/LogFiles/Sum/*"),
    ("databases", "ProgramData/Microsoft/Search/Data/Applications/Windows/*"),
    ("databases", "Windows/System32/CertLog/*"),
    ("databases", "ProgramData/Microsoft/Windows/AppRepository/StateRepository-*.srd*"),   # Store and AppX packages
    ("databases", "Windows/System32/wbem/Repository/*"),
    ("file_system", "$LogFile"),
    ("user_files", "Users/*/AppData/Roaming/Microsoft/Windows/Recent/**"),
    ("user_files", "$Recycle.Bin/*/$I*"),
    # ConnectedDevicesPlatform/L.<user>/ActivitiesCache.db, and directly in ConnectedDevicesPlatform (older builds:
    # Server 2016/2019 profiles on TESTDC03 and the TESTLAB DC)
    ("user_files", "Users/*/AppData/Local/ConnectedDevicesPlatform/**/ActivitiesCache.db*"),
    ("user_files", "Users/*/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/*"),
    # RDP bitmap cache (bcache*.bmc, Cache????.bin): tiles of the remote screens this profile connected to
    ("rdp_cache", "Users/*/AppData/Local/Microsoft/Terminal Server Client/Cache/*"),
    ("browser", "Users/*/AppData/Local/Microsoft/Windows/WebCache/*"),
    *((("browser", f"Users/*/AppData/Local/{b}/User Data/*/History*") for b in _CHROMIUM)),
    ("browser", "Users/*/AppData/Roaming/Mozilla/Firefox/Profiles/*/places.sqlite*"),
    # 2026-11-05: what theramin's parsers read that wasn't kept, and other triage sources
    ("group_policy", "Windows/SYSVOL/domain/**"),  # group_policy's DC source (the sysvol\<domain> junction isn't followed)
    ("config", "Windows/System32/dns/*"),  # dns_server: the default debug log, zone files (a moved LogFilePath isn't)
    ("ssh", "Users/*/.ssh/*.pub"),
    ("ssh", "Users/*/.ssh/known_hosts*"),
    ("ssh", "Users/*/.ssh/authorized_keys*"),
    ("ssh", "Users/*/.ssh/config"),
    ("credentials", "Users/*/.ssh/*"),  # the rest: private keys
    *((("credentials", f"Users/*/AppData/Local/{b}/User Data/Local State") for b in _CHROMIUM)),  # the cookie/password key
    *((("credentials", f"Users/*/AppData/Local/{b}/User Data/*/Login Data*") for b in _CHROMIUM)),
    *((("browser", f"Users/*/AppData/Local/{b}/User Data/*/{n}") for b in _CHROMIUM for n in _CHROMIUM_FILES)),
    *((("browser", f"Users/*/AppData/Local/{b}/User Data/*/Extensions/*/*/manifest.json") for b in _CHROMIUM)),
    *((("credentials", f"Users/*/AppData/Roaming/Mozilla/Firefox/Profiles/*/{n}") for n in ("logins.json", "key3.db", "key4.db"))),
    *((("browser", f"Users/*/AppData/Roaming/Mozilla/Firefox/Profiles/*/{n}") for n in _FIREFOX_FILES)),
    ("startup", "Users/*/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/*"),
    ("startup", "ProgramData/Microsoft/Windows/Start Menu/Programs/StartUp/*"),
    # .lnk files where shortcuts live (Recent/** is above). Not every folder of Users and ProgramData: walking whole
    # profiles took minutes on a share (DESKTOP-TEST001's CyLR collection, 970 s in all)
    *((("lnk", f"Users/*/{d}/*.lnk") for d in ("Desktop", "Downloads", "Documents"))),
    ("lnk", "Users/*/AppData/Roaming/Microsoft/Windows/Start Menu/**/*.lnk"),
    ("lnk", "Users/*/AppData/Roaming/Microsoft/Internet Explorer/Quick Launch/**/*.lnk"),
    ("lnk", "Users/*/AppData/Roaming/Microsoft/Office/Recent/*.lnk"),
    ("lnk", "ProgramData/Microsoft/Windows/Start Menu/**/*.lnk"),
    ("registry", "Windows/ServiceProfiles/*/NTUSER.DAT*"),
    ("registry", "Windows/System32/config/systemprofile/NTUSER.DAT*"),
    # Defender's logs and detection history (not Quarantine: that holds the files themselves)
    ("defender", "ProgramData/Microsoft/Windows Defender/Support/*.log"),
    ("defender", "ProgramData/Microsoft/Windows Defender/Scans/History/Service/DetectionHistory/**"),
    ("remote_access", "ProgramData/AnyDesk/*.trace"),
    ("remote_access", "ProgramData/AnyDesk/connection_trace.txt"),
    ("remote_access", "Users/*/AppData/Roaming/AnyDesk/*.trace"),
    ("remote_access", "Users/*/AppData/Roaming/AnyDesk/connection_trace.txt"),
    ("remote_access", "Program Files*/TeamViewer/*.log"),
    ("remote_access", "Program Files*/TeamViewer/Connections*.txt"),
    ("remote_access", "Users/*/AppData/Roaming/TeamViewer/*.log"),
    ("remote_access", "Users/*/AppData/Roaming/TeamViewer/Connections*.txt"),
    ("config", "Windows/System32/LogFiles/Firewall/pfirewall.log*"),
    ("wer", "ProgramData/Microsoft/Windows/WER/**/*.wer"),  # crash reports' text, not their dumps
    ("wer", "Users/*/AppData/Local/Microsoft/Windows/WER/**/*.wer"),
    ("user_files", "Users/*/AppData/Local/Microsoft/Windows/Notifications/wpndatabase.db*"),
    # credentials_<HOST>.zip: the domain database, DPAPI master keys and credential files
    ("credentials", "Windows/NTDS/**"),    # every file in it, any folder below too
    ("credentials", "Windows/System32/Microsoft/Protect/**"),
    ("credentials", "Users/*/AppData/Roaming/Microsoft/Protect/**"),
    ("credentials", "Users/*/AppData/Roaming/Microsoft/Credentials/*"),
    ("credentials", "Users/*/AppData/Local/Microsoft/Credentials/*"),
)
# The registry's files, which pack_registry puts in registry_<HOST>.zip beside the replayed copies
REGISTRY: tuple[tuple[str, str], ...] = tuple(a for a in ARTIFACTS if a[0] == "registry")


def _entries(folder: str) -> list[os.DirEntry]:
    try:
        with os.scandir(folder) as it:
            return sorted(it, key=lambda e: e.name.lower())
    except OSError:
        return []


def _is_dir(e: os.DirEntry) -> bool:
    try:
        return e.is_dir(follow_symlinks=False)
    except OSError:
        return False


def _is_file(e: os.DirEntry) -> bool:
    try:
        return e.is_file(follow_symlinks=False)
    except OSError:
        return False


def _walk_files(folder: str) -> Iterator[str]:
    for e in _entries(folder):
        if _is_dir(e):
            yield from _walk_files(e.path)
        elif _is_file(e):
            yield e.path


def find(root: Path, pattern: str) -> Iterator[str]:
    """The files under root matching pattern (see ARTIFACTS), case-insensitively, links not followed."""
    parts = pattern.split("/")

    def step(folder: str, i: int) -> Iterator[str]:
        part = parts[i]
        if part == "**":
            if i == len(parts) - 1:
                yield from _walk_files(folder)
                return
            yield from step(folder, i + 1)  # no folder
            for e in _entries(folder):
                if _is_dir(e):
                    yield from step(e.path, i)
            return
        last = i == len(parts) - 1
        want = part.lower()
        for e in _entries(folder):
            if not fnmatch.fnmatchcase(e.name.lower(), want):
                continue
            if last:
                if _is_file(e):
                    yield e.path
            elif _is_dir(e):
                yield from step(e.path, i + 1)

    yield from step(str(root), 0)


def is_credential(path: str) -> bool:
    name = os.path.basename(path).lower()
    return any(fnmatch.fnmatchcase(name, pat) for pat in _CREDENTIAL_NAMES)


def _add(zf: zipfile.ZipFile, src: str, member: str, mtime: float) -> str:
    """src into zf as member, returning its SHA-256."""
    t = time.localtime(max(mtime, 315532800))[:6]  # zip times start in 1980
    info = zipfile.ZipInfo(member, date_time=t)
    info.compress_type = zipfile.ZIP_DEFLATED
    info.external_attr = 0o644 << 16
    h = hashlib.sha256()
    with open(src, "rb") as fi, zf.open(info, "w", force_zip64=True) as fo:
        while True:
            b = fi.read(CHUNK)
            if not b:
                break
            h.update(b)
            fo.write(b)
    return h.hexdigest()


def printable(name: str) -> str:
    """A path as zip member names and the UTF-8 manifest can hold it. A file name that isn't valid UTF-8 (on Linux:
    bytes the volume's driver couldn't convert, e.g. an NTFS name with an unpaired UTF-16 surrogate) reaches Python as
    surrogate escapes, which zipfile and UTF-8 refuse: each such byte becomes %XX. The file is still read by its real
    name; the manifest says the name was changed."""
    if not any("\udc80" <= c <= "\udcff" for c in name):
        return name
    return "".join(f"%{ord(c) - 0xDC00:02X}" if "\udc80" <= c <= "\udcff" else c for c in name)


def _utc(t: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))


def _write_zips(items, out: Path, names: dict, manifest: str, max_bytes: int, progress=None) -> dict:
    """items: (category, file, member, source). Each file into out/names["files"] or, a credential hive,
    out/names["credentials"], hashed as it goes; the manifest beside them and as each zip's last member. New zips are
    written beside the old ones and renamed into place."""
    out.mkdir(parents=True, exist_ok=True)
    new = {k: out / (n + ".new") for k, n in names.items()}
    stats: dict = {"files": 0, "bytes": 0, "zipped_bytes": 0, "skipped": 0, "errors": 0, "by_category": {}}
    records: list[dict] = []
    t0 = time.time()
    zips = {k: zipfile.ZipFile(p, "w", zipfile.ZIP_DEFLATED, allowZip64=True, compresslevel=6) for k, p in new.items()}
    try:
        for category, src, member, source in items:
            which = "credentials" if category == "credentials" or is_credential(src) else "files"
            shown = printable(member)
            rec: dict = {"zip": names[which], "path": shown, "source": printable(source), "category": category}
            if shown != member:
                rec["name_note"] = "the file name isn't valid UTF-8: each byte it couldn't be read as is shown as %XX"
            member = shown
            try:
                st = os.stat(src)
                rec.update(size=st.st_size, mtime=_utc(st.st_mtime))
                if st.st_size > max_bytes and not _no_size_limit(member):
                    rec["skipped"] = f"over {max_bytes // 2**20} MB"
                    stats["skipped"] += 1
                else:
                    rec["sha256"] = _add(zips[which], src, member, st.st_mtime)
                    stats["files"] += 1
                    stats["bytes"] += st.st_size
                    c = stats["by_category"].setdefault(category, {"files": 0, "bytes": 0})
                    c["files"] += 1
                    c["bytes"] += st.st_size
            except OSError as exc:
                rec["error"] = f"{type(exc).__name__}: {exc.strerror or exc}"
                stats["errors"] += 1
            records.append(rec)
            if progress:
                progress(stats)
        text = "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in records)
        for zf in zips.values():
            zf.writestr(zipfile.ZipInfo(manifest, date_time=time.localtime()[:6]), text, zipfile.ZIP_DEFLATED)
    finally:
        for zf in zips.values():
            zf.close()
    for k, n in names.items():
        os.replace(new[k], out / n)
    (out / (manifest + ".new")).write_text(text, encoding="utf-8")
    os.replace(out / (manifest + ".new"), out / manifest)
    stats["records"] = records
    stats["zipped_bytes"] = sum((out / n).stat().st_size for n in names.values())
    stats["seconds"] = round(time.time() - t0, 1)
    return stats


def _volume_items(root: Path, artifacts, prefix: str = "") -> Iterator[tuple[str, str, str, str]]:
    """(category, file, member, source) for each file under root the patterns match, each file once."""
    seen: set[str] = set()
    for category, pattern in artifacts:
        for src in find(root, pattern):
            if src not in seen:
                seen.add(src)
                rel = Path(src).relative_to(root)
                yield category, src, prefix + rel.as_posix(), "\\" + "\\".join(rel.parts)


def collect(root: Path, out: Path, max_bytes: int = DEFAULT_MAX_MB * 2**20, progress=None,
            registry: bool = True, host: Optional[str] = None) -> dict:
    """Zip every artifact under root into out/files_<HOST>.zip and out/credentials_<HOST>.zip (see the module
    docstring); registry=False leaves the registry's files to pack_registry (registry_<HOST>.zip)."""
    root = root.resolve()
    host = _host(out, host)

    def items():
        for category, src, member, source in _volume_items(root, ARTIFACTS):
            if registry or category != "registry":
                yield category, src, member, source

    names = {"files": zip_name("files", host), "credentials": zip_name("credentials", host)}
    stats = _write_zips(items(), out, names, manifest_name("files", host), max_bytes, progress)
    _drop_old(out, "files")
    return {**stats, "zips": names, "manifest": manifest_name("files", host)}


def _verify(path: Path, want: set[str], manifest: str) -> Optional[str]:
    """None when every member of the zip reads back (CRC) and its files are `want`, else what is wrong."""
    try:
        with zipfile.ZipFile(path) as zf:
            bad = zf.testzip()
            if bad is not None:
                return f"{path.name}: {bad} doesn't read back"
            have = {i.filename for i in zf.infolist()} - {manifest}
    except (OSError, zipfile.BadZipFile) as exc:
        return f"{path.name}: {exc}"
    return None if have == want else f"{path.name}: {len(have)} files, expected {len(want)}"


def pack_registry(artifact_dir: Path, volume_root: Optional[Path] = None, host: Optional[str] = None) -> dict:
    """Artifact/Registry (theramin's replayed hives, under Replayed/) and the volume's own registry files (under
    Original/, given volume_root) into registry_<HOST>.zip and registry_credentials_<HOST>.zip, read back, then the
    folder deleted. {"packed": False, "reason"} when there is none or a check failed (the folder is then kept)."""
    reg = artifact_dir / REGISTRY_DIR
    if not reg.is_dir() or reg.is_symlink():
        return {"packed": False, "reason": f"no {reg}"}
    files = sorted(_walk_files(str(reg)), key=str.lower)
    items = [("registry_replayed", f, REPLAYED + Path(f).relative_to(reg).as_posix(),
              f"Artifact\\Registry\\" + "\\".join(Path(f).relative_to(reg).parts)) for f in files]
    if volume_root is not None:
        items += list(_volume_items(volume_root.resolve(), REGISTRY, ORIGINAL))
    host = _host(artifact_dir, host)
    names = {"files": zip_name("registry", host), "credentials": zip_name("registry_credentials", host)}
    manifest = manifest_name("registry", host)
    stats = {**_write_zips(items, artifact_dir, names, manifest, max_bytes=2**62), "zips": names, "manifest": manifest}
    if stats["errors"]:
        return {**stats, "packed": False, "reason": f"{stats['errors']} file(s) couldn't be read: {reg} kept"}
    for which, name in names.items():
        want = {r["path"] for r in stats["records"] if r["zip"] == name}
        problem = _verify(artifact_dir / name, want, manifest)
        if problem:
            return {**stats, "packed": False, "reason": f"{problem}: {reg} kept"}
    shutil.rmtree(reg)
    _drop_old(artifact_dir, "registry")
    return {**stats, "packed": True}


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Zip a Windows volume's source artifacts (hives with logs, every event "
                                            "logs, Prefetch, tasks, SRUM, browser history, ...), laid out like the "
                                            "volume, with a SHA-256 manifest. Never $UsnJrnl.")
    p.add_argument("--volume-root", type=Path, help="The volume's root (a mounted image, or a KAPE/CyLR C folder)")
    p.add_argument("-o", "--output", type=Path, help="The folder for files_<HOST>.zip, credentials_<HOST>.zip and "
                   "files_<HOST>-manifest.jsonl (theramin: <host>/Artifact)")
    p.add_argument("--pack-registry", type=Path, metavar="ARTIFACT_DIR",
                   help="Instead: zip ARTIFACT_DIR/Registry (the replayed hives) and, with --volume-root, the "
                        "volume's own hives and logs into registry_<HOST>.zip and registry_credentials_<HOST>.zip, check them, "
                        "delete the folder")
    p.add_argument("--no-registry", action="store_true",
                   help="Leave the registry's files out of files_<HOST>.zip (--pack-registry puts them in registry_<HOST>.zip)")
    p.add_argument("--comp-name", default="", help="The host's name, for the messages")
    p.add_argument("--max-file-mb", type=int, default=DEFAULT_MAX_MB,
                   help=f"Skip (and record) a file larger than this; default {DEFAULT_MAX_MB}")
    a = p.parse_args(argv)
    if a.pack_registry:
        s = pack_registry(a.pack_registry, a.volume_root, a.comp_name or None)
        if not s.get("files") and not s["packed"]:
            print(f"{a.comp_name + ': ' if a.comp_name else ''}nothing to pack ({s['reason']})", file=sys.stderr)
            return 0
        replayed = sum(1 for r in s["records"] if r["category"] == "registry_replayed")
        original = sum(1 for r in s["records"] if r["category"] == "registry" and "sha256" in r)
        # "N registry files, X MB -> ..., Y MB zipped": theramin's step line reads this shape
        print(f"{a.comp_name + ': ' if a.comp_name else ''}{replayed + original:,} registry files, "
              f"{s['bytes'] / 2**20:,.1f} MB -> {a.pack_registry / s['zips']['files']} and {s['zips']['credentials']}, "
              f"{s['zipped_bytes'] / 2**20:,.1f} MB zipped ({replayed:,} replayed hives, {original:,} files as on the disk)"
              + (f"; {a.pack_registry / REGISTRY_DIR} deleted" if s["packed"] else f"; NOT deleted: {s['reason']}"),
              file=sys.stderr)
        return 0 if s["packed"] else 1
    if not a.volume_root or not a.output:
        p.error("--volume-root and -o are needed (or --pack-registry)")
    if not a.volume_root.is_dir():
        print(f"Not a folder: {a.volume_root}", file=sys.stderr)
        return 1
    last = [time.time()]

    def progress(s):
        if time.time() - last[0] >= 15:
            last[0] = time.time()
            print(f"  {s['files']:,} files, {s['bytes'] / 2**20:,.0f} MB zipped", file=sys.stderr, flush=True)

    s = collect(a.volume_root, a.output, a.max_file_mb * 2**20, progress, registry=not a.no_registry,
                host=a.comp_name or None)
    for cat, c in s["by_category"].items():
        print(f"  {cat:16} {c['files']:6,} files {c['bytes'] / 2**20:9,.1f} MB", file=sys.stderr)
    print(f"{a.comp_name + ': ' if a.comp_name else ''}{s['files']:,} files, {s['bytes'] / 2**20:,.1f} MB -> "
          f"{a.output / s['zips']['files']} and {s['zips']['credentials']}, {s['zipped_bytes'] / 2**20:,.1f} MB zipped "
          f"({s['skipped']} skipped, {s['errors']} errors, {s['seconds']} s); manifest {a.output / s['manifest']}",
          file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())

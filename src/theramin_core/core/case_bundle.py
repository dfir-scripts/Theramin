#!/usr/bin/env python3
"""A case as one file, to move it to another server, archive it off the box, or restore it (theramin case export,
case import, case verify).

    th_case_bundle.py export CASE_DIR --to DIR [--state STATE_DIR] [--theramin VERSION]
    th_case_bundle.py export CASE_DIR --host HOST --to DIR [--theramin VERSION]     one host folder of the case
    th_case_bundle.py verify BUNDLE
    th_case_bundle.py info BUNDLE                       the bundle's header (name, versions, totals) as JSON
    th_case_bundle.py import BUNDLE --dest CASE_DIR [--state-dest STATE_DIR]
    th_case_bundle.py import HOST_BUNDLE --into CASE_DIR                    adds the host to a case (new or not)

A host bundle (2026-11-19; "kind": "host", format version 2, <case>-<host>-<UTC time>.theramin-case.tar.zst) holds
only case/<HOST>/...: the host folder, no case_info.json, summary or server state (those are the case's). Imported
into a case as <case>/<HOST>, which must not be there yet (under any spelling); the folder keeps its name, because
its DuckDB file and Normalized/ names carry it. Post-processing that host in the case then loads it and rebuilds
the case's summary.

The bundle, <name>-<UTC time>.theramin-case.tar.zst: a PAX tar, zstd-compressed, of
- bundle.json first: the format, the case's name and folder, when and where it was exported, the versions it was
  processed and exported with (theramin, theramin-core, the LOLBAS catalogue), its case_info.json, file and byte
  counts -- what `info` and theramin's name check read without reading the rest;
- case/...: every file of the case folder (the parsers' JSONL, Normalized/, the DuckDB files and the summary's kept
  parts beside them, the Artifact zips and their manifests, case_info.json, the case summary), times kept to the
  nanosecond, so post-processing on the other side reuses Normalized/ and the DuckDB files instead of rebuilding them;
- state/...: the case server's state for the case (IOC list, Ask log, LLM permission, saved reports), which lives
  outside the case folder on purpose (the server never writes into case folders);
- manifest.json last: every file's path, size, mtime and SHA-256, hashed while it was read into the bundle (one
  read of each file).
Beside it: <bundle>.manifest.json (the same manifest, readable without the bundle) and <bundle>.sha256 (the bundle's
own SHA-256, `sha256sum -c` format).

Left out: what theramin makes again where the case lands (ClickHouse rows: reloaded by post-processing; the case
registry's line; memory job folders), lock and marker files, and half-written files (*.new, *.partial). A symlink,
device or socket in the case folder is listed under "skipped" and not followed.

Export holds the case's post-processing lock (case_lock.CaseLock) so no post-processing run changes the case while
it is read, and refuses a case with a host whose parsers are running (its .theramin-processing marker).

Import reads the bundle once: every file is written into a temporary folder beside the destination (same
filesystem) while its SHA-256 is computed, and only when every file matches the manifest, none is missing and none
is extra, is the folder renamed into place. Member names must be case/..., state/..., bundle.json or manifest.json,
with no absolute path or "..", regular files and folders only. Nothing is written at the destination on any
failure.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import socket
import sys
import tarfile
import tempfile
import time
from pathlib import Path, PurePosixPath
from typing import Optional

FORMAT = "theramin-case-bundle"
VERSION = 2                                 # 2: host bundles; a case bundle is still written as 1
HOST_VERSION = 2
SUFFIX = ".theramin-case.tar.zst"
CHUNK = 4 * 1024 * 1024
LEVEL = 3                                   # zstd: the JSONL and zips are compressed already; DuckDB files gain most
SKIP_NAMES = {".theramin-postprocess.lock", ".theramin-processing", ".theramin_write_test"}
SKIP_SUFFIXES = (".new", ".partial")


class BundleError(Exception):
    pass


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(CHUNK), b""):
            h.update(b)
    return h.hexdigest()


def walk(root: Path) -> tuple[list[Path], list[dict], list[Path]]:
    """(files to bundle, relative to root, sorted; skipped entries with why; empty folders). Links aren't
    followed."""
    files, skipped, empty = [], [], []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        d = Path(dirpath)
        if not dirnames and not filenames and d != root:
            empty.append(d.relative_to(root))
        for name in list(dirnames):
            if (d / name).is_symlink():
                skipped.append({"path": str((d / name).relative_to(root)), "why": "a link to a folder"})
                dirnames.remove(name)
        dirnames.sort()
        for name in sorted(filenames):
            p = d / name
            rel = p.relative_to(root)
            if name in SKIP_NAMES or name.endswith(SKIP_SUFFIXES):
                continue
            if p.is_symlink() or not p.is_file():
                skipped.append({"path": str(rel), "why": "a link" if p.is_symlink() else "not a regular file"})
                continue
            files.append(rel)
    return files, skipped, sorted(empty)


class _HashingReader:
    """A file read into the tar, hashed on the way."""

    def __init__(self, f):
        self.f, self.h, self.n = f, hashlib.sha256(), 0

    def read(self, size=-1):
        b = self.f.read(size)
        self.h.update(b)
        self.n += len(b)
        return b


class _HashingWriter:
    """The compressed bundle written to disk, hashed on the way (its .sha256)."""

    def __init__(self, f):
        self.f, self.h = f, hashlib.sha256()

    def write(self, b):
        self.h.update(b)
        return self.f.write(b)

    def flush(self):
        self.f.flush()


class _HashingSource:
    """The bundle read from disk, hashed on the way (checked against its .sha256 when there is one)."""

    def __init__(self, f):
        self.f, self.h = f, hashlib.sha256()

    def read(self, size=-1):
        b = self.f.read(size)
        self.h.update(b)
        return b

    def readinto(self, buf):
        n = self.f.readinto(buf)
        self.h.update(memoryview(buf)[:n])
        return n


def _tool_versions() -> dict:
    out = {}
    try:
        from importlib.metadata import version
        out["theramin_core"] = version("theramin-core")
    except Exception:  # noqa: BLE001
        out["theramin_core"] = None
    try:
        from theramin_core.core import lolbas_catalogue
        src = lolbas_catalogue.source()
        out["lolbas_catalogue"] = {k: src.get(k) for k in ("sha256", "fetched", "entries")} if src else None
    except Exception:  # noqa: BLE001
        out["lolbas_catalogue"] = None
    return out


def _add_json(tar: tarfile.TarFile, name: str, data: dict) -> None:
    raw = (json.dumps(data, indent=1, ensure_ascii=False) + "\n").encode("utf-8")
    info = tarfile.TarInfo(name)
    info.size, info.mtime, info.mode = len(raw), time.time(), 0o644
    import io
    tar.addfile(info, io.BytesIO(raw))


def safe_host(name: str) -> bool:
    """A host folder's name as a bundle may carry it: one path part, no hidden or odd names."""
    return bool(name) and name not in (".", "..") and not name.startswith(".") and "/" not in name \
        and "\\" not in name and "\0" not in name and len(name) <= 255


def is_host_folder(p: Path) -> bool:
    """A case's host folder: one with Normalized/, its DuckDB file or a Triage-Timestamp file."""
    return p.is_dir() and not p.is_symlink() and (
        any((p / x).exists() for x in ("Normalized", f"{p.name}.duckdb")) or any(p.glob("Triage-Timestamp-*")))


def remove_host(case_dir: Path, host: str, by: Optional[str] = None, note=print) -> dict:
    """Deletes one host folder of a case, holding the case lock (no post-processing of the case on any machine
    meanwhile), and adds the removal to <case>/case_transfers.json. Refused for a host whose parsers are running, and
    for the case's only host (delete the case instead). The caller removes its search rows and rebuilds the summary.
    {"case", "host", "files", "bytes", "seconds"}."""
    from theramin_core.core import case_lock
    case_dir = Path(case_dir)
    if not safe_host(host):
        raise BundleError(f"{host!r} isn't a host folder's name")
    dest = case_dir / host
    if not is_host_folder(dest):
        raise BundleError(f"{dest} isn't a host folder (no Normalized/, DuckDB file or Triage-Timestamp)")
    if not any(is_host_folder(p) for p in case_dir.iterdir() if p.name != host):
        raise BundleError(f"{host} is the only host of {case_dir.name}: delete the case instead")
    t0 = time.time()
    with case_lock.CaseLock(case_dir, note=note):
        owner = case_lock.host_in_progress(dest)
        if owner:
            raise BundleError(f"{host} is being processed on {owner.get('machine')} (PID {owner.get('pid')}): "
                              "remove it when that run is done")
        files = size = 0
        for p in dest.rglob("*"):
            if p.is_file() and not p.is_symlink():
                files += 1
                size += p.stat().st_size
        shutil.rmtree(dest)
        log_path = case_dir / "case_transfers.json"
        try:
            log = json.loads(log_path.read_text())
        except (OSError, ValueError):
            log = []
        log.append({"removed_at": _now(), "removed_on": socket.gethostname(), "host": host, "by": by,
                    "files": files, "bytes": size})
        tmp = log_path.with_name(log_path.name + ".new")
        tmp.write_text(json.dumps(log, indent=1))
        os.replace(tmp, log_path)
    return {"case": case_dir.name, "host": host, "files": files, "bytes": size, "seconds": round(time.time() - t0, 1)}


def export(case_dir: Path, out_dir: Path, state_dir: Optional[Path] = None, theramin: Optional[str] = None,
           note=print, host: Optional[str] = None) -> dict:
    """Write the bundle of case_dir (and its server state) into out_dir; with `host`, only that host folder (no
    state, no case files). Returns the manifest with "bundle" (its path) and "bundle_sha256"."""
    import zstandard
    from theramin_core.core import case_info, case_lock
    case_dir = Path(case_dir).resolve()
    if not case_dir.is_dir():
        raise BundleError(f"not a folder: {case_dir}")
    out_dir = Path(out_dir).resolve()
    if out_dir == case_dir or case_dir in out_dir.parents:
        raise BundleError(f"the bundle can't be written inside the case folder ({out_dir})")
    if host is not None:
        if not safe_host(host) or not (case_dir / host).is_dir() or (case_dir / host).is_symlink():
            raise BundleError(f"{case_dir} has no host folder {host!r}")
        if state_dir is not None:
            raise BundleError("a host bundle carries no server state (that is the case's)")
        if not any((case_dir / host / x).exists() for x in ("Normalized", f"{host}.duckdb")) and \
                not list((case_dir / host).glob("Triage-Timestamp-*")):
            raise BundleError(f"{case_dir / host} isn't a host folder (no Normalized/, DuckDB file or Triage-Timestamp)")
    out_dir.mkdir(parents=True, exist_ok=True)
    for h in sorted(p for p in case_dir.iterdir() if p.is_dir() and (host is None or p.name == host)):
        owner = case_lock.host_in_progress(h)
        if owner:
            raise BundleError(f"{h.name} is being processed on {owner.get('machine')} (PID {owner.get('pid')}): "
                              f"export the {'host' if host else 'case'} when it's done")
    name = case_dir.name
    stem = f"{name}-{host}" if host else name
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    bundle = out_dir / f"{stem}-{stamp}{SUFFIX}"
    n = 1
    while bundle.exists() or bundle.with_name(bundle.name + ".partial").exists():   # never over another bundle
        n += 1
        bundle = out_dir / f"{stem}-{stamp}-{n}{SUFFIX}"
    partial = bundle.with_name(bundle.name + ".partial")
    lock = case_lock.CaseLock(case_dir, note=note)
    lock.acquire()
    try:
        if host:
            files, skipped, empty = walk(case_dir / host)
            files = [Path(host) / f for f in files]
            empty = [Path(host) / d for d in empty]
            skipped = [{**s, "path": f"{host}/{s['path']}"} for s in skipped]
        else:
            files, skipped, empty = walk(case_dir)
        dirs = [f"case/{d.as_posix()}" for d in empty]
        state_files: list[Path] = []
        if state_dir is not None and Path(state_dir).is_dir():
            state_files, state_skipped, state_empty = walk(Path(state_dir))
            skipped += [{**s, "path": "state/" + s["path"]} for s in state_skipped]
            dirs += [f"state/{d.as_posix()}" for d in state_empty]
        sizes = [(case_dir / r).stat().st_size for r in files] + [(Path(state_dir) / r).stat().st_size for r in state_files]
        header = {"format": FORMAT, "version": HOST_VERSION if host else 1, "case": name, "folder": str(case_dir),
                  "exported_at": _now(), "exported_from": socket.gethostname(),
                  "versions": {"theramin": theramin, **_tool_versions()},
                  "case_info": case_info.read(case_dir), "files": len(files) + len(state_files),
                  "bytes": sum(sizes), "state": bool(state_files)}
        if host:
            header.update({"kind": "host", "host": host, "case_info": None})
        entries = []
        started, done, last_note = time.time(), 0, time.time()
        with open(partial, "wb") as raw:
            out = _HashingWriter(raw)
            cctx = zstandard.ZstdCompressor(level=LEVEL, threads=-1)
            with cctx.stream_writer(out, closefd=False) as z:
                with tarfile.open(fileobj=z, mode="w|", format=tarfile.PAX_FORMAT) as tar:
                    _add_json(tar, "bundle.json", header)
                    for d in dirs:   # empty folders (a host folder with nothing yet, an empty Reports/)
                        info = tarfile.TarInfo(d)
                        info.type, info.mode, info.mtime = tarfile.DIRTYPE, 0o755, int(time.time())
                        tar.addfile(info)
                    for prefix, root, rels in (("case", case_dir, files), ("state", Path(state_dir) if state_dir else None, state_files)):
                        for rel in rels:
                            p = root / rel
                            st = p.stat()
                            info = tar.gettarinfo(str(p), arcname=f"{prefix}/{rel.as_posix()}")
                            info.uid = info.gid = 0
                            info.uname = info.gname = ""
                            # whole seconds in the tar header (a float there would be written over the PAX one,
                            # rounded); the nanoseconds in the PAX "mtime"
                            info.mtime = st.st_mtime_ns // 10**9
                            info.pax_headers = {"mtime": f"{st.st_mtime_ns // 10**9}.{st.st_mtime_ns % 10**9:09d}"}
                            with open(p, "rb") as f:
                                hr = _HashingReader(f)
                                tar.addfile(info, hr)
                            if hr.n != info.size:
                                raise BundleError(f"{prefix}/{rel} changed while it was read ({info.size} -> {hr.n} bytes)")
                            entries.append({"path": f"{prefix}/{rel.as_posix()}", "size": info.size,
                                            "mtime_ns": st.st_mtime_ns, "sha256": hr.h.hexdigest()})
                            done += info.size
                            if time.time() - last_note >= 15:
                                last_note = time.time()
                                note(f"  {done / 1e9:.1f} of {header['bytes'] / 1e9:.1f} GB read "
                                     f"({time.time() - started:.0f} s)")
                    manifest = {**header, "skipped": skipped, "entries": entries, "empty_folders": dirs}
                    _add_json(tar, "manifest.json", manifest)
        os.replace(partial, bundle)
    except BaseException:
        partial.unlink(missing_ok=True)
        raise
    finally:
        lock.release()
    digest = out.h.hexdigest()
    sidecar = bundle.with_name(bundle.name + ".manifest.json")
    sidecar.write_text(json.dumps(manifest, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    bundle.with_name(bundle.name + ".sha256").write_text(f"{digest}  {bundle.name}\n", encoding="ascii")
    return {**manifest, "bundle": str(bundle), "bundle_sha256": digest, "bundle_bytes": bundle.stat().st_size,
            "seconds": round(time.time() - started, 1)}


def _member_path(name: str) -> PurePosixPath:
    p = PurePosixPath(name)
    if p.is_absolute() or ".." in p.parts or not p.parts:
        raise BundleError(f"unsafe name in the bundle: {name!r}")
    if p.parts[0] not in ("case", "state") and name not in ("bundle.json", "manifest.json"):
        raise BundleError(f"unexpected name in the bundle: {name!r}")
    return p


def _expected_sha256(bundle: Path) -> Optional[str]:
    side = bundle.with_name(bundle.name + ".sha256")
    try:
        return side.read_text(encoding="ascii").split()[0].lower()
    except (OSError, IndexError):
        return None


def info(bundle: Path) -> dict:
    """The bundle's header (bundle.json), read from its start only."""
    import zstandard
    with open(bundle, "rb") as raw:
        with zstandard.ZstdDecompressor().stream_reader(raw) as z:
            with tarfile.open(fileobj=z, mode="r|") as tar:
                first = next(iter(tar), None)
                if first is None or first.name != "bundle.json":
                    raise BundleError(f"{bundle} isn't a theramin case bundle (no bundle.json first)")
                header = json.loads(tar.extractfile(first).read().decode("utf-8"))
    if header.get("format") != FORMAT:
        raise BundleError(f"{bundle} isn't a theramin case bundle ({header.get('format')!r})")
    if header.get("version", 0) > VERSION:
        raise BundleError(f"{bundle} is bundle format {header['version']}; this theramin reads up to {VERSION}: update it")
    return header


def _read(bundle: Path, into: Optional[Path], note=print, only: Optional[str] = None) -> dict:
    """Read the whole bundle: every member checked (name, type), files hashed (and written under `into` when given),
    then compared with manifest.json and the .sha256 beside it. only: every case/state member must be inside this
    folder (a host bundle's case/<HOST>). Returns the manifest; BundleError says what failed."""
    import zstandard
    got: dict[str, tuple[int, str, Optional[int]]] = {}
    got_dirs: set[str] = set()
    manifest = header = None
    expected = _expected_sha256(bundle)
    started, last_note, done = time.time(), time.time(), 0
    with open(bundle, "rb") as raw:
        src = _HashingSource(raw)
        with zstandard.ZstdDecompressor().stream_reader(src, closefd=False) as z:
            with tarfile.open(fileobj=z, mode="r|") as tar:
                for m in tar:
                    p = _member_path(m.name)
                    if only is not None and m.name not in ("bundle.json", "manifest.json") and \
                            (len(p.parts) < 3 or PurePosixPath(*p.parts[:2]) != PurePosixPath(only)):
                        if not (m.isdir() and PurePosixPath(m.name.rstrip("/")) in (PurePosixPath(only), PurePosixPath("case"))):
                            raise BundleError(f"{m.name}: outside the host's folder ({only}) in a host bundle")
                    if m.name in ("bundle.json", "manifest.json"):
                        data = json.loads(tar.extractfile(m).read().decode("utf-8"))
                        if m.name == "bundle.json":
                            header = data
                        else:
                            manifest = data
                        continue
                    if m.isdir():
                        got_dirs.add(m.name.rstrip("/"))
                        if into is not None:
                            into.joinpath(*p.parts).mkdir(parents=True, exist_ok=True)
                        continue
                    if not m.isfile():
                        raise BundleError(f"{m.name}: not a regular file (links and devices aren't accepted)")
                    if m.name in got:
                        raise BundleError(f"{m.name} is in the bundle twice")
                    h = hashlib.sha256()
                    f = tar.extractfile(m)
                    out = None
                    if into is not None:
                        target = into.joinpath(*p.parts)
                        target.parent.mkdir(parents=True, exist_ok=True)
                        out = open(target, "wb")
                    try:
                        for b in iter(lambda: f.read(CHUNK), b""):
                            h.update(b)
                            if out:
                                out.write(b)
                    finally:
                        if out:
                            out.close()
                    mtime_ns = None
                    if "mtime" in m.pax_headers:
                        s, _, frac = m.pax_headers["mtime"].partition(".")
                        mtime_ns = int(s) * 10**9 + int((frac + "000000000")[:9])
                    elif m.mtime:
                        mtime_ns = int(m.mtime * 10**9)
                    if into is not None and mtime_ns is not None:
                        os.utime(into.joinpath(*p.parts), ns=(mtime_ns, mtime_ns))
                    got[m.name] = (m.size, h.hexdigest(), mtime_ns)
                    done += m.size
                    if time.time() - last_note >= 15:
                        last_note = time.time()
                        total = (header or {}).get("bytes") or 0
                        note(f"  {done / 1e9:.1f}{f' of {total / 1e9:.1f}' if total else ''} GB read ({time.time() - started:.0f} s)")
        while src.read(CHUNK):   # whatever follows the zstd frame counts in the bundle's hash too
            pass
    if header is None or manifest is None:
        raise BundleError(f"{bundle}: no {'bundle.json' if header is None else 'manifest.json'} (cut short?)")
    if expected and src.h.hexdigest() != expected:
        raise BundleError(f"{bundle}: SHA-256 {src.h.hexdigest()} isn't the {expected} its .sha256 gives")
    want = {e["path"]: e for e in manifest.get("entries", [])}
    missing = sorted(set(want) - set(got)) + sorted(set(manifest.get("empty_folders", [])) - got_dirs)
    extra = sorted(set(got) - set(want))
    bad = sorted(p for p in set(want) & set(got) if (got[p][0], got[p][1]) != (want[p]["size"], want[p]["sha256"]))
    if missing or extra or bad:
        parts = [f"{len(x)} {what}: {', '.join(x[:5])}{' ...' if len(x) > 5 else ''}"
                 for x, what in ((bad, "different from the manifest"), (missing, "missing"), (extra, "not in the manifest")) if x]
        raise BundleError(f"{bundle}: " + "; ".join(parts))
    manifest["bundle_sha256"] = src.h.hexdigest()
    manifest["sha256_checked"] = bool(expected)
    manifest["seconds"] = round(time.time() - started, 1)
    return manifest


def verify(bundle: Path, note=print) -> dict:
    return _read(Path(bundle), None, note)


def import_bundle(bundle: Path, dest: Path, state_dest: Optional[Path] = None, note=print) -> dict:
    """Unpack the bundle into dest (a case folder that doesn't exist yet) and its state into state_dest (also new;
    None: the state isn't unpacked). Checked whole before anything is put in place."""
    bundle, dest = Path(bundle).resolve(), Path(dest).resolve()
    if dest.exists():
        raise BundleError(f"{dest} exists already: import into a new folder")
    if state_dest is not None and Path(state_dest).exists() and any(Path(state_dest).iterdir()):
        raise BundleError(f"{state_dest} (the case server's state for this name) exists already and isn't empty")
    head = info(bundle)
    if head.get("kind") == "host":
        raise BundleError(f"{bundle} holds one host ({head.get('host')}), not a case: import it into a case "
                          "(theramin case import BUNDLE, or --into CASE_DIR here)")
    dest.parent.mkdir(parents=True, exist_ok=True)
    free = shutil.disk_usage(dest.parent).free
    if head.get("bytes") and free < head["bytes"] * 1.05:
        raise BundleError(f"{dest.parent} has {free / 1e9:.1f} GB free; the case needs {head['bytes'] / 1e9:.1f} GB")
    tmp = Path(tempfile.mkdtemp(prefix=".theramin-import-", dir=dest.parent))
    try:
        manifest = _read(bundle, tmp, note)
        (tmp / "case").mkdir(exist_ok=True)
        os.rename(tmp / "case", dest)
        if state_dest is not None and (tmp / "state").is_dir():
            state_dest = Path(state_dest)
            state_dest.parent.mkdir(parents=True, exist_ok=True)
            if state_dest.exists():
                state_dest.rmdir()
            shutil.move(str(tmp / "state"), str(state_dest))
            manifest["state_dest"] = str(state_dest)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    manifest["dest"] = str(dest)
    return manifest


def import_host(bundle: Path, case_dir: Path, note=print) -> dict:
    """Put a host bundle's folder into case_dir (made when missing) as <case_dir>/<HOST>, checked whole first, in a
    hidden folder inside the case (same filesystem; hidden folders are no host to anything that reads cases)."""
    bundle, case_dir = Path(bundle).resolve(), Path(case_dir).resolve()
    head = info(bundle)
    host = head.get("host")
    if head.get("kind") != "host":
        raise BundleError(f"{bundle} holds a whole case ({head.get('case')}), not one host: import it as a case")
    if not isinstance(host, str) or not safe_host(host):
        raise BundleError(f"{bundle}: unsafe host name {host!r}")
    if case_dir.exists() and not case_dir.is_dir():
        raise BundleError(f"{case_dir} isn't a folder")
    dest = case_dir / host
    if case_dir.is_dir():
        same = [p.name for p in case_dir.iterdir() if p.name.lower() == host.lower()]
        if same:
            raise BundleError(f"{case_dir} has a host folder {same[0]} already: remove it first, or import the host "
                              "into another case")
    case_dir.mkdir(parents=True, exist_ok=True)
    free = shutil.disk_usage(case_dir).free
    if head.get("bytes") and free < head["bytes"] * 1.05:
        raise BundleError(f"{case_dir} has {free / 1e9:.1f} GB free; the host needs {head['bytes'] / 1e9:.1f} GB")
    tmp = Path(tempfile.mkdtemp(prefix=".theramin-import-", dir=case_dir))
    try:
        manifest = _read(bundle, tmp, note, only=f"case/{host}")
        src = tmp / "case" / host
        if not src.is_dir():
            raise BundleError(f"{bundle}: no files of {host} in it")
        os.rename(src, dest)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    manifest["dest"] = str(dest)
    return manifest


def _summary(m: dict) -> str:
    if m.get("kind") == "host":
        v = m.get("versions") or {}
        return (f"host {m.get('host')} of case {m.get('case')}: {m.get('files')} files, {m.get('bytes', 0) / 1e9:.2f} GB; "
                f"exported {m.get('exported_at')} from {m.get('exported_from')} (theramin {v.get('theramin') or '?'}, "
                f"theramin-core {v.get('theramin_core') or '?'})")
    v = m.get("versions") or {}
    return (f"case {m.get('case')}: {m.get('files')} files, {m.get('bytes', 0) / 1e9:.2f} GB"
            f"{', with its server state' if m.get('state') else ''}; exported {m.get('exported_at')} from "
            f"{m.get('exported_from')} (theramin {v.get('theramin') or '?'}, theramin-core {v.get('theramin_core') or '?'})")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="A theramin case as one file: export, verify, import; and removing one "
                                             "host (theramin case export|import|verify|remove-host wraps these).")
    sub = ap.add_subparsers(dest="cmd", required=True)
    e = sub.add_parser("export", help="write CASE_DIR (and its server state) as one bundle in --to")
    e.add_argument("case_dir", type=Path)
    e.add_argument("--to", type=Path, required=True)
    e.add_argument("--state", type=Path, help="the case server's state folder for this case")
    e.add_argument("--theramin", help="theramin's version, recorded in the bundle")
    e.add_argument("--host", help="only this host folder of the case (a host bundle)")
    v = sub.add_parser("verify", help="read the whole bundle and check every file against its manifest")
    v.add_argument("bundle", type=Path)
    i = sub.add_parser("info", help="the bundle's header, as JSON")
    i.add_argument("bundle", type=Path)
    m = sub.add_parser("import", help="unpack a bundle into a new case folder (--dest), or a host bundle into a "
                                      "case (--into), checked whole first")
    m.add_argument("bundle", type=Path)
    m.add_argument("--dest", type=Path)
    m.add_argument("--into", type=Path, help="a host bundle: the case folder it joins (made when missing)")
    m.add_argument("--state-dest", type=Path)
    r_ = sub.add_parser("remove-host", help="delete one host folder of a case, holding the case lock (theramin case "
                                            "remove-host also removes its search rows and rebuilds the summary)")
    r_.add_argument("case_dir", type=Path)
    r_.add_argument("host")
    r_.add_argument("--by", help="who removed it, recorded in case_transfers.json")
    a = ap.parse_args(argv)
    try:
        if a.cmd == "export":
            r = export(a.case_dir, a.to, a.state, a.theramin, host=a.host)
            print(f"{r['bundle']}: {_summary(r)}")
            print(f"  {r['bundle_bytes'] / 1e9:.2f} GB written in {r['seconds']} s; SHA-256 {r['bundle_sha256']}")
            for s in r["skipped"]:
                print(f"  skipped: {s['path']} ({s['why']})")
        elif a.cmd == "info":
            print(json.dumps(info(a.bundle), indent=1, ensure_ascii=False))
        elif a.cmd == "verify":
            r = verify(a.bundle)
            print(f"{a.bundle}: ok, every file matches its manifest ({_summary(r)}); "
                  + ("the bundle's SHA-256 matches its .sha256" if r["sha256_checked"] else "no .sha256 beside it to check"))
        elif a.cmd == "remove-host":
            r = remove_host(a.case_dir, a.host, by=a.by)
            print(f"{r['host']} removed from {r['case']}: {r['files']} files, {r['bytes'] / 1e9:.2f} GB, in {r['seconds']} s")
        elif a.into:
            r = import_host(a.bundle, a.into)
            print(f"{r['dest']}: imported, every file checked ({_summary(r)})")
        elif not a.dest:
            ap.error("import needs --dest (a case bundle) or --into (a host bundle)")
        else:
            r = import_bundle(a.bundle, a.dest, a.state_dest)
            print(f"{r['dest']}: imported, every file checked ({_summary(r)})"
                  + (f"; server state in {r['state_dest']}" if r.get("state_dest") else ""))
    except (BundleError, OSError, ValueError, tarfile.TarError) as exc:
        print(f"th_case_bundle.py: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:  # noqa: BLE001 -- zstandard's errors (a damaged or cut bundle)
        if type(exc).__module__.startswith("zstandard"):
            print(f"th_case_bundle.py: {a.cmd}: the bundle can't be decompressed ({exc}): damaged or cut short", file=sys.stderr)
            return 1
        raise
    return 0


if __name__ == "__main__":
    sys.exit(main())

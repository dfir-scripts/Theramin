"""th_source_detect.py: what a path holds for theramin to process, without mounting or extracting anything.

    th_source_detect.py PATH [--json] [--depth N]

PATH is a file or a folder. Every source found is one line (or one JSON object):
  folder          an expanded image or collection: a Windows volume's root (a drive folder of a KAPE/CyLR/Velociraptor
                  collection, a partition mounted by hand); `root` is that folder
  image           a disk or volume image theramin mounts itself (mount_image): E01/Ex01, AFF, VHD, VHDX, VMDK, VDI,
                  qcow2, raw/dd (a partition table, an NTFS boot sector, or a Linux volume: ext2/3/4, XFS, btrfs,
                  an LVM physical volume), split raw (.001)
  zip_collection  a zip of a collection: `inner` is the Windows volume's folder inside it (C, or deeper); mounted
                  read-only (fuse-zip)
  zip_image       a zip holding a disk image: `inner` is the image's member (a VMDK's descriptor, not its extents),
                  `members` every member it needs; extracted first (a compressed image can't be read in place),
                  `extract_bytes` the space that takes
  uac_folder      an extracted UAC collection (a Linux or other Unix system's triage: uac.log beside [root]/,
                  bodyfile/ or live_response/); `root` is that folder
  uac_archive     a UAC collection as UAC writes it (tar, tar.gz or zip, uac.log its first member): extracted first
                  (extract_uac), `inner` the folder inside holding uac.log ("." at the top), `extract_bytes` an
                  estimate of the space
  linux_folder    a Linux system's root folder (etc/passwd and usr/: an image's system mounted by hand); `root` is
                  that folder. theramin collects it with UAC's offline profile, then reads the collection
Files and folders that are none of these are listed under `skipped` with the reason (--json) or not at all.

Types come from a file's first bytes (and a VHD's footer), not its name; a name only decides between raw and other
data. A folder is a source when it is a Windows volume's root (Windows\\System32\\config or $MFT beside Windows); one
that isn't is searched (--depth, default 4), never inside a source found. Inside a zip the same is done on its member
names and the first bytes of its members.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tarfile
import time
import zipfile
from pathlib import Path
from typing import Optional

DEPTH = 4
# a file's first bytes read: a sparse VMDK's embedded descriptor is in its first sectors; btrfs's superblock is at 64 KiB
HEAD_BYTES = 65536 + 4096
IMAGE_EXT = {".e01", ".ex01", ".aff", ".vhd", ".vhdx", ".vmdk", ".vdi", ".qcow", ".qcow2", ".dd", ".raw", ".img",
             ".bin", ".001", ".dmg"}
_SPLIT_RAW = re.compile(r"\.(\d{3})$")                 # image.001, .002, ...
_EWF_SEGMENT = re.compile(r"\.(e|ex|s)(\d\d|[a-z]{2})$", re.I)  # .E02 ... .EAA: later segments
_VMDK_EXTENT = re.compile(r'^\s*(?:RW|RDONLY|NOACCESS)\s+\d+\s+\S+\s+"([^"]+)"', re.M)
_VMDK_PARENT = re.compile(r'^\s*parentFileNameHint\s*=\s*"([^"]+)"', re.M)
# An OVF descriptor's References: each <File ovf:href="disk1.vmdk" .../> (read as text, not parsed as XML: it is
# evidence, and only the file names are needed)
_OVF_FILE = re.compile(r'<(?:[\w.-]+:)?File\b[^>]*?\s(?:[\w.-]+:)?href\s*=\s*"([^"]+)"', re.S)
OVF_BYTES = 4 * 2**20


def kind_of(head: bytes, tail: bytes = b"", name: str = "") -> Optional[str]:
    """The image format from a file's first bytes (and last 512, for a fixed VHD), or None."""
    if head.startswith(b"EVF\x09\x0d\x0a\xff\x00"):
        return "E01"
    if head.startswith(b"EVF2\x0d\x0a\x81\x00"):
        return "Ex01"
    if head.startswith(b"LVF\x09\x0d\x0a\xff\x00") or head.startswith(b"LEF2\x0d\x0a\x81\x00"):
        return "L01 (logical evidence: files, not a disk)"
    if head.startswith(b"AFF10\r\n\x00"):
        return "AFF"
    if head.startswith(b"vhdxfile"):
        return "VHDX"
    if head.startswith(b"conectix") or tail[-512:].startswith(b"conectix"):
        return "VHD"
    if head.startswith(b"KDMV"):
        # a sparse extent; with an embedded descriptor (descriptorOffset, sectors, at byte 28) it is a whole disk
        # (monolithicSparse, or a snapshot of one), else one extent of a split disk its descriptor file names
        return "VMDK" if int.from_bytes(head[28:36], "little") else "VMDK extent"
    if head.startswith(b"COWD"):
        return "VMDK extent"
    if head.lstrip(b"\xef\xbb\xbf").startswith(b"# Disk DescriptorFile"):
        return "VMDK"
    if b"<<< Oracle VM VirtualBox Disk Image >>>" in head[:64]:
        return "VDI"
    if head.startswith(b"QFI\xfb"):
        return "qcow2"
    if len(head) >= 512 and head[510:512] == b"\x55\xaa":
        if head[3:11] == b"NTFS    ":
            return "raw (NTFS volume)"
        if head[512:520] == b"EFI PART" or any(head[446 + 16 * i + 4] for i in range(4)):
            return "raw (disk)"
    linux = linux_volume(head)
    if linux:
        return f"raw ({linux} volume)"
    return None


def linux_volume(head: bytes) -> Optional[str]:
    """A Linux volume imaged on its own (no partition table: a dd of one partition or logical volume), from its
    superblock: ext2/3/4 (0xEF53 at byte 1080, and a sane block size), XFS ("XFSB" at 0), btrfs ("_BHRfS_M" at
    65600), an LVM physical volume ("LABELONE" in sector 1 and "LVM2 001" in its label)."""
    if len(head) >= 1084 and head[1080:1082] == b"\x53\xef" and int.from_bytes(head[1048:1052], "little") <= 6:
        return "ext"
    if head[:4] == b"XFSB":
        return "XFS"
    if head[65600:65608] == b"_BHRfS_M":
        return "btrfs"
    if head[512:520] == b"LABELONE" and head[536:544] == b"LVM2 001":
        return "LVM"
    return None


def _by_extension(name: str, size: int) -> Optional[str]:
    """A zip member zipfile can't read (Deflate64): its format guessed from its name, for 7z to extract."""
    ext = os.path.splitext(name)[1].lower()
    if ext == ".vmdk":
        return "VMDK extent" if size > 1 << 20 or re.search(r"-(s|f)\d{3}\.vmdk$|-flat\.vmdk$", name, re.I) else "VMDK"
    return {".e01": "E01", ".ex01": "Ex01", ".aff": "AFF", ".vhd": "VHD", ".vhdx": "VHDX", ".vdi": "VDI",
            ".qcow2": "qcow2", ".qcow": "qcow2", ".dd": "raw (disk)", ".raw": "raw (disk)", ".001": "raw (disk)"}.get(ext)


def _head_tail(path: str) -> tuple[bytes, bytes]:
    try:
        with open(path, "rb") as f:
            head = f.read(HEAD_BYTES)
            size = os.fstat(f.fileno()).st_size
            tail = b""
            if size >= 512:
                f.seek(size - 512)
                tail = f.read(512)
        return head, tail
    except OSError:
        return b"", b""


def windows_root(path: str) -> bool:
    """A Windows volume's root: Windows\\System32\\config, or $MFT beside a Windows folder (any case)."""
    try:
        names = {n.lower(): n for n in os.listdir(path)}
    except OSError:
        return False
    win = names.get("windows")
    if not win:
        return False
    sys32 = os.path.join(path, win)
    try:
        sub = {n.lower(): n for n in os.listdir(sys32)}
    except OSError:
        return False
    if "system32" in sub:
        try:
            if any(n.lower() == "config" for n in os.listdir(os.path.join(sys32, sub["system32"]))):
                return True
        except OSError:
            pass
    return "$mft" in names


UAC_PARTS = ("[root]", "bodyfile", "live_response")
UAC_EXPANSION = 3   # a UAC tar.gz's files take about twice its size (1.0 GB -> 2.2 GB, measured); 3 to be safe


def linux_root(path: str) -> bool:
    """A Linux system's root folder: etc/passwd (a link too: it isn't followed) and usr/."""
    return os.path.lexists(os.path.join(path, "etc", "passwd")) and os.path.isdir(os.path.join(path, "usr")) \
        and not os.path.islink(os.path.join(path, "usr"))


def uac_root(path: str) -> bool:
    """An extracted UAC collection: uac.log beside [root]/, bodyfile/ or live_response/."""
    try:
        names = set(os.listdir(path))
    except OSError:
        return False
    return "uac.log" in names and any(p in names for p in UAC_PARTS)


def _uac_inner(names) -> Optional[str]:
    """The folder holding uac.log among an archive's first member names ("." at the top), when they are UAC's."""
    names = [n.lstrip("./") for n in names]
    for n in names:
        if n == "uac.log" or n.endswith("/uac.log"):
            inner = n[:-len("uac.log")].rstrip("/") or "."
            pre = "" if inner == "." else inner + "/"
            if any(m.startswith(pre + p + "/") for m in names for p in UAC_PARTS) or len(names) <= 2:
                return inner
    return None


def detect_tar(path: str) -> Optional[dict]:
    """A UAC collection's tar or tar.gz from its first members (uac.log is UAC's first), else None."""
    try:
        with tarfile.open(path, "r:*") as tf:
            names = []
            for m in tf:
                names.append(m.name)
                if len(names) >= 50:
                    break
    except (tarfile.TarError, OSError, EOFError):
        return None
    inner = _uac_inner(names)
    if inner is None:
        return None
    size = os.path.getsize(path)
    gz = path.lower().endswith((".gz", ".tgz"))
    return {"kind": "uac_archive", "path": path, "inner": inner, "format": "UAC tar.gz" if gz else "UAC tar",
            "size": size, "extract_bytes": size * (UAC_EXPANSION if gz else 1)}


def theramin_output(folder: str) -> bool:
    """A host folder theramin wrote (Normalized/, Triage-Timestamp-<HOST>.txt): its Artifact zips hold a Windows
    tree, but they are output, not a source."""
    try:
        names = os.listdir(folder)
    except OSError:
        return False
    return "Normalized" in names or any(n.startswith("Triage-Timestamp-") for n in names)


def _vmdk_descriptor(head: bytes) -> tuple[list[str], Optional[str]]:
    """(extent file names, the parent's file name) from a descriptor file, or a sparse extent's embedded one."""
    if head.startswith(b"KDMV"):
        off, size = int.from_bytes(head[28:36], "little") * 512, int.from_bytes(head[36:44], "little") * 512
        head = head[off:off + size].split(b"\x00", 1)[0]
        extents, parent = _vmdk_descriptor(head) if head else ([], None)
        return [], parent  # its extent is itself
    text = head.decode("utf-8", "replace")
    parent = _VMDK_PARENT.search(text)
    return _VMDK_EXTENT.findall(text), parent.group(1) if parent else None


def _vmdk_sources(found: list[dict]) -> list[dict]:
    """VMDK descriptors: each extent file belongs to its descriptor, and a descriptor another one names as its parent
    (a snapshot's base) is that snapshot's, so the newest snapshot of a chain is the one source."""
    parents = {os.path.basename(f["parent"]).lower() for f in found if f.get("parent")}
    return [f for f in found if os.path.basename(f["path"]).lower() not in parents]


def detect_file(path: str) -> dict:
    """One file: {"kind": "image"|"zip_*"|"skipped", ...}."""
    p = Path(path)
    if zipfile.is_zipfile(path):
        return detect_zip(path)
    head, tail = _head_tail(path)
    if head.startswith(SEVEN_Z):   # a 7z archive (its first volume, x.7z.001, too)
        return detect_7z(path)
    fmt = kind_of(head, tail, p.name)
    if fmt is None and (head[257:262] == b"ustar" or head[:2] == b"\x1f\x8b"):
        uac = detect_tar(path)  # a UAC collection (tar or tar.gz)
        if uac:
            return uac
    if fmt is None and head[257:262] == b"ustar":   # a tar: an OVA is one (an OVF export's .ovf and disks)
        what = "an OVA (a tar of an OVF export)" if p.suffix.lower() == ".ova" else "a tar archive"
        return {"kind": "skipped", "path": path, "reason": f"{what}: extract it (tar xf) and give the folder"}
    if fmt is None and p.name.lower().endswith("-ctk.vmdk"):
        return {"kind": "skipped", "path": path, "reason": "a VMware change tracking file (not disk data)", "part": True}
    if fmt is None:
        return {"kind": "skipped", "path": path, "reason": "not an image, a zip or a Windows volume"}
    if fmt.startswith("L01"):
        return {"kind": "skipped", "path": path, "reason": fmt}
    if fmt == "VMDK extent":
        return {"kind": "skipped", "path": path, "reason": "a VMDK extent: read through its descriptor", "format": fmt, "part": True}
    if _SPLIT_RAW.search(p.name) and p.name[-4:] != ".001":
        return {"kind": "skipped", "path": path, "reason": "a later segment of a split image (read with .001)", "part": True}
    if fmt.startswith(("E01", "Ex01")) and _EWF_SEGMENT.search(p.name) and p.suffix.lower() not in (".e01", ".ex01"):
        return {"kind": "skipped", "path": path, "reason": "a later EWF segment (read with .E01)", "part": True}
    out = {"kind": "image", "path": path, "format": fmt, "size": p.stat().st_size}
    if fmt == "VMDK":
        out["extents"], out["parent"] = _vmdk_descriptor(head)
    return out




def ovf_disks(path: str) -> Optional[list[str]]:
    """The files an OVF descriptor (.ovf: VMware's ovftool, VirtualBox's export) names in its References, as paths
    beside it, in its order; None when the file isn't an OVF descriptor. Its disks are VMDKs (streamOptimized, as a
    rule), each read like any other."""
    try:
        with open(path, "rb") as f:
            text = f.read(OVF_BYTES).decode("utf-8", "replace")
    except OSError:
        return None
    if "<Envelope" not in text and ":Envelope" not in text:
        return None
    folder = os.path.dirname(path)
    out = []
    for href in _OVF_FILE.findall(text):
        href = href.replace("&amp;", "&").replace("&quot;", '"').replace("&apos;", "'")
        if "://" in href or os.path.isabs(href):
            continue   # a URL or another machine's path: nothing to read here
        out.append(os.path.join(folder, href))
    return out


def detect_ovf(path: str) -> Optional[list[dict]]:
    """An OVF descriptor given as the source: what each file it names is (detect_file), a missing one skipped with the
    reason; None when the file isn't one."""
    disks = ovf_disks(path)
    if disks is None:
        return None
    if not disks:
        return [{"kind": "skipped", "path": path, "reason": "an OVF descriptor that names no disk file"}]
    out = []
    for d in disks:
        if not os.path.isfile(d):
            out.append({"kind": "skipped", "path": d, "reason": f"named by {os.path.basename(path)} but not beside it"})
            continue
        r = detect_file(d)
        if r["kind"] == "skipped" and r.get("reason") == "not an image, a zip or a Windows volume":
            r = {**r, "reason": f"named by {os.path.basename(path)}: not a disk image (an ISO, NVRAM...)"}
        out.append(r)
    return out


def detect_zip(path: str) -> dict:
    """A zip: a collection (a Windows volume's folder in it) or an image in it, from its member names and first bytes."""
    try:   # theramin's own zips (files_<HOST>.zip ..., or the old Files.zip ...)
        from theramin_core.core.artifact_copy import zip_kind
    except ImportError:  # installed in /opt/venv/bin
        from th_artifact_copy import zip_kind
    if zip_kind(os.path.basename(path)) and os.path.basename(os.path.dirname(path)) == "Artifact":
        return {"kind": "skipped", "path": path, "reason": "theramin's own output (a host folder's Artifact zips)", "part": True}
    try:
        z = zipfile.ZipFile(path)
        infos = [i for i in z.infolist() if not i.is_dir()]
    except (zipfile.BadZipFile, OSError) as exc:
        return {"kind": "skipped", "path": path, "reason": f"unreadable zip: {exc}"}
    uac = _uac_inner([i.filename for i in infos])
    if uac is not None:  # a UAC collection written with -f zip (or zipped by hand)
        if any(i.flag_bits & 0x1 for i in infos):
            return {"kind": "skipped", "path": path, "reason": "an encrypted UAC zip: extract it with its password first"}
        return {"kind": "uac_archive", "path": path, "inner": uac, "format": "UAC zip", "size": os.path.getsize(path),
                "extract_bytes": sum(i.file_size for i in infos)}
    names = {i.filename.lower(): i for i in infos}
    encrypted = [i for i in infos if i.flag_bits & 0x1]
    if encrypted and (len(encrypted) * 2 >= len(infos) or any(
            os.path.splitext(i.filename)[1].lower() in IMAGE_EXT or i.file_size >= 64 * 2**20 for i in encrypted)):
        return {"kind": "skipped", "path": path, "reason": "encrypted zip: a password is needed (extract it first)"}
    roots = []
    for low, i in names.items():
        m = re.match(r"^(.*?)windows/system32/config/system$", low)
        if m and m.group(1) not in roots:
            roots.append(m.group(1))
    if roots:
        roots.sort(key=lambda r: (r.count("/"), r))
        root = roots[0]
        # the root as written in the zip (its case), without the trailing /
        written = next(i.filename for low, i in names.items() if low.startswith(root))[:len(root)].rstrip("/")
        out = {"kind": "zip_collection", "path": path, "inner": written or ".", "members": len(infos),
               "size": os.path.getsize(path),
               "has_mft": (root + "$mft") in names}
        under = [i for low, i in names.items() if low.startswith(root)]
        odd = sorted({i.compress_type for i in under} - FUSE_ZIP_METHODS)
        if odd:  # fuse-zip mounts these but can't read their files: extracted with 7z instead
            out["format"] = "extracted first (" + ", ".join(ZIP_METHODS.get(m, f"method {m}") for m in odd) + ")"
            out["extract_bytes"] = sum(i.file_size for i in under)
        if len(roots) > 1:
            out["note"] = f"{len(roots)} Windows volumes inside; the first ({written or 'top'}) is processed"
        return out
    # images: by first bytes
    images = []
    for i in infos:
        if os.path.splitext(i.filename)[1].lower() not in IMAGE_EXT and i.file_size < 64 * 2**20:
            continue
        try:
            with z.open(i) as f:
                head = f.read(HEAD_BYTES)
            fmt = kind_of(head, b"", i.filename)
        except Exception:  # noqa: BLE001 -- encrypted, or a compression zipfile can't read (Deflate64): by its name
            if i.flag_bits & 0x1:
                continue
            head, fmt = b"", _by_extension(i.filename, i.file_size)
        if fmt is None or fmt.startswith("L01"):
            continue
        rec = {"member": i.filename, "format": fmt, "size": i.file_size, "compressed": i.compress_type != 0}
        if fmt == "VMDK":
            rec["extents"], rec["parent"] = _vmdk_descriptor(head)
        images.append(rec)
    descriptors = [x for x in images if x["format"] == "VMDK"]
    if descriptors:
        main = _vmdk_sources([{**d, "path": d["member"]} for d in descriptors])
        mains = [{k: v for k, v in d.items() if k != "path"} for d in main]
    else:
        mains = [x for x in images if x["format"] not in ("VMDK extent",)
                 and not (_SPLIT_RAW.search(x["member"]) and not x["member"].endswith(".001"))]
    if not mains:
        nested = [i.filename for i in infos if i.filename.lower().endswith(".zip")]
        reason = "no Windows volume or disk image inside" + (f" (holds {len(nested)} zip(s): extract it first)" if nested else "")
        return {"kind": "skipped", "path": path, "reason": reason}
    main = mains[0]
    folder = os.path.dirname(main["member"])
    if main["format"] in ("VMDK",):
        wanted = {os.path.join(folder, e) for e in main.get("extents") or []} | {main["member"]}
        chain = [main]
        while chain[-1].get("parent"):
            par = next((d for d in descriptors if os.path.basename(d["member"]).lower()
                        == os.path.basename(chain[-1]["parent"]).lower()), None)
            if par is None:
                break
            chain.append(par)
            wanted |= {par["member"]} | {os.path.join(os.path.dirname(par["member"]), e) for e in par.get("extents") or []}
    elif _SPLIT_RAW.search(main["member"]) or main["format"] in ("E01", "Ex01"):
        stem = re.sub(r"\.(\d{3}|e01|ex01)$", "", main["member"], flags=re.I).lower()
        wanted = {i.filename for i in infos if i.filename.lower().startswith(stem + ".")}
    else:
        wanted = {main["member"]}
    members = sorted(i.filename for i in infos if i.filename in wanted)
    out = {"kind": "zip_image", "path": path, "inner": main["member"], "format": main["format"], "members": members,
           "extract_bytes": sum(names[m.lower()].file_size for m in members), "size": os.path.getsize(path),
           "compressed": any(names[m.lower()].compress_type != 0 for m in members)}
    if len(mains) > 1:
        out["note"] = f"{len(mains)} disk images inside; the first is processed"
    return out


# A folder walk opens only the files that could be a source: by name (an image's, a zip's or an archive's extension, a
# split image's or an EWF segment's) or by size (RAW_MIN or more: a raw disk image with any name). Opening every file
# cost about 70 s on a 30,000-file share over SMB; most are documents, tools and logs.
CANDIDATE_EXT = IMAGE_EXT | {".zip", ".7z", ".tar", ".tgz", ".gz", ".ova", ".l01", ".lx01"}
RAW_MIN = 16 * 2**20


def _candidate(e: os.DirEntry) -> bool:
    name = e.name.lower()
    if os.path.splitext(name)[1] in CANDIDATE_EXT or _SPLIT_RAW.search(name) or _EWF_SEGMENT.search(name):
        return True
    try:
        return e.stat().st_size >= RAW_MIN
    except OSError:
        return True


# A 7z archive: listed with 7z (its index only, a few KB even for a solid archive), read as a zip would be: a collection
# (a Windows volume's folder in it), a UAC collection or a disk image in it. A solid archive can't be mounted, so each
# is extracted first, as a Deflate64 zip is: the kinds are the zip ones (zip_collection with an "extracted first"
# format, zip_image, uac_archive), so theramin's loop opens them the same way.
SEVEN_Z = b"7z\xbc\xaf\x27\x1c"


def _7z_list(path: str) -> list[dict]:
    """[{name, size, dir, encrypted}] of a 7z archive (7z l -slt); ValueError with the reason when it can't be read
    (encrypted names, damaged, 7z missing). An empty password is given so 7z never waits for one at a terminal."""
    import shutil
    import subprocess
    if not shutil.which("7z"):
        raise ValueError("a 7z archive: 7z isn't installed (the 7zip package)")
    r = subprocess.run(["7z", "l", "-slt", "-p", "-sccUTF-8", path], capture_output=True, text=True,
                       stdin=subprocess.DEVNULL, timeout=600)
    text = r.stdout + r.stderr
    if r.returncode != 0:
        if "encrypted" in text.lower() or "Wrong password" in text:
            raise ValueError("an encrypted 7z: a password is needed (extract it first)")
        last = [x for x in text.strip().splitlines() if x.strip()]
        raise ValueError(f"unreadable 7z: {last[-1] if last else 'exit ' + str(r.returncode)}")
    out, cur, started = [], {}, False
    for line in r.stdout.splitlines() + [""]:
        if line.startswith("----------"):
            started = True
            continue
        if not started:
            continue
        if not line.strip():
            if "Path" in cur:
                out.append({"name": cur["Path"].replace("\\", "/"), "size": int(cur.get("Size") or 0),
                            "dir": cur.get("Folder") == "+" or "D" in cur.get("Attributes", "")[:1],
                            "encrypted": cur.get("Encrypted") == "+"})
            cur = {}
            continue
        k, sep, v = line.partition(" = ")
        if sep:
            cur[k] = v
    return out


def detect_7z(path: str) -> dict:
    """A 7z archive: {"kind": "zip_collection" | "uac_archive" | "zip_image" | "skipped", ...}, from its names alone."""
    try:
        entries = _7z_list(path)
    except (ValueError, OSError) as exc:
        return {"kind": "skipped", "path": path, "reason": str(exc)}
    except Exception as exc:  # noqa: BLE001 -- 7z's own failure (a timeout)
        return {"kind": "skipped", "path": path, "reason": f"unreadable 7z: {exc}"}
    files = [e for e in entries if not e["dir"]]
    size = os.path.getsize(path)
    if files and sum(e["encrypted"] for e in files) * 2 >= len(files):
        return {"kind": "skipped", "path": path, "reason": "an encrypted 7z: a password is needed (extract it first)"}
    uac = _uac_inner([e["name"] for e in files])
    if uac is not None:
        return {"kind": "uac_archive", "path": path, "inner": uac, "format": "UAC 7z", "size": size,
                "extract_bytes": sum(e["size"] for e in files)}
    names = {e["name"].lower(): e for e in files}
    roots = []
    for low in names:
        m = re.match(r"^(.*?)windows/system32/config/system$", low)
        if m and m.group(1) not in roots:
            roots.append(m.group(1))
    if roots:
        roots.sort(key=lambda r: (r.count("/"), r))
        root = roots[0]
        written = next(e["name"] for low, e in names.items() if low.startswith(root))[:len(root)].rstrip("/")
        under = [e for low, e in names.items() if low.startswith(root)]
        out = {"kind": "zip_collection", "path": path, "inner": written or ".", "members": len(files), "size": size,
               "has_mft": (root + "$mft") in names, "format": "extracted first (7z)",
               "extract_bytes": sum(e["size"] for e in under)}
        if len(roots) > 1:
            out["note"] = f"{len(roots)} Windows volumes inside; the first ({written or 'top'}) is processed"
        return out
    # an image: by its name (a solid archive's bytes can't be read without extracting); the image's whole folder is
    # extracted, and the image in it chosen then from its real first bytes (extract_image)
    # images by extension; a later segment (.E02, .002) or a VMDK extent is part of its first one's image
    images = [e for e in files if os.path.splitext(e["name"])[1].lower() in IMAGE_EXT
              and not (_SPLIT_RAW.search(e["name"]) and not e["name"].endswith(".001"))]
    if not images:
        nested = [e["name"] for e in files if e["name"].lower().endswith((".zip", ".7z"))]
        reason = "no Windows volume or disk image inside" + (f" (holds {len(nested)} archive(s): extract it first)" if nested else "")
        return {"kind": "skipped", "path": path, "reason": reason}

    def rank(e):   # the first segment, a VMDK descriptor, then the biggest
        fmt = _by_extension(e["name"], e["size"]) or ""
        first = e["name"].lower().endswith((".e01", ".ex01", ".001")) or fmt == "VMDK"
        return (not first, fmt == "VMDK extent", -e["size"], e["name"])
    main = min(images, key=rank)
    folder = os.path.dirname(main["name"])
    members = sorted(e["name"] for e in files if os.path.dirname(e["name"]) == folder)
    out = {"kind": "zip_image", "path": path, "inner": main["name"], "format": _by_extension(main["name"], main["size"]) or "image",
           "members": members, "extract_bytes": sum(names[m.lower()]["size"] for m in members), "size": size,
           "compressed": True, "archive": "7z"}
    if len({os.path.dirname(e["name"]) for e in images}) > 1:
        out["note"] = f"{len(images)} disk images inside; the first is processed"
    return out


def _detect_archive(path: str) -> dict:
    """detect_zip or detect_7z, by the file."""
    return detect_zip(path) if zipfile.is_zipfile(path) else detect_7z(path)


def detect(path: str, depth: int = DEPTH, found=None, progress=None) -> dict:
    """{"sources": [...], "skipped": [...]} under path (a file or a folder). found(record): called for each record as
    it is found (folder by folder, so a long walk shows its sources at once); progress(folders, files, sources):
    called after each folder."""
    sources, skipped = [], []
    path = os.path.abspath(path)
    seen = {"folders": 0, "files": 0}

    def add(r):
        (skipped if r["kind"] == "skipped" else sources).append(r)
        if found:
            found(r)

    if os.path.isfile(path) and path.lower().endswith(".ovf"):
        ovf = detect_ovf(path)
        if ovf is not None:          # an OVF export's descriptor: the disks it names
            for r in ovf:
                add(r)
            return {"sources": sources, "skipped": skipped}
    if os.path.isfile(path) or (os.path.exists(path) and not os.path.isdir(path)):
        add(detect_file(path) if os.path.isfile(path) else {"kind": "image", "path": path, "format": "block device"})
        return {"sources": sources, "skipped": skipped}
    if not os.path.isdir(path):
        return {"sources": [], "skipped": [{"kind": "skipped", "path": path, "reason": "no such file or folder"}]}

    def walk(folder: str, level: int):
        if theramin_output(folder):
            return
        seen["folders"] += 1
        if windows_root(folder):
            add({"kind": "folder", "path": folder, "root": folder})
            return
        if uac_root(folder):
            add({"kind": "uac_folder", "path": folder, "root": folder, "format": "UAC"})
            return
        if linux_root(folder):
            add({"kind": "linux_folder", "path": folder, "root": folder, "format": "Linux system"})
            return
        try:
            entries = sorted(os.scandir(folder), key=lambda e: e.name.lower())
        except OSError as exc:
            skipped.append({"kind": "skipped", "path": folder, "reason": str(exc)})
            return
        # a link to a file is read as the file, under the link's name: qemu-nbd and ewfmount find a VMDK's extents
        # and an E01's segments beside the path they're given, so those need links too, and the folder walk names
        # them as parts the same way. A link to a folder isn't followed (it could loop back), but is listed.
        files = [e for e in entries if e.is_file()]
        seen["files"] += len(files)
        files = [e for e in files if _candidate(e)]
        for e in entries:
            if e.is_symlink() and not os.path.exists(e.path):
                skipped.append({"kind": "skipped", "path": e.path,
                                "reason": f"a broken link (to {os.readlink(e.path)})"})
            elif e.is_symlink() and e.is_dir() and not e.name.startswith("."):
                skipped.append({"kind": "skipped", "path": e.path,
                                "reason": f"a link to a folder, not followed: give {os.path.realpath(e.path)} itself"})
        found = [detect_file(e.path) for e in files]
        vmdks = [f for f in found if f.get("format") == "VMDK"]
        keep_vmdk = {f["path"] for f in _vmdk_sources(vmdks)}
        # a descriptor's extent files are its disk's, whatever they look like: a -flat.vmdk is the raw disk, its
        # partition table and all, and a split sparse disk's -s001.vmdk can carry its own descriptor offset (qemu-img
        # writes one), so either would otherwise be a second source of the same disk
        extents = {os.path.normcase(os.path.normpath(os.path.join(folder, e))).lower()
                   for f in vmdks for e in f.get("extents") or []}
        for f in found:
            if os.path.normcase(os.path.normpath(f["path"])).lower() in extents:
                f = {"kind": "skipped", "path": f["path"], "reason": "a VMDK extent: read through its descriptor",
                     "format": "VMDK extent", "part": True}
            if f.get("format") == "VMDK" and f["path"] not in keep_vmdk:
                f = {"kind": "skipped", "path": f["path"], "reason": "a VMDK a newer snapshot builds on (read through it)",
                     "part": True}
            if f["kind"] == "skipped" and not os.path.splitext(f["path"])[1].lower() in IMAGE_EXT | {".zip", ".l01", ".lx01", ".ova", ".tar", ".tgz"}:
                continue  # ordinary files aren't worth listing
            add(f)
        if progress:
            progress(seen["folders"], seen["files"], len(sources))
        if level >= depth:
            return
        for e in entries:
            if e.is_dir(follow_symlinks=False) and not e.name.startswith("."):
                walk(e.path, level + 1)

    walk(path, 0)
    return {"sources": sources, "skipped": skipped}


SPACE_MARGIN = 2**30  # left free after an extraction
# Compression methods fuse-zip's libzip (1.7) reads: stored, deflate, bzip2, LZMA, zstd, xz. KAPE's zips are Deflate64
# (9) throughout; fuse-zip lists those files but every read fails, so such a collection is extracted with 7z.
FUSE_ZIP_METHODS = {0, 8, 12, 14, 93, 95}
ZIP_METHODS = {9: "Deflate64", 98: "PPMd", 99: "AES"}


def _space(dest: str, need: int) -> None:
    import shutil
    os.makedirs(dest, exist_ok=True)
    free = shutil.disk_usage(dest).free
    if free < need + SPACE_MARGIN:
        raise ValueError(f"not enough space in {dest}: {_gb(need)} to extract, {_gb(free)} free "
                         f"(TH_EXTRACT_DIR in /etc/theramin.conf: a folder on a larger disk)")


def extract_collection(zip_path: str, inner: str, dest: str) -> str:
    """A zipped collection fuse-zip can't read (detect_zip's "extracted first"): its folder extracted under dest with
    7z (which reads Deflate64); returns the folder's path there."""
    import shutil
    import subprocess
    found = _detect_archive(zip_path)
    if found.get("kind") != "zip_collection" or found["inner"] != inner:
        raise ValueError(f"{zip_path}: no collection {inner!r} in it")
    if not shutil.which("7z"):
        raise ValueError("7z isn't installed (the 7zip package): it reads the Deflate64 zips fuse-zip can't, 7z "
                         "archives, and every zipped collection when fuse-zip isn't installed")
    _space(dest, found.get("extract_bytes") or sum(i.file_size for i in zipfile.ZipFile(zip_path).infolist()))
    # 7z keeps member paths under -o (it drops a leading / and .. parts); the folder's name extracts what is under it
    cmd = ["7z", "x", "-y", "-bd", f"-o{dest}", zip_path] + ([] if inner == "." else [inner])
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL)
    root = os.path.realpath(dest)
    got = os.path.realpath(os.path.join(dest, inner))
    if not (got == root or got.startswith(root + os.sep)) or not os.path.isdir(got):
        raise ValueError(f"{inner}: not extracted")
    return got


def _safe_member(m: tarfile.TarInfo, dest: str):
    """tarfile's data filter (no absolute paths, no links leaving dest, no device files or fifos); a member it
    refuses is left out, not the whole collection: a UAC tar holds /dev-like files and links to system paths."""
    try:
        return tarfile.data_filter(m, dest)
    except tarfile.FilterError:
        return None


def extract_uac(path: str, inner: str, dest: str) -> str:
    """A UAC collection's archive (detect_uac's inner) extracted under dest; returns the folder holding uac.log."""
    import shutil
    import subprocess
    seven = not zipfile.is_zipfile(path) and _head_tail(path)[0].startswith(SEVEN_Z)
    found = detect_zip(path) if zipfile.is_zipfile(path) else detect_7z(path) if seven else detect_tar(path)
    if not found or found.get("kind") != "uac_archive" or found["inner"] != inner:
        raise ValueError(f"{path}: not a UAC collection")
    _space(dest, found["extract_bytes"])
    root = os.path.realpath(dest)
    if zipfile.is_zipfile(path) or seven:
        if not shutil.which("7z"):
            raise ValueError("7z isn't installed (the 7zip package): it extracts zipped and 7z UAC collections")
        subprocess.run(["7z", "x", "-y", "-bd", f"-o{dest}", path], check=True, stdout=subprocess.DEVNULL)
    else:
        with tarfile.open(path, "r:*") as tf:
            tf.extractall(dest, filter=_safe_member)
    got = os.path.realpath(os.path.join(dest, inner))
    if not (got == root or got.startswith(root + os.sep)) or not uac_root(got):
        raise ValueError(f"{inner}: no UAC collection extracted")
    return got


def extract_image(zip_path: str, inner: str, dest: str) -> str:
    """The members a zipped image needs (detect_zip's), extracted under dest; returns the image's path there. Refused
    (ValueError) when the zip holds no such image or dest's disk lacks the space."""
    import shutil
    import subprocess
    found = _detect_archive(zip_path)
    if found.get("kind") != "zip_image" or found["inner"] != inner:
        raise ValueError(f"{zip_path}: no image {inner!r} in it")
    _space(dest, found["extract_bytes"])
    root = os.path.realpath(dest)
    if found.get("archive") == "7z":
        # the image's folder (its segments, extents, descriptor) out of the 7z, then the image in it by its first bytes
        subprocess.run(["7z", "x", "-y", "-bd", "-p", f"-o{dest}", zip_path, *found["members"]], check=True,
                       stdout=subprocess.DEVNULL, stdin=subprocess.DEVNULL)
        folder = os.path.realpath(os.path.join(dest, os.path.dirname(inner)))
        if not (folder == root or folder.startswith(root + os.sep)):
            raise ValueError(f"{inner}: a member path outside the extraction folder")
        got = detect(folder, depth=0)["sources"]
        images = [g for g in got if g["kind"] == "image"]
        if not images:
            raise ValueError(f"{inner}: extracted, but no disk image in it by its first bytes")
        return images[0]["path"]
    with zipfile.ZipFile(zip_path) as z:
        for name in found["members"]:
            target = os.path.realpath(os.path.join(dest, name))
            if not target.startswith(root + os.sep):
                raise ValueError(f"{name}: a member path outside the extraction folder")
            os.makedirs(os.path.dirname(target), exist_ok=True)
            try:
                with z.open(name) as src, open(target, "wb") as out:
                    shutil.copyfileobj(src, out, 8 << 20)
            except NotImplementedError:  # a compression zipfile can't read (Deflate64, Windows' for large files): 7z can
                if not shutil.which("7z"):
                    raise ValueError(f"{name}: compressed with a method Python can't read (Deflate64?); "
                                     f"install 7zip (7z) or extract the zip by hand") from None
                subprocess.run(["7z", "x", "-y", f"-o{dest}", zip_path, name], check=True, stdout=subprocess.DEVNULL)
    return os.path.join(dest, inner)


def _gb(n) -> str:
    return f"{n / 2**30:.1f} GB" if n is not None else "?"


def describe(s: dict) -> str:
    k = s["kind"]
    if k == "folder":
        return f"folder          {s['root']}"
    if k == "image":
        return f"image           {s['path']}  ({s['format']}, {_gb(s.get('size'))})"
    if k == "zip_collection":
        return (f"zip_collection  {s['path']}  -> {s['inner']}/  ({s['members']:,} files, {_gb(s['size'])} "
                + ("packed" if (s.get("format") or "").endswith("(7z)") else "zipped")
                + ("" if s.get("has_mft") else ", no $MFT")
                + (f"; {s['format']}: {_gb(s.get('extract_bytes'))}" if s.get("format") else "") + ")"
                + (f"  [{s['note']}]" if s.get("note") else ""))
    if k == "uac_folder":
        return f"uac_folder      {s['root']}  (a UAC collection: Linux or other Unix)"
    if k == "linux_folder":
        return f"linux_folder    {s['root']}  (a Linux system: collected with UAC's offline profile)"
    if k == "uac_archive":
        return (f"uac_archive     {s['path']}  ({s['format']}, {_gb(s.get('size'))}; extracts about "
                f"{_gb(s.get('extract_bytes'))} first)")
    if k == "zip_image":
        return (f"zip_image       {s['path']}  -> {s['inner']}  ({s['format']}, {len(s['members'])} member(s); "
                f"extracts {_gb(s['extract_bytes'])} first)" + (f"  [{s['note']}]" if s.get("note") else ""))
    return f"skipped         {s['path']}: {s.get('reason')}"


def main() -> None:
    ap = argparse.ArgumentParser(description="What a path holds for theramin: images, zips, collections, folders.")
    ap.add_argument("path")
    ap.add_argument("--json", action="store_true", help="One JSON object: sources and skipped")
    ap.add_argument("--tsv", action="store_true", help="One line per source: kind, path, inner, format, extract bytes "
                                                       "(theramin's loop); then 'skipped', path, reason for each "
                                                       "file not read that isn't part of a source")
    ap.add_argument("--depth", type=int, default=DEPTH, help=f"Folder levels searched (default {DEPTH})")
    ap.add_argument("--progress", action="store_true", help="With --tsv: each source in words, and how far the search "
                                                             "has got, on stderr")
    ap.add_argument("--extract-collection", nargs=2, metavar=("INNER", "DEST"),
                    help="PATH is a zip_collection fuse-zip can't read: extract INNER with 7z under DEST, print its path")
    ap.add_argument("--extract-uac", nargs=2, metavar=("INNER", "DEST"),
                    help="PATH is a uac_archive: extract it under DEST, print the path of the folder holding uac.log")
    ap.add_argument("--extract", nargs=2, metavar=("INNER", "DEST"),
                    help="PATH is a zip_image: extract INNER and the members it needs under DEST, print its path")
    args = ap.parse_args()
    if args.extract_collection:
        try:
            print(extract_collection(args.path, *args.extract_collection))
        except (ValueError, OSError, zipfile.BadZipFile) as exc:
            print(f"th_source_detect.py: {exc}", file=sys.stderr)
            sys.exit(2)
        except Exception as exc:  # noqa: BLE001 -- 7z's own failure
            print(f"th_source_detect.py: 7z failed: {exc}", file=sys.stderr)
            sys.exit(2)
        return
    if args.extract_uac:
        try:
            print(extract_uac(args.path, *args.extract_uac))
        except (ValueError, OSError, tarfile.TarError, zipfile.BadZipFile) as exc:
            print(f"th_source_detect.py: {exc}", file=sys.stderr)
            sys.exit(2)
        except Exception as exc:  # noqa: BLE001 -- 7z's own failure
            print(f"th_source_detect.py: extraction failed: {exc}", file=sys.stderr)
            sys.exit(2)
        return
    if args.extract:
        try:
            print(extract_image(args.path, args.extract[0], args.extract[1]))
        except (ValueError, OSError, zipfile.BadZipFile) as exc:
            print(f"th_source_detect.py: {exc}", file=sys.stderr)
            sys.exit(2)
        return
    if args.tsv:
        # one line per record as it is found (theramin's loop reads them); with --progress, each source in words and
        # a running count on stderr, so a long walk over a share is seen to move
        last = [0.0]
        tty = sys.stderr.isatty()

        def found(s):
            if s["kind"] != "skipped":
                print("\t".join(str(x) for x in (s["kind"], s["path"], s.get("inner") or s.get("root") or "",
                                                 s.get("format") or "", s.get("extract_bytes") or "")), flush=True)
                if args.progress:
                    print(("\r\033[K" if tty else "") + "  " + describe(s), file=sys.stderr, flush=True)
            elif not s.get("part"):   # what wasn't read, but not the parts of a source that is (extents, segments)
                print("\t".join(("skipped", s["path"], s["reason"].replace("\t", " "), "", "")), flush=True)

        def progress(folders, files, n):
            now = time.monotonic()
            if args.progress and now - last[0] >= (1 if tty else 10):
                last[0] = now
                text = f"  searched {folders:,} folder(s), {files:,} file(s); {n} source(s) so far"
                print(("\r\033[K" + text) if tty else text, end="" if tty else "\n", file=sys.stderr, flush=True)
        r = detect(args.path, args.depth, found=found, progress=progress)
        if args.progress and tty:
            print("\r\033[K", end="", file=sys.stderr, flush=True)
        sys.exit(0 if r["sources"] else 1)
    r = detect(args.path, args.depth)
    if args.json:
        print(json.dumps(r, indent=1, default=str))
    else:
        for s in r["sources"]:
            print(describe(s))
        for s in r["skipped"]:
            print(describe(s))
        if not r["sources"]:
            print("No source found: no Windows volume, disk image, zip of one, UAC collection or Linux system.",
                  file=sys.stderr)
    sys.exit(0 if r["sources"] else 1)


if __name__ == "__main__":
    main()

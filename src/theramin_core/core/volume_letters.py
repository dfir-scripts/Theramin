#!/usr/bin/env python3
r"""
volume_letters.py -- the drive letter Windows gave each partition of a disk image, from the SYSTEM hive's
MountedDevices key (installed as th_volume_letters.py; theramin's mount_image calls it).

MountedDevices' `\DosDevices\X:` values name a partition in one of two ways (both checked on real hives:
testdc01 MBR, testpc01 GPT):
  - 12 bytes: the MBR disk signature (4 bytes, as at MBR offset 0x1B8) and the partition's byte offset (8, LE);
  - 24 bytes: b"DMIO:ID:" and the GPT partition GUID (16 bytes, little-endian GUID layout).
Anything else (a UTF-16 device path: CD-ROMs, USB drives, "\??\SCSI#...") names no partition of this disk.

Usage:
    volume_letters.py SYSTEM --partition ID,SCHEME,DISK_ID,OFFSET,PART_UUID [...]
SCHEME is blkid's PART_ENTRY_SCHEME (dos/gpt), DISK_ID its PTUUID (dos: the signature in hex), OFFSET the start in
bytes, PART_UUID blkid's PART_ENTRY_UUID (gpt). Prints "ID<TAB>LETTER" for every partition, LETTER empty when
MountedDevices doesn't name it, then "*<TAB>LETTERS": every letter MountedDevices gives (any disk, CD-ROMs and USB
drives too), so theramin can give an unnamed volume a letter no other volume had.
"""
from __future__ import annotations

import argparse
import re
import sys
import uuid
from typing import Optional

_DOS_DEVICE = re.compile(r"\\DosDevices\\([A-Za-z]):$")


def used_letters(values) -> str:
    """Every drive letter MountedDevices names, whatever the device."""
    return "".join(sorted({m.group(1).upper() for name, _ in values if (m := _DOS_DEVICE.match(name or ""))}))


def letters_from_values(values) -> dict:
    """[(name, bytes)] of MountedDevices -> {("dos", signature, offset) | ("gpt", guid): "C"}."""
    out: dict = {}
    for name, data in values:
        m = _DOS_DEVICE.match(name or "")
        if not m or not isinstance(data, (bytes, bytearray)):
            continue
        letter = m.group(1).upper()
        if len(data) == 12:
            out[("dos", int.from_bytes(data[:4], "little"), int.from_bytes(data[4:12], "little"))] = letter
        elif len(data) == 24 and data[:8] == b"DMIO:ID:":
            out[("gpt", str(uuid.UUID(bytes_le=bytes(data[8:24]))))] = letter
    return out


def partition_key(scheme: str, disk_id: str, offset: str, part_uuid: str) -> Optional[tuple]:
    """A --partition's fields -> letters_from_values()'s key, or None (no partition table, an unreadable field)."""
    scheme = (scheme or "").lower()
    try:
        if scheme == "dos" and disk_id and offset:
            return ("dos", int(disk_id, 16), int(offset))
        if scheme == "gpt" and part_uuid:
            return ("gpt", str(uuid.UUID(part_uuid)))
    except ValueError:
        return None
    return None


def read_mounted_devices(system_hive: str) -> list:
    from Registry import Registry
    key = Registry.Registry(system_hive).open("MountedDevices")
    return [(v.name(), v.value()) for v in key.values()]


def main() -> None:
    p = argparse.ArgumentParser(description="Drive letters of a disk image's partitions, from SYSTEM's MountedDevices.")
    p.add_argument("system_hive")
    p.add_argument("--partition", action="append", default=[], metavar="ID,SCHEME,DISK_ID,OFFSET,PART_UUID")
    args = p.parse_args()
    try:
        values = read_mounted_devices(args.system_hive)
    except Exception as exc:  # no hive, no key: every partition unnamed
        print(f"{p.prog}: MountedDevices not read from {args.system_hive}: {exc}", file=sys.stderr)
        values = []
    letters = letters_from_values(values)
    for spec in args.partition:
        fields = (spec.split(",") + [""] * 5)[:5]
        key = partition_key(*fields[1:])
        print(f"{fields[0]}\t{letters.get(key, '') if key else ''}")
    print(f"*\t{used_letters(values)}")


if __name__ == "__main__":
    main()

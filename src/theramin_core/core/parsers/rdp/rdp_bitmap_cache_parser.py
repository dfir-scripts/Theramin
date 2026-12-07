#!/usr/bin/env python3
r"""
rdp_bitmap_cache_parser.py
==========================
The RDP client's bitmap cache (mstsc.exe, per user): what the remote screens this machine connected to looked
like, as 64x64 tiles the client kept to avoid fetching them again. It shows what a user (or an attacker moving on
from here) saw on another system: windows, consoles, file listings, text.

FILES (Users\<user>\AppData\Local\Microsoft\Terminal Server Client\Cache\):
  - Cache0000.bin, Cache0001.bin, ... (RDP 8 and later, Windows 8+ clients): the header "RDP8bmp\0" and a 4-byte
    version, then tiles, each a 12-byte header (two 4-byte cache keys, width and height, 2 bytes each) and
    width x height pixels of 4 bytes (B, G, R, unused), top row first.
  - bcache2.bmc (8 bpp), bcache22.bmc (16 bpp), bcache24.bmc (32 bpp) (older clients, Windows 7 and before):
    fixed-size slots of a 20-byte header (two keys, width, height, the data's length, flags) and room for a 64x64
    tile at that depth. Flag 0x08: the data is Interleaved RLE (below); else raw pixels, bottom row first. A tile
    less than 64 rows high leaves the rest of its slot as the previous tile there left it ("old data").
  The layouts are read from the files themselves; they aren't documented by Microsoft. Checked against ANSSI's
  BMC-Tools (bmc-tools.py, CeCILL 2.1, not copied here: run beside this to compare, see the tests).

DECODING: Interleaved RLE is RDP's own bitmap codec, decoded as [MS-RDPBCGR] 3.1.9's pseudo-code gives it (order
codes 2.2.9.1.1.3.1.2.4). 16 bpp is RGB565, widened by repeating each channel's top bits; 8 bpp uses the RDP
client's default palette (the 20 Windows system colours and a 3-3-2 colour cube, built below).

OUTPUT: one record per cache file (user, format, tiles, the images written), and the images themselves: each file's
tiles laid out in cache order, 64 per row, as PNG pages of at most 2,048 tiles (`<file>_collage_<n>.png`), and
every tile as its own PNG in `<file>_tiles.zip` (`<file>_<index>.png`, BMC-Tools' numbering). Tiles are pieces of
screens in the order the cache stored them, not whole screens: neighbouring tiles often fit together, but
reassembling a screen is by eye. Times: the cache file's modified time (the last session that wrote to it) as the
file system gives it; tiles have no time of their own.
"""
from __future__ import annotations

import argparse
import io
import json
import logging
import os
import re
import struct
import sys
import zipfile
import zlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator, Optional

log = logging.getLogger("rdp_bitmap_cache_parser")
SOURCE_TOOL = "rdp_bitmap_cache_parser.py"
TILE = 64
COLLAGE_COLUMNS = 64
COLLAGE_ROWS = 32  # 2,048 tiles a page: 4096 x 2048 pixels
BIN_MAGIC = b"RDP8bmp\x00"
BMC_DEPTH = {"bcache2.bmc": 1, "bcache22.bmc": 2, "bcache24.bmc": 4}  # bytes per pixel, by the file's name
_CACHE_NAME = re.compile(r"^(cache\d{4}\.bin|bcache\d*\.bmc)$", re.IGNORECASE)

# [MS-RDPBCGR] 2.2.9.1.1.3.1.2.4 order codes
REGULAR_BG_RUN, REGULAR_FG_RUN, REGULAR_FGBG_IMAGE, REGULAR_COLOR_RUN, REGULAR_COLOR_IMAGE = 0x0, 0x1, 0x2, 0x3, 0x4
LITE_SET_FG_FG_RUN, LITE_SET_FG_FGBG_IMAGE, LITE_DITHERED_RUN = 0xC, 0xD, 0xE
MEGA_MEGA_BG_RUN, MEGA_MEGA_FG_RUN, MEGA_MEGA_FGBG_IMAGE, MEGA_MEGA_COLOR_RUN = 0xF0, 0xF1, 0xF2, 0xF3
MEGA_MEGA_COLOR_IMAGE, MEGA_MEGA_SET_FG_RUN, MEGA_MEGA_SET_FGBG_IMAGE, MEGA_MEGA_DITHERED_RUN = 0xF4, 0xF6, 0xF7, 0xF8
SPECIAL_FGBG_1, SPECIAL_FGBG_2, WHITE, BLACK = 0xF9, 0xFA, 0xFD, 0xFE
MASK_SPECIAL_FGBG_1, MASK_SPECIAL_FGBG_2 = 0x03, 0x05
_REGULAR = {REGULAR_BG_RUN, REGULAR_FG_RUN, REGULAR_FGBG_IMAGE, REGULAR_COLOR_RUN, REGULAR_COLOR_IMAGE}
_LITE = {LITE_SET_FG_FG_RUN, LITE_SET_FG_FGBG_IMAGE, LITE_DITHERED_RUN}
_MEGA_MEGA = {MEGA_MEGA_BG_RUN, MEGA_MEGA_FG_RUN, MEGA_MEGA_FGBG_IMAGE, MEGA_MEGA_COLOR_RUN, MEGA_MEGA_COLOR_IMAGE,
              MEGA_MEGA_SET_FG_RUN, MEGA_MEGA_SET_FGBG_IMAGE, MEGA_MEGA_DITHERED_RUN}


class RleError(ValueError):
    pass


def _code_id(header: int) -> int:
    """The order's code: the whole byte for 0xF0-0xFF, the high nibble for lite orders (0xC-0xE), else the high
    3 bits (regular orders 0x0-0x4)."""
    if header >= 0xF0:
        return header
    if header >> 4 in _LITE:
        return header >> 4
    return header >> 5


def rle_decompress(src: bytes, width: int, height: int, bpp: int) -> bytes:
    """[MS-RDPBCGR] 3.1.9 RleDecompress: an Interleaved RLE stream -> width x height pixels of bpp bytes, in the
    stream's row order (bottom row first, as RDP sends bitmaps). Raises RleError on an order it doesn't know, a
    stream that ends inside an order, or one that writes past the bitmap."""
    row = width * bpp
    size = row * height
    dest = bytearray(size)
    d = 0
    p = 0
    end = len(src)
    white = b"\xff" * bpp
    black = b"\x00" * bpp
    fg = white
    insert_fg = False
    first_line = True

    def need(n):
        if p + n > end:
            raise RleError("the stream ends inside an order")

    def room(n):
        if d + n > size:
            raise RleError("an order writes past the bitmap")

    def xor(a: bytes, b: bytes) -> bytes:
        return bytes(x ^ y for x, y in zip(a, b))

    def fgbg(mask: int, bits: int):
        nonlocal d
        room(bits * bpp)
        for k in range(bits):
            on = mask & (1 << k)
            if first_line:
                dest[d:d + bpp] = fg if on else black
            else:
                above = bytes(dest[d - row:d - row + bpp])
                dest[d:d + bpp] = xor(above, fg) if on else above
            d += bpp

    while p < end:
        if first_line and d >= row:
            first_line = False
            insert_fg = False
        header = src[p]
        code = _code_id(header)
        # run length and the order header's size
        if code in (REGULAR_FGBG_IMAGE, LITE_SET_FG_FGBG_IMAGE):
            n = header & (0x1F if code == REGULAR_FGBG_IMAGE else 0x0F)
            if n == 0:
                need(2)
                run, p = src[p + 1] + 1, p + 2
            else:
                run, p = n * 8, p + 1
        elif code in _REGULAR:
            n = header & 0x1F
            if n == 0:
                need(2)
                run, p = src[p + 1] + 32, p + 2
            else:
                run, p = n, p + 1
        elif code in _LITE:
            n = header & 0x0F
            if n == 0:
                need(2)
                run, p = src[p + 1] + 16, p + 2
            else:
                run, p = n, p + 1
        elif code in _MEGA_MEGA:
            need(3)
            run, p = src[p + 1] | (src[p + 2] << 8), p + 3
        elif code in (SPECIAL_FGBG_1, SPECIAL_FGBG_2, WHITE, BLACK):
            run, p = 0, p + 1
        else:
            raise RleError(f"unknown order 0x{header:02X}")

        if code in (REGULAR_BG_RUN, MEGA_MEGA_BG_RUN):
            room(run * bpp)
            if insert_fg and run:
                dest[d:d + bpp] = fg if first_line else xor(bytes(dest[d - row:d - row + bpp]), fg)
                d += bpp
                run -= 1
            if first_line:
                d += run * bpp  # already black
            else:
                for _ in range(run):  # byte by byte: a run can read what it just wrote, a row back
                    dest[d:d + bpp] = dest[d - row:d - row + bpp]
                    d += bpp
            insert_fg = True
            continue
        insert_fg = False
        if code in (REGULAR_FG_RUN, MEGA_MEGA_FG_RUN, LITE_SET_FG_FG_RUN, MEGA_MEGA_SET_FG_RUN):
            if code in (LITE_SET_FG_FG_RUN, MEGA_MEGA_SET_FG_RUN):
                need(bpp)
                fg, p = bytes(src[p:p + bpp]), p + bpp
            room(run * bpp)
            for _ in range(run):
                dest[d:d + bpp] = fg if first_line else xor(bytes(dest[d - row:d - row + bpp]), fg)
                d += bpp
        elif code in (LITE_DITHERED_RUN, MEGA_MEGA_DITHERED_RUN):
            need(2 * bpp)
            pair, p = bytes(src[p:p + 2 * bpp]), p + 2 * bpp
            room(run * 2 * bpp)
            dest[d:d + run * 2 * bpp] = pair * run
            d += run * 2 * bpp
        elif code in (REGULAR_COLOR_RUN, MEGA_MEGA_COLOR_RUN):
            need(bpp)
            px, p = bytes(src[p:p + bpp]), p + bpp
            room(run * bpp)
            dest[d:d + run * bpp] = px * run
            d += run * bpp
        elif code in (REGULAR_FGBG_IMAGE, MEGA_MEGA_FGBG_IMAGE, LITE_SET_FG_FGBG_IMAGE, MEGA_MEGA_SET_FGBG_IMAGE):
            if code in (LITE_SET_FG_FGBG_IMAGE, MEGA_MEGA_SET_FGBG_IMAGE):
                need(bpp)
                fg, p = bytes(src[p:p + bpp]), p + bpp
            while run > 0:
                need(1)
                mask, p = src[p], p + 1
                fgbg(mask, min(run, 8))
                run -= 8
        elif code in (REGULAR_COLOR_IMAGE, MEGA_MEGA_COLOR_IMAGE):
            n = run * bpp  # the spec's runLength * GetColorDepth(): its depth in bytes here
            need(n)
            room(n)
            dest[d:d + n] = src[p:p + n]
            p += n
            d += n
        elif code == SPECIAL_FGBG_1:
            fgbg(MASK_SPECIAL_FGBG_1, 8)
        elif code == SPECIAL_FGBG_2:
            fgbg(MASK_SPECIAL_FGBG_2, 8)
        elif code == WHITE:
            room(bpp)
            dest[d:d + bpp] = white
            d += bpp
        elif code == BLACK:
            room(bpp)
            d += bpp
    if d != size:
        raise RleError(f"the stream gave {d // bpp} of {width * height} pixels")
    return bytes(dest)


# --- pixels -> BGRA (4 bytes a pixel, the row order kept) ------------------------------------------------------

def _palette() -> list[bytes]:
    """The 8 bpp palette, BGRA: the 20 Windows system colours at 0-9 and 246-255, a 3-3-2 cube between (blue in
    4 levels of 64, green and red in 8 of 32, from the index's bits)."""
    low = [(0, 0, 0), (128, 0, 0), (0, 128, 0), (128, 128, 0), (0, 0, 128), (128, 0, 128), (0, 128, 128),
           (192, 192, 192), (192, 220, 192), (166, 202, 240)]  # RGB
    high = [(255, 251, 240), (160, 160, 164), (128, 128, 128), (255, 0, 0), (0, 255, 0), (255, 255, 0),
            (0, 0, 255), (255, 0, 255), (0, 255, 255), (255, 255, 255)]
    pal = []
    for i in range(256):
        if i < 10:
            r, g, b = low[i]
        elif i >= 246:
            r, g, b = high[i - 246]
        else:
            r, g, b = (i & 7) * 32, ((i >> 3) & 7) * 32, (i >> 6) * 64
        pal.append(bytes((b, g, r, 255)))
    return pal


PALETTE = _palette()
_RGB565 = None


def to_bgra(pixels: bytes, bpp: int) -> bytes:
    """Raw pixels at 1, 2, 3 or 4 bytes each -> BGRA, alpha 255."""
    global _RGB565
    if bpp == 4:
        out = bytearray(pixels)
        out[3::4] = b"\xff" * (len(pixels) // 4)
        return bytes(out)
    if bpp == 3:
        out = bytearray(len(pixels) // 3 * 4)
        out[0::4], out[1::4], out[2::4] = pixels[0::3], pixels[1::3], pixels[2::3]
        out[3::4] = b"\xff" * (len(pixels) // 3)
        return bytes(out)
    if bpp == 2:
        if _RGB565 is None:
            def wide(v):
                r, g, b = (v >> 11) & 0x1F, (v >> 5) & 0x3F, v & 0x1F
                return bytes(((b << 3) | (b >> 2), (g << 2) | (g >> 4), (r << 3) | (r >> 2), 255))
            _RGB565 = [wide(v) for v in range(65536)]
        return b"".join(_RGB565[v] for v in struct.unpack(f"<{len(pixels) // 2}H", pixels))
    return b"".join(PALETTE[v] for v in pixels)


# --- cache files -> tiles ---------------------------------------------------------------------------------------

def read_bin(data: bytes) -> tuple[dict, list[dict]]:
    """A Cache????.bin: ({"version"}, tiles). Each tile: index, keys, width, height, bgra (bottom row first)."""
    version = struct.unpack_from("<L", data, 8)[0] if len(data) >= 12 else None
    tiles, p, problems = [], 12, []
    while p + 12 <= len(data):
        key1, key2, w, h = struct.unpack_from("<LLHH", data, p)
        n = w * h * 4
        if not (0 < w <= TILE and 0 < h <= TILE) or p + 12 + n > len(data):
            problems.append(f"stopped at byte {p}: a tile header {w}x{h} that doesn't fit")
            break
        px = data[p + 12:p + 12 + n]
        rows = [px[r * w * 4:(r + 1) * w * 4] for r in range(h)]
        tiles.append({"index": len(tiles), "key1": key1, "key2": key2, "width": w, "height": h,
                      "bgra": to_bgra(b"".join(reversed(rows)), 4)})
        p += 12 + n
    return {"version": version, "problems": problems}, tiles


def read_bmc(data: bytes, name: str) -> tuple[dict, list[dict]]:
    """A bcache*.bmc: ({"bpp", ...}, tiles). The depth from the file's name, else from the first raw tile."""
    bpp = BMC_DEPTH.get(name.lower())
    if bpp is None:  # a renamed file: the first raw tile's length / pixels
        p = 0
        while p + 20 <= len(data):
            _k1, _k2, w, h, length, flags = struct.unpack_from("<LLHHLL", data, p)
            if w and h and not flags & 0x08 and length % (w * h) == 0 and length // (w * h) in (1, 2, 3, 4):
                bpp = length // (w * h)
                break
            if not (w and h):
                break
            p += 20 + length  # a guess at the slot: only to reach a raw tile
    if bpp is None:
        return {"bpp": None, "problems": ["the colour depth isn't known (not named bcache2/22/24.bmc, no raw tile)"]}, []
    slot = 20 + TILE * TILE * bpp
    tiles, problems, old = [], [], 0
    for p in range(0, len(data) - 20 + 1, slot):
        key1, key2, w, h, length, flags = struct.unpack_from("<LLHHLL", data, p)
        if not (0 < w <= TILE and 0 < h <= TILE):
            if any(data[p:p + 20]):
                problems.append(f"slot at byte {p}: a header {w}x{h}, skipped")
            continue
        body = data[p + 20:p + 20 + min(length, slot - 20)]
        tile = {"index": len(tiles), "key1": key1, "key2": key2, "width": w, "height": h,
                "compressed": bool(flags & 0x08)}
        try:
            if flags & 0x08:
                tile["bgra"] = to_bgra(rle_decompress(body, w, h, bpp), bpp)
            else:
                if length != w * h * bpp:
                    raise RleError(f"{length} bytes for {w}x{h} at {bpp} bytes a pixel")
                tile["bgra"] = to_bgra(body, bpp)
                if h < TILE:  # the slot's rest: what an earlier, taller tile there left
                    rest = data[p + 20 + length:p + slot]
                    if any(rest):
                        tile["old_bgra"] = to_bgra(rest[:len(rest) // (w * bpp) * w * bpp], bpp)
                        old += 1
        except RleError as exc:
            problems.append(f"tile {len(tiles)} (slot at byte {p}): {exc}")
            continue
        tiles.append(tile)
    return {"bpp": bpp * 8, "old_data_tiles": old, "problems": problems}, tiles


# --- PNG ------------------------------------------------------------------------------------------------------

def png(width: int, height: int, bgra_bottom_up: bytes) -> bytes:
    """An RGBA PNG from BGRA rows, bottom row first."""
    stride = width * 4
    raw = bytearray()
    for r in range(height - 1, -1, -1):
        line = bytearray(bgra_bottom_up[r * stride:(r + 1) * stride])
        line[0::4], line[2::4] = line[2::4], line[0::4]
        raw += b"\x00" + line

    def chunk(kind, body):
        return struct.pack(">L", len(body)) + kind + body + struct.pack(">L", zlib.crc32(kind + body) & 0xFFFFFFFF)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">LLBBBBB", width, height, 8, 6, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(bytes(raw), 6)) + chunk(b"IEND", b""))


def collage(tiles: list[dict]) -> bytes:
    """Tiles in order, COLLAGE_COLUMNS a row, each in a 64x64 cell (smaller tiles at its bottom left, the rest
    grey); a PNG."""
    cols = min(COLLAGE_COLUMNS, len(tiles))
    rows = (len(tiles) + cols - 1) // cols
    W, H = cols * TILE, rows * TILE
    canvas = bytearray(b"\x40\x40\x40\xff" * (W * H))  # bottom-up, as the tiles
    for i, t in enumerate(tiles):
        cx, cy = i % cols, rows - 1 - i // cols  # cell row counted from the bottom
        w = t["width"]
        for r in range(t["height"]):
            o = ((cy * TILE + r) * W + cx * TILE) * 4
            canvas[o:o + w * 4] = t["bgra"][r * w * 4:(r + 1) * w * 4]
    return png(W, H, bytes(canvas))


# --- files, users, records ----------------------------------------------------------------------------------

def find_caches(users_dir: Path) -> Iterator[tuple[str, Path]]:
    """(user, cache file) under Users\\*\\AppData\\Local\\Microsoft\\Terminal Server Client\\Cache, any case."""
    def child(folder: Path, name: str) -> Optional[Path]:
        try:
            for e in os.scandir(folder):
                if e.name.lower() == name and e.is_dir(follow_symlinks=False):
                    return Path(e.path)
        except OSError:
            return None
        return None
    try:
        profiles = [e for e in os.scandir(users_dir) if e.is_dir(follow_symlinks=False)]
    except OSError:
        return
    for prof in sorted(profiles, key=lambda e: e.name.lower()):
        cur = Path(prof.path)
        for part in ("appdata", "local", "microsoft", "terminal server client", "cache"):
            cur = child(cur, part)
            if cur is None:
                break
        if cur is None:
            continue
        for e in sorted(os.scandir(cur), key=lambda e: e.name.lower()):
            if e.is_file(follow_symlinks=False) and _CACHE_NAME.match(e.name):
                yield prof.name, Path(e.path)


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def parse_file(path: Path) -> tuple[dict, list[dict]]:
    data = path.read_bytes()
    if data.startswith(BIN_MAGIC):
        info, tiles = read_bin(data)
        info["format"] = "RDP8 cache (.bin)"
        info["bpp"] = 32
    elif path.name.lower().endswith(".bmc"):
        info, tiles = read_bmc(data, path.name)
        info["format"] = "bitmap cache (.bmc)"
    else:
        return {"format": None, "problems": ["not RDP8bmp and not a .bmc"]}, []
    return info, tiles


def write_images(name: str, tiles: list[dict], out_dir: Path, tile_zip: bool = True) -> dict:
    """The collage pages and the tiles' zip for one cache file under out_dir; their paths (relative names)."""
    out_dir.mkdir(parents=True, exist_ok=True)
    pages, per = [], COLLAGE_COLUMNS * COLLAGE_ROWS
    for n, start in enumerate(range(0, len(tiles), per)):
        f = out_dir / f"{name}_collage_{n:02d}.png"
        f.write_bytes(collage(tiles[start:start + per]))
        pages.append(f.name)
    out = {"collages": pages}
    if tile_zip and tiles:
        z = out_dir / f"{name}_tiles.zip"
        tmp = z.with_suffix(".zip.new")
        with zipfile.ZipFile(tmp, "w", zipfile.ZIP_STORED) as zf:  # PNG is compressed already
            for t in tiles:
                zf.writestr(f"{name}_{t['index']:04d}.png", png(t["width"], t["height"], t["bgra"]))
                if t.get("old_bgra"):
                    h = len(t["old_bgra"]) // (t["width"] * 4)
                    zf.writestr(f"{name}_old_{t['index']:04d}.png", png(t["width"], h, t["old_bgra"]))
        os.replace(tmp, z)
        out["tiles_zip"] = z.name
    return out


def _solid(t: dict) -> bool:
    px = t["bgra"][:4]
    return t["bgra"] == px * (len(t["bgra"]) // 4)


def run(users_dir: Optional[Path], files: list[tuple[str, Path]], image_dir: Optional[Path],
        computer_name=None, tile_zip: bool = True) -> tuple[list[dict], dict]:
    found = list(find_caches(users_dir)) if users_dir else []
    found += files
    records, stats = [], {"files": 0, "tiles": 0}
    for user, path in found:
        try:
            st = path.stat()
            info, tiles = parse_file(path)
        except OSError as exc:
            log.warning("%s: %s", path, exc)
            continue
        data = {"user": user, "file": path.name, "path": str(path), "size": st.st_size, **info,
                "tiles": len(tiles), "solid_tiles": sum(1 for t in tiles if _solid(t)),
                "compressed_tiles": sum(1 for t in tiles if t.get("compressed"))}
        if image_dir is not None and tiles:
            folder = image_dir / re.sub(r"[^A-Za-z0-9._ -]", "_", user)
            imgs = write_images(path.name, tiles, folder, tile_zip)
            data["image_folder"] = str(folder)
            data.update(imgs)
        for p in info.get("problems") or []:
            log.warning("%s: %s", path, p)
        records.append({"timestamp": _iso(st.st_mtime), "timestamp_desc": "Cache file modified",
                        "kind": "file", "artifact_type": "rdp_bitmap_cache:file", "computer_name": computer_name,
                        "user": user, "source_tool": SOURCE_TOOL, "source_path": str(path), "data": data})
        stats["files"] += 1
        stats["tiles"] += len(tiles)
    return records, stats


def main() -> None:
    ap = argparse.ArgumentParser(description="The RDP client's bitmap cache (Cache????.bin, bcache*.bmc): tiles of "
                                             "remote screens, as PNG collages and a zip of tiles, and a record per file.")
    ap.add_argument("--users-dir", type=Path, default=None, help="The volume's Users folder")
    ap.add_argument("--file", type=Path, action="append", default=[], help="A cache file (user unknown)")
    ap.add_argument("--image-dir", type=Path, default=None, help="Where the PNGs go (a folder per user); none: no images")
    ap.add_argument("--no-tiles", action="store_true", help="Collages only, no zip of single tiles")
    ap.add_argument("-o", "--output", type=Path, default=None)
    ap.add_argument("--comp-name", default=None)
    args = ap.parse_args()
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s: %(message)s", stream=sys.stderr)
    records, stats = run(args.users_dir, [("", f) for f in args.file], args.image_dir, args.comp_name,
                         not args.no_tiles)
    out = open(args.output, "w") if args.output else sys.stdout
    try:
        for rec in records:
            out.write(json.dumps(rec) + "\n")
    finally:
        if args.output:
            out.close()
    name = Path(sys.argv[0]).name
    where = args.output or "stdout"
    print(f"{name}: {stats['files']} cache file(s), {stats['tiles']} tiles -> {where}" if stats["files"]
          else f"{name}: no RDP bitmap cache found -> {where}", file=sys.stderr)


if __name__ == "__main__":
    main()

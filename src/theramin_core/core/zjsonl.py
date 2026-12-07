"""JSONL kept compressed: `<name>.jsonl.zst`, zstd's seekable format.

Post-processing compresses a theramin host folder's parser output and writes Normalized/ compressed (testpc01:
815 MB of parser JSONL -> 24 MB, Normalized/ 1.5 GB -> 72 MB). Every reader of those files goes through here, so a
plain `.jsonl` and its `.jsonl.zst` read the same.

The format (zstd's contrib/seekable_format): independent zstd frames of about FRAME_BYTES of text each, every one
ending at a line end, then a skippable frame holding the seek table (each frame's compressed and decompressed size).
Any zstd decompresses it (`zstd -d`, DuckDB's read_json); the table lets a reader start at any frame, so the case
server's JSONL pages open at a byte offset and normalize.py splits a file between worker processes, as with plain
files. Offsets here are always offsets in the decompressed text. A .zst without the table (made by hand) is read
from its start.

A plain file and its .zst beside it: the plain one is the newer (a parser re-run, an IIS or memory option adding to a
host folder), so it is read and the .zst ignored (`pick`); compressing it then replaces the .zst.
"""
from __future__ import annotations

import hashlib
import io
import os
import struct
from contextlib import contextmanager
from pathlib import Path
from typing import BinaryIO, Iterable, Iterator, Optional

try:
    import zstandard
except ImportError:  # reading plain files still works; compressing or reading .zst raises
    zstandard = None

SUFFIX = ".zst"
LEVEL = 3
FRAME_BYTES = 4 << 20
SKIPPABLE_MAGIC = 0x184D2A5E
SEEKABLE_MAGIC = 0x8F92EAB1
_FOOTER = struct.Struct("<IBI")  # number of frames, descriptor, seekable magic
# What reading a damaged file raises: JSONDecodeError and UnicodeDecodeError are ValueErrors; a damaged .zst
READ_ERRORS = (OSError, ValueError, RuntimeError) + ((zstandard.ZstdError,) if zstandard is not None else ())


def _zstd():
    if zstandard is None:
        raise RuntimeError("the zstandard module is missing (pip install zstandard into /opt/venv)")
    return zstandard


def is_zst(path) -> bool:
    return str(path).lower().endswith(SUFFIX)


def plain_name(name: str) -> str:
    """`x.jsonl.zst` -> `x.jsonl`; anything else unchanged."""
    return name[: -len(SUFFIX)] if name.lower().endswith(SUFFIX) else name


def plain_path(path: Path) -> Path:
    return path.with_name(plain_name(path.name))


def is_jsonl_name(name: str) -> bool:
    return plain_name(name).lower().endswith(".jsonl")


def pick(paths: Iterable[Path]) -> list[Path]:
    """paths with every .zst dropped whose plain file is also there (the plain one is newer), order kept."""
    paths = list(paths)
    plain = {str(p) for p in paths if not is_zst(p)}
    return [p for p in paths if not (is_zst(p) and str(plain_path(p)) in plain)]


def jsonl_files(folder: Path) -> list[Path]:
    """folder's *.jsonl and *.jsonl.zst (not below it), sorted by plain name, plain files over their .zst."""
    try:
        found = [p for p in folder.iterdir() if p.is_file() and is_jsonl_name(p.name)]
    except OSError:
        return []
    return sorted(pick(found), key=lambda p: plain_name(p.name))


# ---------------------------------------------------------------------------
# Writing
# ---------------------------------------------------------------------------

class SeekableWriter(io.RawIOBase):
    """Bytes written become frames of about frame_bytes, cut after a line end (a single line longer than that is
    one frame of its own); close() writes the seek table and closes `out` unless keep_open."""

    def __init__(self, out: BinaryIO, level: int = LEVEL, frame_bytes: Optional[int] = None, keep_open: bool = False):
        super().__init__()
        self._out = out
        self._cctx = _zstd().ZstdCompressor(level=level, write_checksum=True, write_content_size=True)
        self._frame_bytes = frame_bytes or FRAME_BYTES
        self._buf = bytearray()
        self._keep_open = keep_open
        self.frames: list[tuple[int, int]] = []  # (compressed, decompressed) sizes

    def writable(self) -> bool:
        return True

    def write(self, data) -> int:
        if isinstance(data, str):
            data = data.encode("utf-8", "surrogateescape")
        self._buf += data
        while len(self._buf) >= self._frame_bytes:
            cut = self._buf.rfind(b"\n", 0, self._frame_bytes)
            if cut < 0:
                cut = self._buf.find(b"\n", self._frame_bytes)
                if cut < 0:
                    break  # one line longer than a frame, not finished yet
            self._frame(cut + 1)
        return len(data)

    def _frame(self, n: int) -> None:
        chunk = bytes(self._buf[:n])
        del self._buf[:n]
        comp = self._cctx.compress(chunk)
        self._out.write(comp)
        self.frames.append((len(comp), len(chunk)))

    def close(self) -> None:
        if self.closed:
            return
        if self._buf:
            self._frame(len(self._buf))
        self._out.write(seek_table_bytes(self.frames))
        if not self._keep_open:
            self._out.close()
        super().close()


def seek_table_bytes(frames: list[tuple[int, int]]) -> bytes:
    body = b"".join(struct.pack("<II", c, d) for c, d in frames) + _FOOTER.pack(len(frames), 0, SEEKABLE_MAGIC)
    return struct.pack("<II", SKIPPABLE_MAGIC, len(body)) + body


def concat(parts: list[Path], out_path: Path) -> None:
    """Seekable .zst files joined into one (their frames, one seek table): normalize.py's worker parts."""
    frames: list[tuple[int, int]] = []
    with open(out_path, "wb") as out:
        for part in parts:
            table = seek_table(part)
            if table is None:
                raise ValueError(f"{part}: no seek table")
            end = sum(c for c, _ in table)
            with open(part, "rb") as src:
                left = end
                while left:
                    b = src.read(min(left, 16 << 20))
                    if not b:
                        raise ValueError(f"{part}: shorter than its seek table")
                    out.write(b)
                    left -= len(b)
            frames += table
        out.write(seek_table_bytes(frames))


def compress_file(src: Path, level: int = LEVEL) -> tuple[int, int]:
    """src -> src.zst beside it (via .zst.new): read back and compared (size and SHA-256 of the text) before the
    rename, the original's mtime kept, then src deleted. (bytes in, bytes out)."""
    dst = src.with_name(src.name + SUFFIX)
    tmp = src.with_name(src.name + SUFFIX + ".new")
    st = src.stat()
    h_in = hashlib.sha256()
    try:
        with open(src, "rb") as f, SeekableWriter(open(tmp, "wb"), level=level) as w:
            while True:
                b = f.read(1 << 20)
                if not b:
                    break
                h_in.update(b)
                w.write(b)
        h_out, n = hashlib.sha256(), 0
        with open_binary(tmp, compressed=True) as f:
            while True:
                b = f.read(1 << 20)
                if not b:
                    break
                h_out.update(b)
                n += len(b)
        if n != st.st_size or h_out.digest() != h_in.digest():
            raise ValueError(f"{tmp}: reads back differently from {src}")
        if src.stat().st_mtime != st.st_mtime or src.stat().st_size != st.st_size:
            raise ValueError(f"{src} changed while it was compressed")
        os.utime(tmp, ns=(st.st_atime_ns, st.st_mtime_ns))
        os.replace(tmp, dst)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    src.unlink()
    return st.st_size, dst.stat().st_size


# ---------------------------------------------------------------------------
# Reading
# ---------------------------------------------------------------------------

def seek_table(path: Path) -> Optional[list[tuple[int, int]]]:
    """[(compressed, decompressed)] per frame, or None when the file has no seek table."""
    try:
        with open(path, "rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            if size < 8 + _FOOTER.size:
                return None
            f.seek(size - _FOOTER.size)
            count, desc, magic = _FOOTER.unpack(f.read(_FOOTER.size))
            if magic != SEEKABLE_MAGIC or desc & 0x7C:
                return None
            entry = 12 if desc & 0x80 else 8
            body = count * entry + _FOOTER.size
            if size < body + 8:
                return None
            f.seek(size - body - 8)
            skip_magic, length = struct.unpack("<II", f.read(8))
            if skip_magic != SKIPPABLE_MAGIC or length != body:
                return None
            raw = f.read(count * entry)
    except OSError:
        return None
    return [struct.unpack_from("<II", raw, i * entry) for i in range(count)]


def frame_offsets(path: Path) -> Optional[list[tuple[int, int, int]]]:
    """[(compressed offset, decompressed offset, decompressed size)] per frame, or None (no seek table)."""
    table = seek_table(path)
    if table is None:
        return None
    out, c, d = [], 0, 0
    for cs, ds in table:
        out.append((c, d, ds))
        c += cs
        d += ds
    return out


def size(path: Path) -> int:
    """The decompressed size (a plain file's size)."""
    if not is_zst(path):
        return path.stat().st_size
    table = seek_table(path)
    if table is not None:
        return sum(d for _, d in table)
    n = 0
    with open_binary(path) as f:
        while True:
            b = f.read(1 << 20)
            if not b:
                return n
            n += len(b)


class _Skip(io.RawIOBase):
    """A decompressing stream that starts `skip` bytes in."""

    def __init__(self, raw, skip: int):
        super().__init__()
        self._raw = raw
        self._skip = skip

    def readable(self) -> bool:
        return True

    def readinto(self, b) -> int:
        while self._skip:
            junk = self._raw.read(min(self._skip, 1 << 20))
            if not junk:
                self._skip = 0
                break
            self._skip -= len(junk)
        data = self._raw.read(len(b))
        b[:len(data)] = data
        return len(data)

    def close(self) -> None:
        self._raw.close()
        super().close()


@contextmanager
def open_binary(path: Path, offset: int = 0, compressed: Optional[bool] = None) -> Iterator[BinaryIO]:
    """The file's text as bytes from `offset` (decompressed), a buffered stream: read(), iteration by line.
    compressed: by the name (.zst) unless given."""
    path = Path(path)
    if not (is_zst(path) if compressed is None else compressed):
        f = open(path, "rb")
        try:
            f.seek(offset)
            yield f
        finally:
            f.close()
        return
    fh = open(path, "rb")
    try:
        start_c = start_d = 0
        frames = frame_offsets(path)
        if frames:
            for c, d, ds in frames:
                if d + ds > offset:
                    start_c, start_d = c, d
                    break
            else:  # at or past the end: start at the seek table, which decompresses to nothing
                start_c, start_d = frames[-1][0] + seek_table(path)[-1][0], offset
        fh.seek(start_c)
        reader = _zstd().ZstdDecompressor().stream_reader(fh, read_across_frames=True, closefd=False)
        with io.BufferedReader(_Skip(reader, max(0, offset - start_d)), 1 << 20) as f:
            yield f
    finally:
        fh.close()


@contextmanager
def open_text(path: Path) -> Iterator[io.TextIOWrapper]:
    """The file as text, as open(path, "r", encoding="utf-8", errors="surrogateescape") reads a plain one."""
    path = Path(path)
    if not is_zst(path):
        with open(path, "r", encoding="utf-8", errors="surrogateescape") as f:
            yield f
        return
    with open_binary(path) as b:
        with io.TextIOWrapper(b, encoding="utf-8", errors="surrogateescape") as f:
            yield f


def read_range(path: Path, start: int, end: int) -> bytes:
    """Decompressed bytes [start, end)."""
    with open_binary(path, start) as f:
        return f.read(end - start)


def frame_spans(path: Path, chunk_bytes: int) -> Optional[list[tuple[int, int]]]:
    """(start, end) decompressed ranges of whole frames, each about chunk_bytes or more (frames end at line ends,
    so every range does), or None when the file has no seek table."""
    frames = frame_offsets(path)
    if frames is None:
        return None
    spans: list[tuple[int, int]] = []
    start = end = 0
    for _, d, ds in frames:
        end = d + ds
        if end - start >= chunk_bytes:
            spans.append((start, end))
            start = end
    if end > start or not spans:
        spans.append((start, end))
    return spans

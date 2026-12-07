"""Two processors on one case (docs/GUIDE.md, "Several machines").

- **The case's post-processing lock**: `<case>/.theramin-postprocess.lock`, one post-processing run of a case at a time
  on any machine sharing the case folder. Every run rebuilds the whole case summary from every host's DuckDB file: two
  runs finishing close together could otherwise write a summary built before the other's host was in it, over a newer
  one. Each host's own steps (normalize, its DuckDB file, its ClickHouse rows) don't need it; the run holds it start to
  end anyway (simple, and post-processing is the short part: the parsers, the long part, run without it). Made with an
  exclusive create (atomic on SMB as locally), holding the machine, PID and start time; its time is touched every
  HEARTBEAT_SECONDS by the holder, so a lock not touched for STALE_SECONDS is a run that died (power, kill -9, a
  machine gone): taken over. A lock this machine's dead process left is taken over at once.
  Not covered: two waiters taking over the same dead lock at the same moment -- the window is one stat() after five
  minutes of a dead holder; the worst outcome is two summary builds at once, each written whole (.new + rename).
  The machine-wide flock (postprocess.acquire_lock) stays: it limits the memory one machine's runs use.
- **A source claimed**: option 3 claims each source (image, zip, collection) before it mounts it, with an exclusive
  create of `<case>/.theramin-claims/<hash of the source's path>.json` (machine, theramin's PID, start, the source),
  touched at each step and removed when that source is done (or on exit). Two machines given the same folder of
  images then never mount the same one: the second finds the claim and moves on. Stale as a host marker is. Not
  covered, as for the case lock: two runs taking over the same dead claim at the same moment.
- **A host being processed**: theramin marks `<host>/.theramin-processing` (machine, PID, start) while its parsers run
  and touches it at each step; a post-processing run of the whole case (option 6) leaves such a host out and says
  so, instead of normalizing a folder another machine is still writing. Stale after HOST_STALE_SECONDS untouched (a step
  can take an hour on a large image), or at once when it is this machine's and its process is gone.
"""
from __future__ import annotations

import hashlib
import json
import os
import socket
import sys
import threading
import time
from pathlib import Path
from typing import Callable, Optional

LOCK_NAME = ".theramin-postprocess.lock"
HOST_MARKER = ".theramin-processing"
HEARTBEAT_SECONDS = 30
STALE_SECONDS = 300
HOST_STALE_SECONDS = 6 * 3600
CLAIMS_DIR = ".theramin-claims"
WAIT_NOTE_SECONDS = 60


def machine() -> str:
    return socket.gethostname() or "unknown"


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True   # another user's (root's) process: alive
    return True


def read_owner(path: Path) -> Optional[dict]:
    """{"machine", "pid", "started", "age"} of a lock or marker file (age: seconds since its last touch); None when
    there is none. A file whose content can't be read still counts (age only)."""
    try:
        st = path.stat()
    except FileNotFoundError:
        return None
    try:
        info = json.loads(path.read_text(encoding="utf-8") or "{}")
    except (OSError, ValueError):
        info = {}
    if not isinstance(info, dict):
        info = {}
    info["age"] = max(0.0, time.time() - st.st_mtime)
    return info


def dead(info: dict, stale_seconds: float) -> bool:
    """Not touched for stale_seconds, or this machine's and its process is gone."""
    if info.get("age", 0) > stale_seconds:
        return True
    if info.get("machine") == machine() and isinstance(info.get("pid"), int):
        return not _alive(info["pid"])
    return False


def describe(info: dict) -> str:
    who = f"{info.get('machine') or 'another machine'}"
    if info.get("pid"):
        who += f" (PID {info['pid']})"
    return who + (f", since {info['started']}" if info.get("started") else "")


class CaseLock:
    """with CaseLock(case_dir): one post-processing run of this case at a time, on every machine."""

    def __init__(self, case_dir: Path, note: Optional[Callable[[str], None]] = None):
        self.path = Path(case_dir) / LOCK_NAME
        self.note = note or (lambda msg: print(msg, file=sys.stderr, flush=True))
        self.token = f"{machine()}:{os.getpid()}:{time.time_ns()}"
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self.lost = False

    def _try(self) -> bool:
        try:
            fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
        except FileExistsError:
            return False
        try:
            os.write(fd, json.dumps({"machine": machine(), "pid": os.getpid(), "token": self.token,
                                     "started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}).encode())
        finally:
            os.close(fd)
        return True

    def _mine(self) -> bool:
        info = read_owner(self.path)
        return bool(info) and info.get("token") == self.token

    def acquire(self) -> "CaseLock":
        started = time.monotonic()
        next_note = None
        while not self._try():
            info = read_owner(self.path)
            if info is None:
                continue   # released between the two calls
            if dead(info, STALE_SECONDS):
                self.note(f"case lock: {describe(info)} stopped without releasing it (untouched {info['age']:.0f} s): taken over")
                try:
                    self.path.unlink()
                except FileNotFoundError:
                    pass
                continue
            if next_note is None:
                self.note(f"waiting: {describe(info)} is post-processing this case ({self.path.parent.name}); "
                          "this run starts when it ends")
                next_note = time.monotonic() + WAIT_NOTE_SECONDS
            elif time.monotonic() >= next_note:
                self.note(f"still waiting for {describe(info)} ({(time.monotonic() - started) / 60:.0f} min)")
                next_note += WAIT_NOTE_SECONDS
            time.sleep(1)
        if next_note is not None:
            self.note(f"case lock: waited {time.monotonic() - started:.0f} s, starting")
        self._thread = threading.Thread(target=self._beat, name="case-lock-heartbeat", daemon=True)
        self._thread.start()
        return self

    def _beat(self) -> None:
        while not self._stop.wait(HEARTBEAT_SECONDS):
            if not self._mine():
                self.lost = True
                self.note(f"case lock {self.path} is no longer this run's (taken over as stale?): its summary may be built "
                          "at the same time as another machine's")
                return
            try:
                os.utime(self.path)
            except OSError:
                pass

    def release(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=5)
        if self._mine():
            try:
                self.path.unlink()
            except FileNotFoundError:
                pass

    def __enter__(self) -> "CaseLock":
        return self.acquire()

    def __exit__(self, *exc) -> None:
        self.release()


def host_in_progress(host_dir: Path) -> Optional[dict]:
    """The owner of a live `.theramin-processing` marker in the host folder (its parsers running somewhere), else None
    (none, or stale)."""
    info = read_owner(Path(host_dir) / HOST_MARKER)
    if info is None or dead(info, HOST_STALE_SECONDS):
        return None
    return info


def claim_path(case_dir: Path, source: str) -> Path:
    """Where a source's claim is kept: one file per source path (as option 3 names it, without a trailing /)."""
    key = os.path.normpath(source.rstrip("/") or "/")
    name = hashlib.sha256(key.encode("utf-8", "surrogateescape")).hexdigest()[:32] + ".json"
    return Path(case_dir) / CLAIMS_DIR / name


def claim_source(case_dir: Path, source: str, pid: int) -> tuple[Optional[Path], Optional[dict]]:
    """(the claim file, None) when this run now holds the source; (None, its holder) when another live run does. A
    claim whose run died (its machine's process gone, or untouched for HOST_STALE_SECONDS) is taken over."""
    path = claim_path(case_dir, source)
    for _ in range(3):
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
        except FileNotFoundError:     # the folder removed by a run that released the last claim: made again
            continue
        except FileExistsError:
            info = read_owner(path)
            if info is not None and not dead(info, HOST_STALE_SECONDS):
                return None, info
            try:
                path.unlink()
            except FileNotFoundError:
                pass
            continue
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump({"machine": machine(), "pid": pid, "source": source,
                       "started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}, f)
        return path, None
    return None, read_owner(path) or {}


def main(argv: Optional[list] = None) -> int:
    """python -m theramin_core.core.case_lock claim CASE SOURCE PID: prints the claim file (exit 0), or who holds
    the source (exit 1)."""
    args = sys.argv[1:] if argv is None else argv
    if len(args) == 4 and args[0] == "claim":
        path, holder = claim_source(Path(args[1]), args[2], int(args[3]))
        if path is not None:
            print(path)
            return 0
        print(describe(holder or {}))
        return 1
    print("usage: case_lock.py claim CASE SOURCE PID", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())

"""Files under a folder of a mounted image, as Path.rglob gives them, but going on past what can't be read.

A damaged image (bad or missing sectors, an image cut short, a file ntfs-3g can't read) answers some reads with
OSError [Errno 5] Input/output error. Path.rglob and Path.is_file raise it, so one such folder or file stopped a whole
parser (LNK, jump lists ...) with a traceback and nothing written. walk_files skips what can't be read, logs it
("Could not read <path>: ..."), and counts it in `skipped`, so the step ends with a note and the rest parsed.

Works on pathlib paths and dissect's virtual paths alike (iterdir, is_dir, is_file). Links to folders aren't
followed, as Path.rglob (Path.walk) doesn't: Windows profiles mounted by ntfs-3g carry junctions that loop back.
"""
from __future__ import annotations

import logging
from typing import Callable, Iterator, Optional

log = logging.getLogger(__name__)


def _is_link(p) -> bool:
    try:
        return bool(getattr(p, "is_symlink", lambda: False)())
    except OSError:
        return False


def walk_files(root, keep: Optional[Callable] = None, skipped: Optional[list] = None,
               logger: Optional[logging.Logger] = None) -> Iterator:
    """Every file under `root` (recursively) for which keep(path) is true, sorted as sorted(root.rglob("*")) sorts
    them. A folder or file that raises OSError is left out, logged, and appended to `skipped` as (path, error)."""
    logger = logger or log
    found = []

    def note(p, exc):
        logger.warning("Could not read %s: %s", p, exc)
        if skipped is not None:
            skipped.append((p, exc))

    stack = [root]
    while stack:
        d = stack.pop()
        try:
            entries = list(d.iterdir())
        except OSError as exc:
            note(d, exc)
            continue
        for e in entries:
            try:
                if e.is_dir():
                    if not _is_link(e):
                        stack.append(e)
                elif e.is_file() and (keep is None or keep(e)):
                    found.append(e)
            except OSError as exc:
                note(e, exc)
    yield from sorted(found)

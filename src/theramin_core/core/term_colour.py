"""Terminal colours for th_postprocess.py's and th_case_query.py's messages, in theramin's menu colours (the dark case summary page's
theme.css; the user's call, 2026-11-13): "== HOST" headings cyan, a message's "stage:" label bright white and the rest
white, WARNING bright white, FAILED / ERROR / Interrupted red. Same rules as theramin's set_palette: 24-bit colour by
default, THERAMIN_COLORS=256 or 8, the Linux console (TERM=linux) 8; nothing when the stream isn't a terminal, with
NO_COLOR set, or TERM=dumb -- so files, pipes, the run log and theramin's $(...) readers always get plain text.

Lines are coloured whole as they are written (print() writes the text and its newline separately, so a line is held
until its newline or a flush); indented lines and JSON (the closing summary) pass unchanged.
"""
from __future__ import annotations

import os
import re
import sys
import threading

_TRUE = {"accent": "38;2;0;229;255", "strong": "38;2;255;255;255", "ink": "38;2;221;228;239", "bad": "38;2;248;113;113"}
_256 = {"accent": "38;5;45", "strong": "38;5;231", "ink": "38;5;254", "bad": "38;5;210"}
_8 = {"accent": "36", "strong": "97", "ink": "37", "bad": "31"}

_LABEL = re.compile(r"^((?:[a-z][a-z ]{0,24}|th_[a-z_]+\.py|case \S+)):(\s)")
_BAD = re.compile(r"^(FAILED|ERROR|Error|Traceback|Interrupted|ClickHouse is not reachable)")
_WARN = re.compile(r"^(WARNING:?|warning:)")
_SERVER_ERROR = re.compile(r'" 5\d\d ')   # the case server's request log: a 5xx answer


def palette(stream=None, environ=None) -> dict | None:
    """The escape codes for stream, or None when it gets no colour."""
    env = os.environ if environ is None else environ
    stream = sys.stdout if stream is None else stream
    try:
        tty = stream.isatty()
    except (AttributeError, ValueError):
        tty = False
    if not tty or env.get("NO_COLOR") or env.get("TERM") == "dumb":
        return None
    depth = env.get("THERAMIN_COLORS") or ("8" if env.get("TERM") == "linux" else "24")
    codes = _TRUE if depth in ("24", "truecolor", "24bit") else _256 if depth == "256" else _8
    return {k: f"\033[{v}m" for k, v in codes.items()} | {"bold": "\033[1m", "reset": "\033[0m"}


def colour_line(line: str, p: dict | None) -> str:
    """One line (without its newline) in colour; unchanged without a palette, when empty, indented or JSON."""
    if not p or not line or line[0] in " \t{}[]\"" or "\033[" in line:
        return line
    b, r = p["bold"], p["reset"]
    if line.startswith("== "):
        return f"{b}{p['accent']}{line}{r}"
    if _BAD.match(line) or _SERVER_ERROR.search(line):
        return f"{b}{p['bad']}{line}{r}"
    m = _WARN.match(line)
    if m:
        return f"{b}{p['strong']}{m.group(1)}{r}{p['ink']}{line[m.end():]}{r}"
    m = _LABEL.match(line)
    if m:
        rest = line[m.end(1) + 1:]
        w = re.match(r"\s(WARNING:?)", rest)   # "th_case_query.py: WARNING: ..."
        if w:
            return f"{b}{p['strong']}{m.group(1)}: {w.group(1)}{r}{p['ink']}{rest[w.end():]}{r}"
        return f"{b}{p['strong']}{m.group(1)}:{r}{p['ink']}{rest}{r}"
    return f"{p['ink']}{line}{r}"


class ColourLines:
    """A text stream that writes each complete line through colour_line; everything else is the wrapped stream's."""

    def __init__(self, stream, p: dict):
        self._stream, self._p, self._held = stream, p, ""
        self._lock = threading.Lock()   # the case server logs requests from several threads

    def write(self, text: str) -> int:
        with self._lock:
            *lines, held = (self._held + text).split("\n")
            self._held = held
            if lines:
                self._stream.write("".join(colour_line(line, self._p) + "\n" for line in lines))
        return len(text)

    def flush(self) -> None:
        with self._lock:
            if self._held:
                self._stream.write(self._held)   # a partial line (a progress line written with flush=True): as it is
                self._held = ""
        self._stream.flush()

    def __getattr__(self, name):
        return getattr(self._stream, name)


def install() -> None:
    """Wraps sys.stdout and sys.stderr when each is a terminal that gets colour (th_postprocess.py's and
    th_case_query.py's main)."""
    for name in ("stdout", "stderr"):
        stream = getattr(sys, name)
        if isinstance(stream, ColourLines):
            continue
        p = palette(stream)
        if p:
            setattr(sys, name, ColourLines(stream, p))

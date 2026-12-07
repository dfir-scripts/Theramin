#!/usr/bin/env python3
r"""
hindsight_browser.py
======================
Parses Chrome/Chromium (including Brave, Edge, Opera, etc.) and Firefox
browser artifacts using Hindsight (github.com/RyanDFIR/hindsight, the
long-established, actively-maintained pyhindsight project -- 1.5k stars,
715+ commits, Apache-2.0). This replaces the original dfir-scripts/
shellscripts/browser_extract.sh, a 282-line bash script using hardcoded
sqlite3 queries against a fixed, single schema version.

WHY HINDSIGHT INSTEAD OF EXTENDING THE BASH SCRIPT: verified directly,
not assumed --

  - The bash script's Firefox download extraction queries a separate
    `downloads.sqlite` file -- deprecated since Firefox 26 (2013). Modern
    Firefox stores downloads inside places.sqlite itself; the bash
    script would silently find nothing on any current Firefox install
    and give no indication anything was missed.
  - The bash script has exactly one hardcoded SQL query per artifact
    type, no schema-version awareness at all. Confirmed directly: built
    a synthetic Chrome History database and ran real Hindsight against
    it -- its own log showed it trying queries for schema v59, v51, v37,
    v30, v29, v26, v20, v16, down to v1 until one matched. The bash
    script has no equivalent; point it at a Chrome version with a
    differently-shaped table and it returns nothing, silently.
  - The bash script's cookie query only selects the `value` column;
    modern Chrome encrypts cookie values into a separate encrypted_value
    BLOB requiring OS-level decryption -- the bash script's cookie
    values would come back empty on any modern Chrome install.
  - Hindsight additionally covers cache records, autofill, saved-password
    metadata, preferences, extensions, and Local Storage (HTML5 cookies)
    -- none of which the bash script touches at all -- and does real
    cross-artifact correlation (e.g. tying cache entries to the history
    entry that likely triggered them), which would be very costly to
    reimplement from scratch.
  - Brave compatibility, undocumented in Hindsight's own README, was
    confirmed directly: built synthetic Chrome and Brave profiles under
    different simulated users in one tree and ran Hindsight's own
    find_browser_profiles() against the root -- both were discovered,
    and Brave was correctly identified as "Chrome" family.

WHY THIS WRAPPER DRIVES AnalysisSession DIRECTLY, NOT THE hindsight.py
CLI SCRIPT: the CLI script (hindsight.py) is NOT part of the pyhindsight
pip package -- it only lives in the GitHub repo itself, meaning using it
would mean either fetching it over the network at runtime (a fragile,
avoidable dependency on a loosely-versioned external file) or vendoring
a copy that could silently drift from whatever pyhindsight version is
actually installed. AnalysisSession (pyhindsight.analysis.AnalysisSession)
is the actual class the CLI script itself imports and drives -- using it
directly removes that whole failure mode. generate_jsonl() is reused
as-is (rather than re-serializing pyhindsight's internal objects
ourselves) since it already handles special serialization via its own
HindsightEncoder -- confirmed by reading its source, not assumed.

WHY THIS WRAPPER DOESN'T RE-IMPLEMENT PROFILE DISCOVERY: the bash
script's `find`-based directory pattern matching is fully superseded by
AnalysisSession's own find_browser_profiles(), which runs automatically
inside .run() given a root input_path. Confirmed directly: pointed it at
a synthetic tree with two different users (one Chrome, one Brave) and it
discovered and correctly tagged both in a single call -- so this wrapper
just points input_path at the whole extracted Users directory and lets
Hindsight do the discovery, rather than re-deriving browser-specific
path patterns ourselves.

DEPENDENCY NOTE: ccl_chromium_reader (which pyhindsight drives) requires an
exact `zstd` release. It is pinned to a commit that requires 1.5.7.2;
the commit before it required 1.5.7.3, which PyPI withdrew as not thread
safe. Profiles are processed one at a time either way.

OUTPUT FORMAT
-------------
Unlike prefetch or LNK, browser artifacts are genuinely heterogeneous --
history, downloads, cookies, autofill, saved passwords, cache, and more
all have different native shapes, and Hindsight already gives each one
a specific `data_type` (e.g. "chrome:history:page_visited",
"chrome:history:file_downloaded", "firefox:places:page_visited"). Rather
than force these into a small number of fixed record kinds the way
prefetch/LNK were, this wrapper keeps Hindsight's own `data_type` as the
envelope's `artifact_type` directly, and its own `datetime` field
(already real ISO-8601 with a UTC offset, confirmed -- no renormalizing
needed, unlike LnkParse3) as the envelope timestamp. Hindsight's full
record is kept intact under `data`.

--format jsonl (default): one JSON object per line, one per Hindsight
    record, in the standard artifact envelope.
--format json: a single JSON array of the same records.
--format csv: one row per record with common envelope fields plus a
    JSON-encoded blob of the full data dict -- browser artifacts are too
    heterogeneous in shape for a single fixed column set to make sense,
    same reasoning as LNK's target_id_list/extra fields.
"""
from __future__ import annotations

import argparse
import contextlib
import io
import json
import logging
import re
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

log = logging.getLogger("hindsight_browser")

SOURCE_TOOL = "hindsight_browser.py (pyhindsight)"

# ---------------------------------------------------------------------------
# Confirmed real bug, not a guess: pyhindsight's browsers/chrome.py::get_cache()
# constructs ccl_chromium_reader.ChromiumProfileFolder WITHOUT passing
# missing_data_ok=True (confirmed: grepped chrome.py, exactly one call site,
# no missing_data_ok argument). ChromiumProfileFolder's own constructor
# already supports this correctly -- its docstring says plainly "if True, if
# a data store cannot be located... yields no results. If False, an
# exception will be raised" -- and defaults to False. So ANY real-world
# profile missing a Local Storage/Session Storage/IndexedDB/Cache folder
# (completely normal -- lightly-used or freshly-created profiles routinely
# don't have all of these populated) hard-crashes the ENTIRE browser
# analysis for that image, not just that one profile's cache data, because
# this happens deep inside AnalysisSession.run()'s single atomic call, with
# no way for our own code to catch it and continue.
#
# Patched here rather than upstream: mutating the class's __init__ default
# at runtime survives `pip install --upgrade` (unlike editing installed
# package files directly), and both this module's own imports and
# pyhindsight's internal `ccl_chromium_reader.ChromiumProfileFolder(...)`
# call resolve to the exact same class object (Python caches imported
# modules), so this patch applies everywhere the class is used, not just
# where we call it ourselves.
def _patch_ccl_chromium_reader_missing_data_ok() -> None:
    try:
        import ccl_chromium_reader
        cls = ccl_chromium_reader.ChromiumProfileFolder
    except (ImportError, AttributeError):
        return  # if this ever stops existing/changes shape, fail open --
        # worst case reverts to upstream's own (crashing) behavior, not a
        # new failure mode of our own.

    if getattr(cls.__init__, "_theramin_patched", False):
        return  # idempotent -- safe to call this more than once per process

    original_init = cls.__init__

    def _patched_init(self, path, *, cache_folder=None, missing_data_ok=True):
        return original_init(self, path, cache_folder=cache_folder, missing_data_ok=missing_data_ok)

    _patched_init._theramin_patched = True
    cls.__init__ = _patched_init


# ccl_chromium_reader 0.3.19 (commit 3b104d5) reads Blink version 0x11 as the
# kRequiresProcessingSSVPseudoVersion wrapper and raises ValueError when the
# next byte is neither 0x01 (blob) nor 0x02 (Snappy). But 17 was also an
# ordinary Blink serialization version (Chrome of about 2017-2018): those
# records are 0xff 0x11 followed by V8's own 0xff tag. The error ends the whole
# database in Hindsight, so one such record lost every record in it (a real
# 2018 profile: 121 of weather.com's 125, and sfgate.com's one). Such a record
# is read as 0.3.17 read it: as plain V8 data after the version (no trailer
# below wire format 21). Checked: output identical to 0.3.17's on that profile.
_SSV_PSEUDO_VERSION_ERROR = "Unexpected value after kRequiresProcessingSSVPseudoVersion"


def _patch_ccl_indexeddb_blink_v17() -> None:
    try:
        from ccl_chromium_reader import ccl_chromium_indexeddb as idb
        cls = idb.IndexedDb
        varint = idb._le_varint_from_bytes
    except (ImportError, AttributeError):
        return
    original = getattr(cls, "read_record_precursor", None)
    if original is None or getattr(original, "_theramin_patched", False):
        return

    def _patched(self, key, db_id, store_id, buffer, bad_deserializer_data_handler, external_data_path=None):
        try:
            return original(self, key, db_id, store_id, buffer, bad_deserializer_data_handler, external_data_path)
        except ValueError as e:
            if str(e) != _SSV_PSEUDO_VERSION_ERROR:
                raise
        blink_version, varint_raw = varint(buffer[1:])
        return blink_version, io.BytesIO(buffer[1 + len(varint_raw):]), None, external_data_path

    _patched._theramin_patched = True
    cls.read_record_precursor = _patched


try:
    from pyhindsight.analysis import AnalysisSession
    _patch_ccl_chromium_reader_missing_data_ok()
    _patch_ccl_indexeddb_blink_v17()
except ImportError:
    sys.exit(
        "Missing dependency: pyhindsight (and ccl_chromium_reader). Install with:\n"
        "    pip install pyhindsight --break-system-packages\n"
        "    pip install 'git+https://github.com/cclgroupltd/"
        "ccl_chromium_reader.git@7a01b07dc5205a9c12004f2c9eabce0bb4697860' --break-system-packages"
    )

# Matches .../Users/<name>/AppData/... (Windows profile layout) to recover
# the owning username from a profile path -- Hindsight's own output
# doesn't separate this out, it just gives the full profile path.
_USER_PATH_RE = re.compile(r"[Uu]sers[\\/]+([^\\/]+)[\\/]")


def _extract_user(profile_path: str) -> Optional[str]:
    match = _USER_PATH_RE.search(profile_path)
    return match.group(1) if match else None


class _CountingHandler(logging.Handler):
    def __init__(self, counts: dict):
        super().__init__(level=logging.WARNING)
        self.counts = counts

    def emit(self, record):
        message = record.getMessage()
        unencoded = re.match(r"Skipped (\d+) unparsed JSONL record", message)
        if unencoded:
            # Records Hindsight's JSONL encoder has no case for; the service
            # worker ones are added back by _service_worker_records().
            self.counts["jsonl_unencoded"] += int(unencoded.group(1))
            return
        warnings = self.counts["log_warnings"]
        warnings[message] = warnings.get(message, 0) + 1


_LIBRARY_LOGGERS = ("pyhindsight", "ccl_chromium_reader")


@contextlib.contextmanager
def _quiet_hindsight(noise: dict):
    """Counts what Hindsight and ccl_chromium_reader say instead of printing it.
    pyhindsight logs warnings (e.g. the Users folder itself not being a
    profile, a schema check matching no known Chrome version); the cache
    reader prints damaged-entry notices plus the raw bytes to stderr. Those
    are counted into `noise`; any other stderr line is passed through. Both
    libraries also print progress to stdout, which is discarded."""
    handler = _CountingHandler(noise)
    loggers = [logging.getLogger(name) for name in _LIBRARY_LOGGERS]
    saved = [(lg, lg.propagate) for lg in loggers]
    for lg in loggers:
        lg.addHandler(handler)
        lg.propagate = False
    captured = io.StringIO()
    try:
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(captured):
            yield
    finally:
        for lg, propagate in saved:
            lg.removeHandler(handler)
            lg.propagate = propagate
        skip_dump = False
        for line in captured.getvalue().splitlines():
            if line.startswith("Warning: EntryStore could not be read"):
                noise["cache_entries_skipped"] += 1
                skip_dump = True  # the next line is the entry's raw bytes
            elif line.startswith("Warning: Addr skipped"):
                noise["cache_addrs_skipped"] += 1
            elif skip_dump and line.startswith(("b'", 'b"')):
                skip_dump = False
            elif line.strip():
                skip_dump = False
                print(line, file=sys.stderr)


_SW_TIME_DESC = {
    "registration": "Last Update Check",
    "orphan registration": "Last Update Check",
    "cache storage": "Cache Entry Time",
    "script body": "Response Time",
}


# Hindsight's times that aren't wall-clock times. A session's tab "last active" (chrome:session:tab_last_active) on a
# real Brave profile (TESTPC03): 46 values from 1797 to 2022 in four session files of February 2023, rising with the tab
# id within each file -- a counter (most likely Chromium's monotonic TimeTicks), not a date.
NOT_A_TIME_TYPES = {"chrome:session:tab_last_active"}
_UNIX_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def _envelope_time(hindsight_record: dict) -> tuple:
    """(timestamp, timestamp_desc, kind) from Hindsight's own datetime and
    timestamp_desc (already one record per time, Plaso-style). "Not a time"
    items (the 1970 placeholder), a time of exactly 1970-01-01 (Hindsight's
    zero: a Firefox session entry without a navigation time, 46 on a real
    profile) and NOT_A_TIME_TYPES are config with no timestamp; Hindsight's
    raw datetime stays in data either way."""
    desc = hindsight_record.get("timestamp_desc")
    raw = hindsight_record.get("datetime")
    if desc == "Not a time" or not raw or hindsight_record.get("data_type") in NOT_A_TIME_TYPES:
        return None, None, "config"
    try:
        dt = datetime.fromisoformat(raw)
    except (TypeError, ValueError):
        return None, None, "event"
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    if dt == _UNIX_EPOCH:
        return None, None, "config"
    if desc is None:
        # Cookie records Hindsight leaves unlabelled are timed by last_update_utc.
        desc = "Last Update Time" if raw == hindsight_record.get("last_update_utc") else "Unknown Time"
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), desc, "event"


def _service_worker_records(session) -> list[dict]:
    """Hindsight's service worker items, which its HindsightEncoder has no
    case for (generate_jsonl drops them as "unparsed"), encoded the way it
    encodes its other storage items. `datetime` is the item's
    last_modified, the time Hindsight's own xlsx shows for it."""
    from pyhindsight.analysis import HindsightEncoder

    records = []
    for item in getattr(session, "parsed_storage", None) or []:
        row_type = getattr(item, "row_type", "") or ""
        if not row_type.startswith("service worker"):
            continue
        record = HindsightEncoder.base_encoder(item)
        kind = row_type[len("service worker ("):-1] if row_type.endswith(")") else "entry"
        if item.last_modified is not None:
            record["datetime"] = item.last_modified.isoformat()
            record["timestamp_desc"] = _SW_TIME_DESC.get(kind, "Event Time")
        else:
            record["timestamp_desc"] = "Not a time"
        record["data_type"] = "chrome:service_worker:" + re.sub(r"\W+", "_", kind).strip("_")
        record["source_long"] = "Chrome Service Worker"
        record.setdefault("url", record.get("origin"))
        record["state_friendly"] = record.get("state")
        record["state"] = 0 if record.get("state") == "Deleted" else 1
        record["message"] = f'key: {record.get("key", "")} value: {record.get("value", "")}'
        records.append(record)
    return records


def run(
    target: Path,
    computer_name: Optional[str] = None,
    xlsx_output: Optional[Path] = None,
) -> tuple[list[dict], dict]:
    """Hindsight over `target` (_run_once). Hindsight reads every profile in one call, so one file a damaged image
    can't give (OSError [Errno 5] Input/output error) stopped it and lost every user's browsers. Then each folder in
    `target` (each user's, under Users) is run on its own: what can be read is kept, the folder that can't is noted,
    and each folder's xlsx report gets its name (<report>-<folder>.xlsx)."""
    try:
        return _run_once(target, computer_name, xlsx_output)
    except Exception as exc:  # noqa: BLE001 -- inside Hindsight's single call: an I/O error, or what it left behind
        log.warning("Could not read every browser profile under %s (%s: %s): reading each folder in it on its own",
                    target, type(exc).__name__, exc)
    try:
        children = sorted(p for p in Path(target).iterdir() if not p.is_symlink() and p.is_dir())
    except OSError as exc:
        log.warning("Could not read %s: %s", target, exc)
        children = []
    records: list[dict] = []
    total = {"profiles_found": 0, "records_parsed": 0, "run_ok": False, "fatal_error": None, "xlsx_written": False,
             "folders_unreadable": 0,
             "noise": {"log_warnings": {}, "cache_entries_skipped": 0, "cache_addrs_skipped": 0, "jsonl_unencoded": 0}}
    for child in children:
        xlsx = xlsx_output.with_name(f"{xlsx_output.stem}-{child.name}{xlsx_output.suffix}") if xlsx_output else None
        try:
            got, stats = _run_once(child, computer_name, xlsx)
        except Exception as exc:  # noqa: BLE001 -- as above, for this folder only
            log.warning("Could not read the browser profiles under %s: %s: %s", child, type(exc).__name__, exc)
            total["folders_unreadable"] += 1
            continue
        records.extend(got)
        for k in ("profiles_found", "records_parsed"):
            total[k] += stats[k]
        total["run_ok"] = total["run_ok"] or stats["run_ok"]
        total["xlsx_written"] = total["xlsx_written"] or stats["xlsx_written"]
        total["fatal_error"] = total["fatal_error"] or stats["fatal_error"]
        for k, v in stats["noise"].items():
            if isinstance(v, dict):
                for kk, n in v.items():
                    total["noise"][k][kk] = total["noise"][k].get(kk, 0) + n
            else:
                total["noise"][k] += v
    if total["run_ok"]:
        total["fatal_error"] = None
    elif not total["fatal_error"]:
        total["fatal_error"] = "no folder under it could be read"
    return records, total


def _run_once(
    target: Path,
    computer_name: Optional[str] = None,
    xlsx_output: Optional[Path] = None,
) -> tuple[list[dict], dict]:
    """
    Run Hindsight against `target` -- point this at the root of an
    extracted Users directory (or any directory containing one or more
    browser profiles anywhere in its tree); Hindsight's own profile
    discovery handles finding every Chrome/Chromium/Brave/Firefox profile
    within it. With `xlsx_output`, also writes Hindsight's own xlsx report
    from the same run. Returns (records, stats).
    """
    stats = {"profiles_found": 0, "records_parsed": 0, "run_ok": False, "fatal_error": None, "xlsx_written": False}
    noise = {"log_warnings": {}, "cache_entries_skipped": 0, "cache_addrs_skipped": 0, "jsonl_unencoded": 0}
    stats["noise"] = noise

    session = AnalysisSession()
    session.input_path = str(target)
    session.timezone = timezone.utc
    session.selected_output_format = "jsonl"

    # Two SEPARATE temp directories on purpose: session.temp_dir is
    # Hindsight's own internal scratch space (used to safely copy profile
    # files out before reading them) -- confirmed directly that .run()
    # deletes this directory itself as an internal cleanup step once
    # processing completes. Our own output file has to live somewhere
    # Hindsight isn't going to delete out from under us, hence a second,
    # independent directory just for that.
    with tempfile.TemporaryDirectory(prefix="hindsight_work_") as work_dir, \
         tempfile.TemporaryDirectory(prefix="hindsight_out_") as out_dir:
        session.temp_dir = work_dir

        # Hindsight's own AnalysisSession.run() prints rich-formatted
        # progress panels/tables DIRECTLY to stdout as an internal side
        # effect -- confirmed directly: this happens even calling the
        # class ourselves, bypassing the separate hindsight.py CLI
        # script entirely, so it's baked into the library, not something
        # added on top by that script. Same class of bug as this
        # project's other stdout-corruption fixes (lnk2j.py,
        # prefetchruncounts.py), just originating in a third-party
        # library we don't control the internals of -- redirecting
        # Python's actual sys.stdout for the duration of these two calls
        # is the robust fix regardless of how deep the printing is
        # buried, rather than trying to find and disable it at the source.
        with _quiet_hindsight(noise):
            ok = session.run()
        stats["run_ok"] = bool(ok)
        stats["fatal_error"] = session.fatal_error
        stats["profiles_found"] = len(session.detected_profile_families or {})

        if not ok:
            log.warning("Hindsight run did not complete successfully: %s", session.fatal_error)
            return [], stats

        if xlsx_output:
            try:
                buffer = io.BytesIO()
                with _quiet_hindsight(noise):
                    session.generate_excel(buffer)
                Path(xlsx_output).write_bytes(buffer.getvalue())
                stats["xlsx_written"] = True
            except Exception as exc:  # noqa: BLE001
                log.warning("Hindsight ran but failed to generate xlsx output: %s: %s", type(exc).__name__, exc)

        jsonl_path = Path(out_dir) / "output.jsonl"
        try:
            with _quiet_hindsight(noise):
                session.generate_jsonl(str(jsonl_path))
        except Exception as exc:  # noqa: BLE001 -- see module docstring on why this stays broad but loud
            log.warning("Hindsight ran but failed to generate JSONL output: %s: %s", type(exc).__name__, exc)
            return [], stats

        hindsight_records: list[dict] = []
        with open(jsonl_path) as fh:
            for line_no, line in enumerate(fh, start=1):
                line = line.strip()
                if not line:
                    continue
                try:
                    hindsight_records.append(json.loads(line))
                except json.JSONDecodeError as exc:
                    log.warning("Could not parse Hindsight output line %d: %s", line_no, exc)
        service_workers = _service_worker_records(session)
        hindsight_records.extend(service_workers)
        noise["jsonl_unencoded"] = max(0, noise["jsonl_unencoded"] - len(service_workers))

        records: list[dict] = []
        for hindsight_record in hindsight_records:
            profile_path = hindsight_record.get("profile", str(target))
            timestamp, timestamp_desc, kind = _envelope_time(hindsight_record)
            records.append({
                "timestamp": timestamp,
                "timestamp_desc": timestamp_desc,
                "kind": kind,
                "artifact_type": hindsight_record.get("data_type", "browser:unknown"),
                "computer_name": computer_name,
                "user": _extract_user(profile_path),
                "source_tool": SOURCE_TOOL,
                "source_path": profile_path,
                "data": hindsight_record,
            })

        stats["records_parsed"] = len(records)
        return records, stats


# ---------------------------------------------------------------------------
# Output writers
# ---------------------------------------------------------------------------

def _write_jsonl(records: list[dict], out) -> None:
    for rec in records:
        out.write(json.dumps(rec) + "\n")


def _write_json(records: list[dict], out) -> None:
    json.dump(records, out, indent=2)
    out.write("\n")


def _write_csv(records: list[dict], out) -> None:
    import csv

    fieldnames = ["timestamp", "timestamp_desc", "kind", "artifact_type", "computer_name", "user", "source_path",
                  "message", "url", "data_json"]
    writer = csv.DictWriter(out, fieldnames=fieldnames, extrasaction="ignore")
    writer.writeheader()
    for rec in records:
        writer.writerow({
            "timestamp": rec["timestamp"],
            "timestamp_desc": rec["timestamp_desc"],
            "kind": rec["kind"],
            "artifact_type": rec["artifact_type"],
            "computer_name": rec["computer_name"],
            "user": rec["user"],
            "source_path": rec["source_path"],
            "message": rec["data"].get("message"),
            "url": rec["data"].get("url"),
            "data_json": json.dumps(rec["data"]),
        })


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _summarize(count: int, problems: list[str], *outputs, note=None) -> None:
    """Completion line on stderr; real problems as WARNING lines."""
    for problem in problems:
        log.warning("%s", problem)
    where = ", ".join(str(o) for o in outputs if o)
    name = Path(sys.argv[0]).name
    counted = f"{count} record{'' if count == 1 else 's'}" if count else "nothing found"
    print(f"{name}: {counted}{f' ({note})' if note else ''} -> {where}", file=sys.stderr)


def _plural(n: int, word: str) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"


def _noise_note(noise: dict):
    """Short summary of what _quiet_hindsight counted; each distinct log
    message with its count goes to the debug log (shown with -v)."""
    for message, n in sorted(noise["log_warnings"].items()):
        log.debug("Hindsight (x%d): %s", n, message)
    parts = []
    warned = sum(noise["log_warnings"].values())
    if warned:
        parts.append(_plural(warned, "Hindsight warning"))
    entries, addrs = noise["cache_entries_skipped"], noise["cache_addrs_skipped"]
    if entries:
        parts.append(f"{entries} cache entr{'y' if entries == 1 else 'ies'} skipped")
    if addrs:
        parts.append(f"{addrs} cache address{'' if addrs == 1 else 'es'} skipped")
    return ", ".join(parts) or None


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Parse Chrome/Chromium/Brave/Firefox browser artifacts using pyhindsight. "
        "Point this at a directory containing one or more profiles anywhere in its tree "
        "(e.g. an extracted Users\\ folder) -- Hindsight finds them itself.",
    )
    parser.add_argument("target", type=Path, help="Directory to scan for browser profiles")
    parser.add_argument(
        "--format", choices=["jsonl", "json", "csv"], default="jsonl",
        help="Output format (default: jsonl)",
    )
    parser.add_argument("-o", "--output", type=Path, default=None, help="Write to this file instead of stdout")
    parser.add_argument("--csv-output", type=Path, default=None, help="Also write CSV to this file")
    parser.add_argument("--xlsx-output", type=Path, default=None, help="Also write Hindsight's own xlsx report to this file")
    parser.add_argument("--comp-name", default=None, help="Computer name to stamp into every record's envelope")
    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose logging to stderr")
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.WARNING,
        format="%(levelname)s: %(message)s",
        stream=sys.stderr,
    )

    records, stats = run(args.target, computer_name=args.comp_name, xlsx_output=args.xlsx_output)

    out = open(args.output, "w") if args.output else sys.stdout
    try:
        {"jsonl": _write_jsonl, "json": _write_json, "csv": _write_csv}[args.format](records, out)
    finally:
        if args.output:
            out.close()
    if args.csv_output:
        with open(args.csv_output, "w", newline="") as csv_out:
            _write_csv(records, csv_out)

    problems = []
    if stats.get("folders_unreadable"):
        problems.append(f"{stats['folders_unreadable']} folder(s) not read (an unreadable file: see above); the others parsed")
    if args.xlsx_output and stats["run_ok"] and not stats["xlsx_written"]:
        problems.append("xlsx report not written")
    if stats["noise"]["jsonl_unencoded"]:
        problems.append(f"{stats['noise']['jsonl_unencoded']} parsed records not written: Hindsight has no JSONL form for them")
    if not stats["run_ok"]:
        problems.append(f"Hindsight run failed: {stats['fatal_error']}" if stats["fatal_error"] else "Hindsight run failed")
    _summarize(len(records), problems, args.output or "stdout", args.csv_output,
               args.xlsx_output if stats["xlsx_written"] else None, note=_noise_note(stats["noise"]))
    if not stats["run_ok"]:
        sys.exit(1)


if __name__ == "__main__":
    main()

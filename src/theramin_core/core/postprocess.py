#!/usr/bin/env python3
r"""
postprocess.py
===============
Post-processing for bash `theramin` output, installed as
/opt/venv/bin/th_postprocess.py. theramin runs it after each image in
options 2 and 3, and for a whole case in option 6; or on its own:

    th_postprocess.py /cases/MYCASE [--hosts HOST ...] [--clickhouse]   # a case
    th_postprocess.py /cases/TESTRD-01 [--clickhouse] [--no-duckdb]    # one host folder
    th_postprocess.py --check-clickhouse                                # reachable? exit 0/1

A case folder holds one folder per image (`<case>/<HOST>/`, each with its
Triage-Timestamp-<HOST>.txt). For a case, each host goes through steps
1-3 below into the case's shared outputs -- `<case>/<case>.duckdb`, where
that host's rows are replaced and every other host's kept (with no
--hosts, the file is rebuilt from every host), and with --clickhouse the
same rows in ClickHouse -- then `<case>/case_summary.html`
(case_report.py) is updated once. A host folder given on its own is
processed alone, as before: <host>/<HOST>.duckdb.

1. normalize.run_tree(): every JSONL theramin wrote -- the shared
   parsers' output, evtx_dump's per-log JSONL, Hayabusa's alerts -- as ECS
   documents under <case>/Normalized/ (see normalize.py for the time and
   field rules).
2. DuckDB: one `records` table (duckdb_ingest.py's columns), skipped
   with a warning if duckdb isn't installed.
3. ClickHouse, with --clickhouse: the DuckDB file's rows of those hosts
   (clickhouse_search.py: Case = the DuckDB file's name, a host's rows
   replaced by its folder), for th_case_query.py's /search page. The
   server: --clickhouse-url, else THERAMIN_CLICKHOUSE_URL, else
   http://127.0.0.1:8123 (the service install-forensic-tools.sh sets up).
   ClickHouse replaced Elasticsearch and Kibana on 2026-10-31.
4. Compressing (theramin's layout, unless --no-compress): Normalized/ is
   written as .jsonl.zst, and once the steps above succeeded every .jsonl
   the parsers wrote becomes <name>.jsonl.zst (zjsonl.py: zstd, seekable,
   read back and compared before the original goes). Everything reads
   either form; nothing is lost (testpc01: 3.5 GB -> 1.35 GB).
"""
from __future__ import annotations

import argparse
import fcntl
import json
import logging
import os
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Optional

_CASE_REPORT_ERROR = None
try:
    from theramin_core.core import case_report, clickhouse_search, normalize, zjsonl
except ImportError as _exc:  # case_report needs a file that is missing
    from theramin_core.core import clickhouse_search, normalize, zjsonl
    case_report = None
    _CASE_REPORT_ERROR = f"{type(_exc).__name__}: {_exc}"

from theramin_core.core import term_colour

log = logging.getLogger("postprocess")

# One post-processing run at a time on this machine (menu options 2-4 and 6, the command line, a background memory
# job): normalize's workers, DuckDB's memory limit and a ClickHouse load are each sized for the whole machine, so two
# at once can exhaust its memory; and two runs on one host folder would write the same files. Parsing still overlaps.
LOCK_WAIT_NOTE_SECONDS = 60


def lock_path() -> Path:
    """THERAMIN_POSTPROCESS_LOCK, else /run/lock (shared by every user: root's runs and the case server's tests
    alike), else the temp folder."""
    env = os.environ.get("THERAMIN_POSTPROCESS_LOCK")
    if env:
        return Path(env)
    run_lock = Path("/run/lock")
    if run_lock.is_dir() and os.access(run_lock, os.W_OK):
        return run_lock / "theramin-postprocess.lock"
    return Path(tempfile.gettempdir()) / "theramin-postprocess.lock"


def _open_lock(path: Path) -> int:
    """The lock file, opened read-only; created only when it isn't there. Never O_CREAT on an existing file: with
    fs.protected_regular (Ubuntu's default 2) that open fails with EACCES -- for root too -- when the file is in a
    sticky world-writable folder (/run/lock) and another user owns it (2026-11-12: a lock file a non-root test run
    left made every root post-processing fail with "Permission denied")."""
    try:
        return os.open(path, os.O_RDONLY)
    except FileNotFoundError:
        pass
    try:
        return os.open(path, os.O_RDONLY | os.O_CREAT | os.O_EXCL, 0o666)
    except FileExistsError:  # another run made it in between
        return os.open(path, os.O_RDONLY)


def acquire_lock(path: Optional[Path] = None, note=None) -> int:
    """Waits for the post-processing lock and returns its fd (released when the process ends, or by os.close).
    Opened read-only, so a file another user created (0644) still locks: flock needs no write access."""
    path = path or lock_path()
    note = note or (lambda msg: print(msg, file=sys.stderr, flush=True))
    fd = _open_lock(path)
    try:
        os.chmod(path, 0o666)  # the creator's umask; another user's runs must open it too (fails harmlessly if not ours)
    except OSError:
        pass
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return fd
    except BlockingIOError:
        pass
    started = time.monotonic()
    note(f"waiting: another post-processing run is going ({path}); this one starts when it ends")
    next_note = started + LOCK_WAIT_NOTE_SECONDS
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            note(f"lock: waited {time.monotonic() - started:.0f} s, starting")
            return fd
        except BlockingIOError:
            time.sleep(1)
            if time.monotonic() >= next_note:
                note(f"still waiting for the other post-processing run ({(time.monotonic() - started) / 60:.0f} min)")
                next_note += LOCK_WAIT_NOTE_SECONDS

def _duckdb_module():
    """duckdb_ingest; raises when this Python can't import duckdb (a run as
    `sudo th_postprocess.py` gets the system python3, not /opt/venv's)."""
    try:
        try:
            from theramin_core.core import duckdb_ingest
        except ImportError:
            import th_duckdb as duckdb_ingest
    except ImportError as exc:
        raise RuntimeError(f"{exc} in {sys.executable} -- run with /opt/venv/bin/python3, "
                           "or install it into /opt/venv: pip install duckdb") from exc
    return duckdb_ingest


def build_duckdb(normalized_dir, database_path: Path) -> dict:
    """A fresh database from one Normalized/ folder or a list of them."""
    duckdb_ingest = _duckdb_module()
    dirs = normalized_dir if isinstance(normalized_dir, list) else [normalized_dir]
    files = [str(p) for d in dirs for p in zjsonl.jsonl_files(d)]
    if files:
        stats = duckdb_ingest.build_from_normalized(files, database_path)
    else:
        # No records at all (every parser found nothing): an empty records table with the full schema, from an empty
        # file outside Normalized/, so the host is there with nothing in it and an older file of the host is replaced
        # (a glob matching nothing was DuckDB's "No files found" and a failed post-processing)
        import tempfile
        with tempfile.TemporaryDirectory(prefix="th-empty-") as tmp:
            empty = Path(tmp) / "empty.jsonl"
            empty.write_text("")
            stats = duckdb_ingest.build_from_normalized([str(empty)], database_path)
        stats["empty"] = True
    stats["database"] = str(database_path)
    return stats


class _Progress:
    """One stderr line at most every `every` seconds: done/total, rate, time left."""

    def __init__(self, label: str, total: Optional[float], unit: str, every: float = 15.0):
        self.label, self.total, self.unit, self.every = label, total, unit, every
        self.start = self.last = time.time()

    def update(self, done: float, extra: str = "") -> None:
        now = time.time()
        if now - self.last < self.every:
            return
        self.last = now
        rate = done / max(now - self.start, 1e-9)
        if self.total:
            left = (self.total - done) / rate if rate else 0
            done_text = f"{done / 2**30:.2f}" if self.unit == "bytes" else f"{int(done):,}"
            # The first few small pieces say little about the rest's rate
            left_text = f"about {_fmt_secs(left)} left" if done >= 0.02 * self.total else "estimating time left"
            line = (f"{self.label}: {done_text} of {_fmt_amount(self.total, self.unit)} "
                    f"({100 * done / self.total:.0f}%), {left_text}")
        else:
            line = f"{self.label}: {_fmt_amount(done, self.unit)}"
        print(f"{line}{extra}", file=sys.stderr, flush=True)


def _fmt_amount(n: float, unit: str) -> str:
    return f"{n / 2**30:.2f} GB" if unit == "bytes" else f"{int(n):,} {unit}"


def _fmt_secs(sec: float) -> str:
    sec = int(sec)
    return f"{sec // 60} min {sec % 60:02d} s" if sec >= 60 else f"{sec} s"


def _normalize_stage(args, case_dir: Path, out_dir: Path, host: str, summary: dict) -> dict:
    stats_path = out_dir / "normalize_stats.json"
    if not args.renormalize and normalize.tree_is_current(case_dir, out_dir):
        norm = json.loads(stats_path.read_text())
        reused = True
        print(f"normalize: {out_dir} is up to date ({norm['records']:,} records) -- reusing it "
              "(--renormalize to rebuild)", file=sys.stderr)
    else:
        candidates = [p for p in normalize._tree_candidates(case_dir) if normalize.classify_file(p)[0]]
        prog = _Progress("normalize", sum(zjsonl.size(p) for p in candidates), "bytes")

        def on_part(so_far: dict) -> None:
            prog.update(so_far["bytes"], f", {so_far['records']:,} records")

        t = time.time()
        norm = normalize.run_tree(case_dir, output_dir=out_dir, computer_name=host, progress=on_part,
                                  workers=args.workers or 1, compress=not args.no_compress)
        norm["seconds"] = round(time.time() - t)
        stats_path.write_text(json.dumps(norm, indent=2))
        reused = False
    by_format: dict = {}
    for v in norm["files"].values():
        by_format[v["format"]] = by_format.get(v["format"], 0) + v["records"]
    summary["normalize"] = {"records": norm["records"], "files": len(norm["files"]), "by_format": by_format,
                            "time_zone": norm["time_zone"], "timestamp_methods": norm["timestamp_methods"],
                            "output_dir": str(out_dir), "seconds": norm.get("seconds"), "reused": reused}
    if not reused:
        print(f"normalize: {norm['records']:,} records from {len(norm['files'])} files {by_format} -> {out_dir} "
              f"(time zone {norm['time_zone']} -> {norm['iana_time_zone']}), {_fmt_secs(norm['seconds'])}",
              file=sys.stderr)
    unconverted = (norm.get("timestamp_methods") or {}).get("local_unconverted", 0)
    if norm["time_zone"] is None and unconverted:  # a Linux host's or the Network host's records are UTC already
        log.warning("No time zone found (no system_config output): %s zone-less local time(s) stay unconverted",
                    f"{unconverted:,}")
    return norm


def _duckdb_stage(args, out_dir: Path, database_path: Path, summary: dict) -> None:
    stats_path = out_dir / "normalize_stats.json"
    if (not args.renormalize and database_path.exists()
            and database_path.stat().st_mtime > stats_path.stat().st_mtime):
        summary["duckdb"] = {"database": str(database_path), "reused": True}
        print(f"duckdb: {database_path} is newer than the normalized output -- reusing it", file=sys.stderr)
        return
    t = time.time()
    db = build_duckdb(out_dir, database_path)
    summary["duckdb"] = {"database": db["database"], "records": db.get("total_records"),
                         "ok": db.get("ok"), "seconds": round(time.time() - t), "reused": False}
    print(f"duckdb: {db.get('total_records'):,} records -> {db['database']}, {_fmt_secs(time.time() - t)}",
          file=sys.stderr)


def plain_jsonl(host_dir: Path) -> list[Path]:
    """The uncompressed .jsonl files of a theramin host folder that _compress_stage compresses: the parsers' output
    and Normalized/ (not Artifact/: its manifests sit beside the zips they describe; links not followed)."""
    out = []
    for p in sorted(host_dir.rglob("*.jsonl")):
        rel = p.relative_to(host_dir).parts
        if rel[0] != "Artifact" and p.is_file() and not p.is_symlink():
            out.append(p)
    return out


def _compress_stage(args, host_dir: Path, summary: dict) -> None:
    """Every plain .jsonl of the host folder -> .jsonl.zst. A failure is a warning: the file stays as it was."""
    if args.no_compress:
        return
    files = plain_jsonl(host_dir)
    if not files:
        return
    t = time.time()
    done = {"files": 0, "bytes_in": 0, "bytes_out": 0}
    failed = []

    def one(p: Path):
        try:
            return p, zjsonl.compress_file(p), None
        except Exception as exc:  # noqa: BLE001 -- recorded per file
            return p, None, f"{type(exc).__name__}: {exc}"

    with ThreadPoolExecutor(max_workers=max(1, args.workers or 1)) as pool:  # zstd releases the GIL
        for p, sizes, err in pool.map(one, files):
            if err:
                failed.append(f"{p.relative_to(host_dir)}: {err}")
                continue
            done["files"] += 1
            done["bytes_in"] += sizes[0]
            done["bytes_out"] += sizes[1]
    done["seconds"] = round(time.time() - t, 1)
    summary["compress"] = done
    print(f"compress: {done['files']} JSONL files, {done['bytes_in'] / 2**20:,.0f} MB -> "
          f"{done['bytes_out'] / 2**20:,.0f} MB (.jsonl.zst), {_fmt_secs(done['seconds'])}", file=sys.stderr)
    if failed:
        summary.setdefault("warnings", []).extend(f"not compressed: {f}" for f in failed)
        for f in failed:
            print(f"WARNING: not compressed: {f}", file=sys.stderr)


def _clickhouse_stage(args, db_path: Path, summary: dict, folders: Optional[list[str]] = None) -> None:
    """The DuckDB file's rows into ClickHouse: `folders` (host folder names) replacing theirs, or None for the
    whole file (its Case)."""
    if not db_path.exists():
        summary["clickhouse"] = {"skipped": f"no DuckDB file {db_path}"}
        log.warning("ClickHouse not loaded: no DuckDB file %s", db_path)
        return
    ch = clickhouse_search.ClickHouse(args.clickhouse_url)
    print(f"clickhouse: loading {db_path.name} ({', '.join(folders) if folders is not None else 'every host'}) "
          f"into {ch.url} {ch.database}.{clickhouse_search.TABLE}", file=sys.stderr, flush=True)
    try:
        r = clickhouse_search.load(db_path, ch, folders)
    except clickhouse_search.ClickHouseError as exc:
        raise RuntimeError(f"ClickHouse: {exc}") from exc
    summary["clickhouse"] = {"url": ch.url, "table": f"{ch.database}.{clickhouse_search.TABLE}", "case": r["case"],
                             "records": r["records"], "by_host": r["by_host"], "seconds": r["seconds"]}
    print(f"clickhouse: {r['records']:,} records (case {r['case']}, {len(r['by_host'])} hosts), "
          f"{_fmt_secs(r['seconds'])}", file=sys.stderr)


def is_host_folder(path: Path) -> bool:
    """A folder theramin wrote for one image: it always writes Triage-Timestamp-<HOST>.txt."""
    return any(path.glob("Triage-Timestamp-*.txt"))


def host_folders(case_dir: Path) -> list[Path]:
    return sorted(d for d in case_dir.iterdir() if d.is_dir() and is_host_folder(d))


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def check_clickhouse(args) -> int:
    """One line on stdout for theramin's prompt; 0 when reachable."""
    return clickhouse_search.check(clickhouse_search.ClickHouse(args.clickhouse_url))


def run_host_folder(args, case_dir: Path) -> int:
    """One host folder on its own: <host>/<HOST>.duckdb, its own index."""
    host = args.comp_name or case_dir.name
    out_dir = args.output_dir or case_dir / normalize.NORMALIZED_DIR
    summary: dict = {"case_dir": str(case_dir), "host": host, "started": _now(), "status": "running"}
    stage = "normalize"
    code = 0
    try:
        _normalize_stage(args, case_dir, out_dir, host, summary)
        if not args.no_duckdb:
            stage = "duckdb"
            _duckdb_stage(args, out_dir, args.duckdb_path or case_dir / f"{host}.duckdb", summary)
        if args.clickhouse and not args.no_duckdb:
            stage = "clickhouse"
            _clickhouse_stage(args, args.duckdb_path or case_dir / f"{host}.duckdb", summary)
        stage = "compress"
        _compress_stage(args, case_dir, summary)
        summary["status"] = "ok"
        code = 0
    except KeyboardInterrupt:
        summary.update(status="interrupted", stage=stage)
        print(f"\nInterrupted during {stage}", file=sys.stderr)
        code = 130
    except Exception as exc:  # noqa: BLE001 -- report and record any failure, not a bare traceback
        summary.update(status="failed", stage=stage, error=f"{type(exc).__name__}: {exc}")
        print(f"FAILED during {stage}: {exc}", file=sys.stderr)
        code = 1
    finally:
        summary["finished"] = _now()
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "postprocess_summary.json").write_text(json.dumps(summary, indent=2))
        print(json.dumps(summary, indent=2))
    return code


def host_database(host_dir: Path) -> Path:
    """A case's host's own DuckDB file. One file per host, each written as a new file and renamed into place, so
    the case stays readable while a host is added or re-run, and adding one costs that host's rows only (one
    shared <case>.duckdb, rebuilt per host, took 683 s for lab-case/3's eighth host; written in place, it was
    locked against the case server while it ran)."""
    return host_dir / f"{host_dir.name}.duckdb"


def summary_databases(case_dir: Path, case: str, all_hosts: list[Path]) -> tuple[list[Path], Optional[Path]]:
    """(the files the case summary reads, a shared <case>.duckdb every host has replaced or None). The shared
    file of a case processed before 2026-11-01 is read for the hosts without their own file yet."""
    own = [host_database(h) for h in all_hosts if host_database(h).exists()]
    shared = case_dir / f"{case}.duckdb"
    if not shared.exists():
        return own, None
    without = [h for h in all_hosts if not host_database(h).exists() and (h / normalize.NORMALIZED_DIR).is_dir()]
    return (own + [shared], None) if without else (own, shared)


def run_case(args, case_dir: Path) -> int:
    """One post-processing run of this case at a time on every machine sharing it (case_lock.CaseLock), unless
    --no-lock; then _run_case."""
    if getattr(args, "no_lock", False):
        return _run_case(args, case_dir)
    from theramin_core.core.case_lock import CaseLock
    with CaseLock(case_dir):
        return _run_case(args, case_dir)


def _run_case(args, case_dir: Path) -> int:
    """Each selected host into the case's shared outputs, then the case-wide
    steps once. With no --hosts, every host, and the DuckDB file rebuilt -- but not a host whose parsers are
    running (on this machine or another: its .theramin-processing marker), left as it is and said."""
    case = args.case_name or case_dir.name
    all_hosts = host_folders(case_dir)
    if args.hosts:
        selected = [case_dir / h for h in args.hosts]
        missing = [str(h) for h in selected if not (h.is_dir() and is_host_folder(h))]
        if missing:
            print(f"Not a host folder of {case_dir}: {', '.join(missing)}", file=sys.stderr)
            return 1
    else:
        from theramin_core.core.case_lock import describe, host_in_progress
        selected = []
        for h in all_hosts:
            busy = host_in_progress(h)
            if busy:
                print(f"{h.name}: left out -- being processed on {describe(busy)}; its own run post-processes it",
                      file=sys.stderr)
            else:
                selected.append(h)
    if not selected:
        if all_hosts and not args.hosts:
            print(f"Nothing to post-process in {case_dir}: every host is being processed now", file=sys.stderr)
        else:
            print(f"No host folders (with a Triage-Timestamp-<HOST>.txt) in {case_dir}", file=sys.stderr)
        return 1
    if args.duckdb_path:
        print("--duckdb-path is for a host folder; a case's hosts each have <host>/<HOST>.duckdb", file=sys.stderr)
        return 2
    summary: dict = {"case_dir": str(case_dir), "case": case, "started": _now(), "status": "running",
                     "hosts": {}}
    print(f"case {case}: {len(selected)} of {len(all_hosts)} host(s) -- {', '.join(h.name for h in selected)}",
          file=sys.stderr)
    code = 0
    interrupted = False
    for host_dir in selected:
        host = host_dir.name
        out_dir = host_dir / normalize.NORMALIZED_DIR
        hs: dict = {"case_dir": str(case_dir), "case": case, "host": host, "started": _now(), "status": "running"}
        stage = "normalize"
        print(f"== {host}", file=sys.stderr)
        try:
            _normalize_stage(args, host_dir, out_dir, host, hs)
            if not args.no_duckdb:
                stage = "duckdb"
                _duckdb_stage(args, out_dir, host_database(host_dir), hs)
                if args.clickhouse:
                    stage = "clickhouse"
                    _clickhouse_stage(args, host_database(host_dir), hs, [host])
            stage = "compress"
            _compress_stage(args, host_dir, hs)
            hs["status"] = "ok"
        except KeyboardInterrupt:
            hs.update(status="interrupted", stage=stage)
            print(f"\nInterrupted during {stage} of {host}", file=sys.stderr)
            code, interrupted = 130, True
        except Exception as exc:  # noqa: BLE001 -- recorded; the other hosts still run
            hs.update(status="failed", stage=stage, error=f"{type(exc).__name__}: {exc}")
            print(f"FAILED during {stage} of {host}: {exc}", file=sys.stderr)
            code = 1
        finally:
            hs["finished"] = _now()
            out_dir.mkdir(parents=True, exist_ok=True)
            (out_dir / "postprocess_summary.json").write_text(json.dumps(hs, indent=2))
            summary["hosts"][host] = {k: v for k, v in hs.items() if k not in ("case_dir", "case")}
        if interrupted:
            break
    try:
        if not interrupted and args.clickhouse and not args.no_duckdb and not args.hosts:
            # Every host was loaded from its own file; rows of folders no longer in the case go.
            clickhouse_search.keep_folders(clickhouse_search.ClickHouse(args.clickhouse_url), case_dir.resolve().name,
                                           [h.name for h in all_hosts])
        databases, superseded = summary_databases(case_dir, case, all_hosts)
        if superseded:
            summary["superseded"] = str(superseded)
            print(f"note: every host has its own DuckDB file now; {superseded} is no longer read and can be deleted",
                  file=sys.stderr)
        if not interrupted and case_report is None and _CASE_REPORT_ERROR:
            summary.setdefault("warnings", []).append(f"case summary not written: th_case_report.py didn't load ({_CASE_REPORT_ERROR})")
            print(f"WARNING: case summary not written: th_case_report.py didn't load ({_CASE_REPORT_ERROR})", file=sys.stderr)
        written = None
        if not interrupted and case_report is not None and databases and not args.no_summary:
            lists = None
            if not args.no_keywords:
                from theramin_core.core.case_report.keyword_hits import case_lists
                lists = case_lists(case_dir.resolve(), args.keyword_list)
                print(f"keyword hits: {len(lists)} list(s), {sum(len(x['terms']) for x in lists)} terms"
                      + (" (with this case's IOC list)" if any(x["scope"] == "case" for x in lists) else ""),
                      file=sys.stderr, flush=True)
            from theramin_core.core import case_info
            report = case_report.build_case(databases, case, keyword_lists=lists, cache=not args.rebuild_summary)
            # option 2's case information, for the Overview (the title stays the folder's: the page keeps analysts'
            # flags in the browser under it)
            # the Case card's edits made in the browser (kept in the case server's state) go into case_info.json first,
            # so the menu, exports and bundles see them too
            try:
                folded = case_info.fold_edits(case_dir)
                if folded:
                    print(f"case information: {', '.join(folded)} edited in the browser, written into case_info.json",
                          file=sys.stderr, flush=True)
            except (OSError, ValueError) as exc:
                print(f"note: the browser's case information edits weren't written into case_info.json: {exc}",
                      file=sys.stderr, flush=True)
            report["case_info"] = case_info.for_summary(case_dir, case_info.default_state(case_dir))
            if not report["hosts"] and report["problems"] and all(p.get("empty") for p in report["problems"]):
                # Every host has no records at all: nothing to summarize, and nothing went wrong
                msg = "case summary not written: no host in the case has records yet (the parsers found nothing)"
                summary.setdefault("warnings", []).append(msg)
                print(f"WARNING: {msg}", file=sys.stderr)
            elif not report["hosts"] and report["problems"]:
                # Never replace a case summary with an empty one (no duckdb module, a locked file, ...).
                raise RuntimeError("case summary not written: " + "; ".join(p["error"] for p in report["problems"]))
            else:
                written = case_report.write_pages(report, case_dir / "case_summary.html")
        if written:
            summary["case_summary"], summary["case_memory"] = written["case_summary"], written["case_memory"]
            if written["case_summary"]:
                print(f"case summary: {written['disk_hosts']} host(s) -> {written['case_summary']}", file=sys.stderr)
            if written["case_memory"]:
                print(f"case memory: {written['memory_hosts']} host(s) with a memory image -> {written['case_memory']}", file=sys.stderr)
    except KeyboardInterrupt:
        code, interrupted = 130, True
    except Exception as exc:  # noqa: BLE001
        summary["error"] = f"{type(exc).__name__}: {exc}"
        print(f"FAILED during the case-wide steps: {exc}", file=sys.stderr)
        code = code or 1
    statuses = [h["status"] for h in summary["hosts"].values()]
    summary["status"] = ("interrupted" if interrupted else "failed" if "failed" in statuses or summary.get("error")
                         else "ok")
    summary["finished"] = _now()
    (case_dir / "postprocess_summary.json").write_text(json.dumps(summary, indent=2))
    print(json.dumps(summary, indent=2))
    return code


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Normalize theramin output, build its DuckDB file, and optionally load it "
                                            "into ClickHouse -- for a case folder (one folder per host) or one host folder.")
    p.add_argument("case_dir", type=Path, nargs="?", help="A case folder, e.g. /cases/MYCASE, or one host folder")
    p.add_argument("--hosts", nargs="+", default=None,
                   help="Case folder: only these host folders (each has its own <host>/<HOST>.duckdb)")
    p.add_argument("--check-clickhouse", action="store_true", help="Only report whether ClickHouse is reachable")
    p.add_argument("--output-dir", type=Path, default=None, help="Host folder: Normalized output (default: <folder>/Normalized)")
    p.add_argument("--comp-name", default=None, help="Host folder: default the folder's name")
    p.add_argument("--renormalize", action="store_true",
                   help="Rebuild Normalized/ and the DuckDB file even when they are up to date")
    p.add_argument("--workers", type=int, default=None,
                   help=f"Normalize worker processes (default {normalize.CLI_WORKERS}; 1: one pass)")
    p.add_argument("--no-duckdb", action="store_true")
    p.add_argument("--no-compress", action="store_true",
                   help="Keep the parsers' JSONL and Normalized/ uncompressed (by default both end as .jsonl.zst)")
    p.add_argument("--duckdb-path", type=Path, default=None,
                   help="Host folder only; default <host folder>/<HOST>.duckdb")
    p.add_argument("--clickhouse", action="store_true",
                   help="Also load the DuckDB file's rows into ClickHouse (th_case_query.py's /search)")
    p.add_argument("--clickhouse-url", default=None,
                   help=f"Default: $THERAMIN_CLICKHOUSE_URL, else {clickhouse_search.DEFAULT_URL}")
    p.add_argument("--keyword-list", action="append", default=[], metavar="NAME",
                   help="The case summary's Keyword hits: also run this saved keyword list (repeatable); the case's IOC "
                        "list and the stock lists always run")
    p.add_argument("--no-keywords", action="store_true", help="No Keyword hits in the case summary")
    p.add_argument("--no-summary", action="store_true",
                   help="Don't write the case summary (theramin's TH_WORK_DIR: a host post-processed on a local disk, "
                        "then moved into its case, where the summary is built)")
    p.add_argument("--rebuild-summary", action="store_true",
                   help="Build every host's part of the case summary again (normally a host whose DuckDB file, theramin "
                        "version, keyword lists and rules haven't changed is reused from .<HOST>.duckdb.summary-cache.json.zst)")
    p.add_argument("--no-lock", action="store_true",
                   help="Don't wait for another post-processing run on this machine (by default one runs at a time)")
    p.add_argument("--case-name", default=None, help="Default for a case folder: its name (the summary's title; ClickHouse files it by the folder's name)")
    return p


def main() -> None:
    p = build_arg_parser()
    args = p.parse_args()
    term_colour.install()   # on a terminal only: the menu's colours (files, pipes and the run log stay plain)
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s: %(message)s", stream=sys.stderr)
    # Here only: the app parses its own arguments with this parser, and runs normalize in one pass
    if args.workers is None:
        args.workers = normalize.CLI_WORKERS

    if args.check_clickhouse:
        sys.exit(check_clickhouse(args))
    if args.case_dir is None:
        p.error("a case or host folder is required")
    case_dir = args.case_dir.resolve()
    if not case_dir.is_dir():
        sys.exit(f"Not a folder: {case_dir}")
    if not args.no_lock:
        acquire_lock()
    from theramin_core.core import resources
    print(resources.describe().replace(f"normalize workers {resources.workers()}", f"normalize workers {args.workers}"),
          file=sys.stderr)
    if is_host_folder(case_dir):
        if args.hosts:
            p.error("--hosts is for a case folder; this is a host folder")
        sys.exit(run_host_folder(args, case_dir))
    sys.exit(run_case(args, case_dir))


if __name__ == "__main__":
    main()

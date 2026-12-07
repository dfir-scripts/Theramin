#!/usr/bin/env python3
r"""
clickhouse_search.py
====================
A case's records in ClickHouse, for th_case_query.py's /search page; it
replaced Elasticsearch/Kibana (2026-10-31). Installed as
/opt/venv/bin/th_clickhouse.py:

    th_postprocess.py /cases/MYCASE --clickhouse          # loads it after the DuckDB file (theramin does this)
    th_clickhouse.py load /cases/MYCASE/MYCASE.duckdb [--folders HOST ...]
    th_clickhouse.py check                                 # reachable? exit 0/1, one line
    th_case_query.py /cases/MYCASE                         # /search when ClickHouse is reachable

load: a DuckDB file's records (theramin's <case>.duckdb, or a host folder's
<HOST>.duckdb), exported to Parquet by DuckDB and streamed into
<database>.records. Case is the file's name without .duckdb; Folder is the
host folder each record's Normalized/ file is in, so one host's rows are
replaced (--folders) the way the DuckDB file replaces them, or with no
--folders every row of that Case.

The server: THERAMIN_CLICKHOUSE_URL (default http://127.0.0.1:8123, the
installed service, listening on this machine only), _USER (default) and
_DATABASE (theramin), each from the environment, else /etc/theramin.conf
(resources.setting: so every command and the case server reach another
machine's ClickHouse once the installer writes its address there). The
password: THERAMIN_CLICKHOUSE_PASSWORD (environment), else the first line of
the file THERAMIN_CLICKHOUSE_PASSWORD_FILE names (/etc/theramin-clickhouse.secret,
never the password itself in theramin.conf, which is 0644), else empty.
HTTP interface, urllib only; searches run with readonly=2 and bound
parameters ({name:String}), never values pasted into SQL.

Search text is a case-insensitive substring of Body (message, source_path
and data, as case_mcp.py's search tool), so it finds what that tool finds;
words must all appear, "quoted text" is one piece, -word excludes.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Optional

DEFAULT_URL = "http://127.0.0.1:8123"
DEFAULT_DATABASE = "theramin"
TABLE = "records"

# The fields the page counts and filters on: URL name -> column. Only these reach the SQL as column names.
FIELDS = {"host": "Host", "artifact_type": "ArtifactType", "parser": "Parser", "alert_level": "AlertLevel",
          "user": "User", "source_tool": "SourceTool", "case": "Case"}
FACETS = ["artifact_type", "parser", "alert_level", "user", "source_tool", "host", "case"]

_DDL = """
CREATE TABLE IF NOT EXISTS {db}.{table} (
  Case LowCardinality(String), Folder LowCardinality(String), Host LowCardinality(String),
  Timestamp DateTime64(6, 'UTC'), NoTime Bool,
  ArtifactType LowCardinality(String), Parser LowCardinality(String), SourceTool LowCardinality(String),
  User LowCardinality(String), AlertLevel LowCardinality(String), TimestampDesc LowCardinality(String),
  Message String, SourcePath String, DocId String, Body String
) ENGINE = MergeTree PARTITION BY Case ORDER BY (Case, Host, Timestamp)
"""
# One partition per Case (2026-11-19): a case's rows are in parts of their own, so removing or reloading a whole case
# drops its partition (no rewrite, no free space needed) and a host's reload rewrites only that case's parts. Before,
# merged parts mixed cases, and deleting one rewrote parts holding the others (the full disk of 2026-11-05).
PARTITION_KEY = "Case"
COLUMNS = ["Case", "Folder", "Host", "Timestamp", "NoTime", "ArtifactType", "Parser", "SourceTool", "User",
           "AlertLevel", "TimestampDesc", "Message", "SourcePath", "DocId", "Body"]

# DuckDB side of load(). Folder from filename (<host folder>/Normalized/<file>.jsonl), the key the DuckDB file
# replaces a host's rows by; Host the record's computer_name, else that folder (theramin's name for the host), else
# the database's folder.
_FOLDER = r"regexp_extract(coalesce(filename, ''), '([^/]+)/Normalized/[^/]*$', 1)"
_EXPORT = """
copy (select ? as "Case", {folder} as Folder, coalesce(computer_name, nullif({folder}, ''), ?) as Host,
  coalesce(timestamp_utc, timestamp '1970-01-01') as "Timestamp", timestamp_utc is null as NoTime,
  coalesce(artifact_type, '') as ArtifactType, coalesce(parser, '') as Parser, coalesce(source_tool, '') as SourceTool,
  coalesce("user", '') as "User", coalesce(alert_level, '') as AlertLevel, coalesce(timestamp_desc, '') as TimestampDesc,
  coalesce(message, '') as Message, coalesce(source_path, '') as SourcePath, doc_id as DocId,
  concat_ws(' ', message, source_path, cast(data as varchar)) as Body
  from records {where}) to '{out}' (format parquet, compression zstd, row_group_size 32768)
"""


# The INSERT's memory. ClickHouse's defaults read up to 4 GiB of Parquet ahead (the memory high watermark) on 4
# threads into 256 MB blocks -- more than a server capped at half of a small machine's RAM: TESTDC01's 16.5M records
# failed with MEMORY_LIMIT_EXCEEDED at 3.16 GiB on an 8 GB VM.
INSERT_SETTINGS = {"input_format_parquet_memory_high_watermark": 256 << 20, "max_parsing_threads": 2,
                   "max_insert_threads": 1, "min_insert_block_size_bytes": 64 << 20}


class ClickHouseError(Exception):
    pass


def _setting(key: str) -> str:
    """The environment's value, else /etc/theramin.conf's (resources.setting); the environment only when resources
    isn't importable (a standalone copy)."""
    try:
        from theramin_core.core.resources import setting
    except ImportError:
        return os.environ.get(key, "").strip()
    return setting(key)


def is_local(url: str) -> bool:
    """The URL names this machine (loopback, or no host): the ClickHouse the installer put here."""
    host = (urllib.parse.urlsplit(url).hostname or "").lower()
    return host in ("", "localhost", "::1") or host.startswith("127.")


class ClickHouse:
    def __init__(self, url: Optional[str] = None, database: Optional[str] = None, user: Optional[str] = None,
                 password: Optional[str] = None, timeout: float = 60):
        url = url or _setting("THERAMIN_CLICKHOUSE_URL") or DEFAULT_URL
        database = database or _setting("THERAMIN_CLICKHOUSE_DATABASE") or DEFAULT_DATABASE
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", database):
            raise ValueError(f"database name: letters, digits and _ only: {database!r}")
        self.url, self.database, self.timeout = url.rstrip("/"), database, timeout
        self.user = user or _setting("THERAMIN_CLICKHOUSE_USER") or "default"
        # A password file that can't be read is said at the first request (not here: callers make one to check)
        self.password_problem = None
        if password is not None:
            self.password = password
        elif os.environ.get("THERAMIN_CLICKHOUSE_PASSWORD") is not None:
            self.password = os.environ["THERAMIN_CLICKHOUSE_PASSWORD"]
        else:
            self.password = ""
            name = _setting("THERAMIN_CLICKHOUSE_PASSWORD_FILE")
            if name:
                try:
                    self.password = Path(name).read_text(encoding="utf-8").splitlines()[0].strip()
                    if any(ord(c) < 32 or ord(c) == 127 for c in self.password):
                        self.password_problem = (f"the ClickHouse password file {name} holds control characters (a "
                                                 "terminal's paste markers, ESC[200~): write the password into it again")
                except IndexError:
                    self.password_problem = f"the ClickHouse password file {name} is empty"
                except OSError as exc:
                    self.password_problem = (f"the ClickHouse password file {name} can't be read ({exc.strerror}): "
                                             "run as root, or as the case server's user")

    def _post(self, sql: str, params: Optional[dict] = None, settings: Optional[dict] = None,
              body: Any = None, length: Optional[int] = None, use_database: bool = True,
              timeout: Optional[float] = None) -> bytes:
        """body: bytes or a file opened for reading (length: its size), sent as the data of the query in sql.
        use_database False: no default database (it may not exist yet)."""
        if self.password_problem:
            raise ClickHouseError(f"{self.url}: {self.password_problem}")
        q = {"database": self.database} if use_database and not sql.lstrip().upper().startswith("CREATE DATABASE") else {}
        q.update(settings or {})
        q.update({f"param_{k}": _escape(v) for k, v in (params or {}).items()})
        headers = {"X-ClickHouse-User": self.user, "X-ClickHouse-Key": self.password}
        if body is None:
            data = sql.encode()
        else:
            q["query"] = sql
            data = body
            if length is not None:
                headers["Content-Length"] = str(length)
        req = urllib.request.Request(f"{self.url}/?{urllib.parse.urlencode(q)}", data=data, method="POST",
                                     headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=timeout or self.timeout) as r:
                return r.read()
        except urllib.error.HTTPError as exc:
            raise ClickHouseError(exc.read().decode(errors="replace").strip()[:2000]) from None
        except OSError as exc:
            raise ClickHouseError(f"{self.url}: {exc}") from None

    def execute(self, sql: str, params: Optional[dict] = None, settings: Optional[dict] = None,
                timeout: Optional[float] = None) -> None:
        self._post(sql, params, settings, timeout=timeout)

    def query(self, sql: str, params: Optional[dict] = None, max_seconds: int = 30) -> tuple[list[str], list[list]]:
        """(columns, rows); read-only (readonly=2: no writes, settings below still apply)."""
        out = json.loads(self._post(sql + " FORMAT JSONCompact", params,
                                    {"readonly": 2, "max_execution_time": max_seconds}) or b"{}")
        return [m["name"] for m in out.get("meta", [])], out.get("data", [])

    def ping(self) -> str:
        """The server's version; works before the theramin database exists."""
        return json.loads(self._post("select version() FORMAT JSONCompact", settings={"readonly": 2},
                                     use_database=False))["data"][0][0]

    def table_exists(self) -> bool:
        _, rows = self.query("select count() from system.tables where database = {db:String} and name = {t:String}",
                             {"db": self.database, "t": TABLE})
        return bool(int(rows[0][0]))


class ArrayParam(str):
    """An Array(String) parameter's text from _array: its quoted elements are already escaped, and ClickHouse
    decodes it once, as an array literal -- doubling its backslashes again would leave two in every element."""


def _escape(v: Any) -> str:
    """A query parameter as ClickHouse's HTTP interface reads it: backslash escapes are decoded, so double them
    (not in an ArrayParam's text, decoded once as an array literal)."""
    if isinstance(v, ArrayParam):
        return str(v).replace("\t", "\\t").replace("\n", "\\n").replace("\r", "\\r")
    return str(v).replace("\\", "\\\\").replace("\t", "\\t").replace("\n", "\\n").replace("\r", "\\r")


def _contains(param: str, piece: str) -> str:
    """Case-insensitive substring test of Body. An ASCII piece can use the faster byte-wise function: no byte of a
    multi-byte UTF-8 character can match ASCII."""
    fn = "positionCaseInsensitive" if piece.isascii() else "positionCaseInsensitiveUTF8"
    return f"{fn}(Body, {{{param}:String}})"


def host_file(db_path: Path) -> bool:
    """A host's own file: <case>/<HOST>/<HOST>.duckdb, beside the host's Normalized/ output."""
    return (db_path.parent / "Normalized").is_dir()


def case_name(db_path: Path) -> str:
    """The Case a DuckDB file's rows carry: a host's own file, its case folder's name; otherwise the file's name
    without .duckdb (<case>.duckdb, the shared file of cases processed before 2026-11-01)."""
    if host_file(db_path):
        return db_path.resolve().parent.parent.name
    return db_path.name[:-len(".duckdb")] if db_path.name.endswith(".duckdb") else db_path.name


def prepare(ch: ClickHouse, report=None) -> None:
    """The database and table; a table from before Folder (the test branch's) is replaced, one from before the
    partition by Case is copied into the new shape (repartition)."""
    ch.execute(f"CREATE DATABASE IF NOT EXISTS {ch.database}")
    if ch.table_exists():
        _, cols = ch.query("select name from system.columns where database = {db:String} and table = {t:String} "
                           "order by position", {"db": ch.database, "t": TABLE})
        if [c[0] for c in cols] != COLUMNS:
            ch.execute(f"DROP TABLE {TABLE}")
        elif partition_key(ch) != PARTITION_KEY:
            try:
                repartition(ch, report)
            except ClickHouseError as exc:
                # Not fatal: the old table still loads and removes (by rewriting parts), as before
                (report or (lambda line: print(line, file=sys.stderr, flush=True)))(f"ClickHouse: warning: {exc}")
    ch.execute(_DDL.format(db=ch.database, table=TABLE))


def partition_key(ch: ClickHouse) -> str:
    _, rows = ch.query("select partition_key from system.tables where database = {db:String} and name = {t:String}",
                       {"db": ch.database, "t": TABLE})
    return rows[0][0] if rows else ""


# The copy made by repartition; it exists only while one runs (or after one that was cut off)
REPARTITION_TABLE = TABLE + "_repartition"
REPARTITION_TIMEOUT = 6 * 3600


def repartition(ch: ClickHouse, report=None) -> dict:
    """A records table from before 2026-11-19 (no partition) -> one partition per Case, inside ClickHouse: the rows
    copied into a new table (INSERT ... SELECT; it needs free space for about the table's size), the two swapped
    (EXCHANGE TABLES: searches see the old table until then, the new one after), the old one dropped. Made with
    CREATE TABLE (not IF NOT EXISTS), so a second machine starting the same copy is refused, not duplicating rows.
    A copy left by a run that was cut off is dropped first. {"rows", "bytes", "seconds"}; nothing to do: rows 0."""
    report = report or (lambda line: print(line, file=sys.stderr, flush=True))
    t0 = time.time()
    if not ch.table_exists() or partition_key(ch) == PARTITION_KEY:
        return {"rows": 0, "bytes": 0, "seconds": 0.0}
    _, tot = ch.query("select sum(bytes_on_disk) from system.parts where database = {db:String} "
                      "and table = {t:String} and active", {"db": ch.database, "t": TABLE})
    size = int(tot[0][0] or 0) if tot else 0
    # The rows a search sees, which the copy must have. Not the parts' row total: it still counts rows a host's
    # reload deleted (lightweight DELETE: hidden at once, removed at a later merge), which the copy leaves out -- the
    # live table here, 2026-11-20: 86,379,268 in its parts, 74,832,165 rows (= every case's count).
    _, n = ch.query(f"select count() from {TABLE}")
    rows = int(n[0][0]) if n else 0
    sp = disk_space(ch)
    if sp["free"] < size + SPACE_MARGIN:
        raise ClickHouseError(
            f"ClickHouse's table is stored the old way (not split by case) and copying it into the new shape needs "
            f"about {_gb(size + SPACE_MARGIN)} free; {_gb(sp['free'])} is free on its disk ({sp['path'] or 'its data '
            'folder'}). Free space there (or remove cases no longer needed: option 8), then post-process again")
    report(f"ClickHouse: splitting the records table by case, once ({rows:,} rows, {_gb(size)}; searches go on "
           "meanwhile) ...")
    _, left = ch.query("select count() from system.tables where database = {db:String} and name = {t:String}",
                       {"db": ch.database, "t": REPARTITION_TABLE})
    if int(left[0][0]):
        ch.execute(f"DROP TABLE {REPARTITION_TABLE} SYNC")
    try:
        ch.execute(_DDL.replace("IF NOT EXISTS ", "").format(db=ch.database, table=REPARTITION_TABLE))
    except ClickHouseError as exc:
        if "already exists" in str(exc):
            raise ClickHouseError("another machine is splitting ClickHouse's records table by case now: "
                                  "post-process again when it has finished") from None
        raise
    cols = ", ".join(COLUMNS)
    try:
        ch.execute(f"INSERT INTO {REPARTITION_TABLE} ({cols}) SELECT {cols} FROM {TABLE}", settings={
            "max_partitions_per_insert_block": 0, "max_insert_threads": 1, "max_threads": 2,
            "max_execution_time": 0}, timeout=REPARTITION_TIMEOUT)
        _, n = ch.query(f"select count() from {REPARTITION_TABLE}")
        if int(n[0][0]) < rows:
            raise ClickHouseError(f"the copy has {int(n[0][0]):,} rows of {rows:,}")
        ch.execute(f"EXCHANGE TABLES {TABLE} AND {REPARTITION_TABLE}")
    except ClickHouseError as exc:
        try:
            ch.execute(f"DROP TABLE IF EXISTS {REPARTITION_TABLE} SYNC")
        except ClickHouseError:
            pass
        raise ClickHouseError(f"splitting ClickHouse's records table by case failed; the old table is left as it "
                              f"was: {exc}") from None
    ch.execute(f"DROP TABLE {REPARTITION_TABLE} SYNC")
    out = {"rows": rows, "bytes": size, "seconds": round(time.time() - t0, 1)}
    report(f"ClickHouse: records table split by case in {out['seconds']} s")
    return out


def _drop_case(ch: ClickHouse, case: str) -> None:
    """A Case's rows gone at once: its partition dropped (no parts rewritten, no space needed). By partition ID, read
    from the rows themselves, so the case's name never has to be written into the SQL. Only on a table split by
    case: an older table's one partition ("all") holds every case."""
    if partition_key(ch) != PARTITION_KEY:
        raise ClickHouseError("the records table isn't split by case: a partition would hold every case")
    _, ids = ch.query(f"select distinct _partition_id from {TABLE} where Case = {{case:String}}", {"case": case})
    for (pid,) in ids:
        if not re.fullmatch(r"[0-9a-f]+", pid or ""):
            raise ClickHouseError(f"unexpected partition ID {pid!r} for case {case!r}")
        ch.execute(f"ALTER TABLE {TABLE} DROP PARTITION ID '{pid}'", settings={"mutations_sync": 2},
                   timeout=DELETE_TIMEOUT)


# A delete waits (mutations_sync) until ClickHouse has rewritten the parts holding the rows: seconds normally
DELETE_TIMEOUT = 600
# Kept free beyond what a load needs (merges after the INSERT)
SPACE_MARGIN = 256 * 2**20


def _gb(n: int) -> str:
    return f"{n / 2**30:.1f} GB"


def disk_space(ch: ClickHouse, case: Optional[str] = None) -> dict:
    """{"free", "path", "largest_part", "pending_mutations", "mutation_failure"} for the records table's disks;
    with `case`, largest_part is that case's (its partition's: a delete of its rows rewrites only those)."""
    _, disks = ch.query("select name, path, free_space from system.disks")
    in_case, args = "", {"db": ch.database, "t": TABLE}
    if case is not None:
        _, ids = ch.query(f"select distinct _partition_id from {TABLE} where Case = {{case:String}}", {"case": case})
        in_case, args = " and has({ids:Array(String)}, partition_id)", {**args, "ids": _array([i for (i,) in ids])}
    _, parts = ch.query("select disk_name, max(bytes_on_disk) from system.parts where database = {db:String} "
                        "and table = {t:String} and active" + in_case + " group by disk_name", args)
    _, muts = ch.query("select count(), any(latest_fail_reason) from system.mutations where database = {db:String} "
                       "and table = {t:String} and not is_done", {"db": ch.database, "t": TABLE})
    used = {d for d, _ in parts} or {"default"}
    mine = [d for d in disks if d[0] in used] or disks[:1]
    free_disk = min(mine, key=lambda d: int(d[2])) if mine else ["default", "", 0]
    return {"free": int(free_disk[2]), "path": free_disk[1], "largest_part": max((int(b) for _, b in parts), default=0),
            "pending_mutations": int(muts[0][0]) if muts else 0, "mutation_failure": (muts[0][1] if muts else "") or ""}


def check_space(ch: ClickHouse, new_bytes: int, action: str = "this load",
                then: str = "post-process again (option 6)", case: Optional[str] = None,
                rewrite: bool = True) -> None:
    """Refuses a load ClickHouse has no room for: a delete rewrites the parts holding the rows (the largest part at
    most: with `case`, that case's largest), then the new rows need about their Parquet size. On a full disk the
    delete waits for space instead of failing, and the load ended in a bare time-out (lab-case, 2026-11-05: 1.3 GB
    free, a 1.38 GB part). rewrite False: nothing is rewritten (a whole case's partition is dropped)."""
    sp = disk_space(ch, case)
    if not rewrite:
        sp["largest_part"] = 0
    need = sp["largest_part"] + new_bytes + SPACE_MARGIN
    if sp["free"] < need:
        raise ClickHouseError(
            f"ClickHouse has {_gb(sp['free'])} free on its disk ({sp['path'] or 'its data folder'}); {action} needs "
            f"about {_gb(need)} (a delete rewrites a data part, the largest is {_gb(sp['largest_part'])}"
            + (f", and about {_gb(new_bytes)} of new rows" if new_bytes else "") + f"). Free space on that disk, then {then}")


def _waited(ch: ClickHouse, exc: ClickHouseError) -> ClickHouseError:
    """A delete that timed out, with what ClickHouse is waiting for."""
    try:
        sp = disk_space(ch)
    except ClickHouseError:
        return exc
    why = f"{sp['pending_mutations']} delete(s) still being applied; {_gb(sp['free'])} free on ClickHouse's disk"
    if sp["mutation_failure"]:
        why += f"; ClickHouse says: {sp['mutation_failure'][:300]}"
    elif sp["free"] < sp["largest_part"] + SPACE_MARGIN:
        why += f", less than its largest data part ({_gb(sp['largest_part'])}) needs to be rewritten: free space"
    return ClickHouseError(f"deleting the old rows didn't finish in {DELETE_TIMEOUT} s ({why}). {exc}")


def _delete(ch: ClickHouse, sql: str, params: dict) -> None:
    try:
        ch.execute(sql, params, {"mutations_sync": 2}, timeout=DELETE_TIMEOUT)
    except ClickHouseError as exc:
        if "timed out" in str(exc):
            raise _waited(ch, exc) from None
        raise


def load(db_path: Path, ch: ClickHouse, folders: Optional[list[str]] = None) -> dict:
    """A DuckDB file's records -> <database>.records. folders: only these host folders' rows, replacing theirs;
    None: every row, replacing the whole Case -- for a host's own file, only its folder's (its Case is the case
    folder's, shared with the other hosts). {"case", "records", "by_host": {host: n}, "seconds"}."""
    import duckdb
    from theramin_core.core.resources import limit_duckdb
    t0 = time.time()
    case = case_name(db_path)
    if folders is None and host_file(db_path):
        folders = [db_path.parent.name]
    prepare(ch)
    where, args = "", [case, db_path.parent.name]
    if folders is not None:
        if not folders:
            return {"case": case, "records": 0, "by_host": {}, "seconds": 0.0}
        where = f"where {_FOLDER} in ({', '.join('?' for _ in folders)})"
        args += list(folders)
    with tempfile.TemporaryDirectory(prefix="th_clickhouse_") as tmp:
        out = Path(tmp) / "records.parquet"
        con = duckdb.connect(str(db_path), read_only=True)
        try:
            limit_duckdb(con)
            con.execute(_EXPORT.format(folder=_FOLDER, where=where, out=str(out).replace("'", "''")), args)
        finally:
            con.close()
        split = partition_key(ch) == PARTITION_KEY
        check_space(ch, out.stat().st_size, case=case, rewrite=folders is not None or not split)
        # Removed before the INSERT (the partition dropped, or a lightweight DELETE applied before it is answered:
        # mutations_sync), so a search never sees both
        if folders is None and split:
            _drop_case(ch, case)
        elif folders is None:
            _delete(ch, f"DELETE FROM {TABLE} WHERE Case = {{case:String}}", {"case": case})
        else:
            _delete(ch, f"DELETE FROM {TABLE} WHERE Case = {{case:String}} AND has({{folders:Array(String)}}, Folder)",
                    {"case": case, "folders": _array(folders)})
        with open(out, "rb") as f:
            ch._post(f"INSERT INTO {TABLE} ({', '.join(COLUMNS)}) FORMAT Parquet", settings=INSERT_SETTINGS,
                     body=f, length=out.stat().st_size)
    _, rows = ch.query(f"select Host, count() from {TABLE} where Case = {{case:String}}"
                       + (" and has({folders:Array(String)}, Folder)" if folders is not None else "")
                       + " group by Host order by Host",
                       {"case": case, **({"folders": _array(folders)} if folders is not None else {})})
    by_host = {h: int(n) for h, n in rows}
    return {"case": case, "records": sum(by_host.values()), "by_host": by_host, "seconds": round(time.time() - t0, 1)}


def case_databases(case_dir: Path) -> list[Path]:
    """What a case's rows are loaded from: each host's own file (<case>/<HOST>/<HOST>.duckdb beside Normalized/), or,
    for a case processed before 2026-11-01 with none, its shared <case>.duckdb file(s)."""
    hosts = [d / f"{d.name}.duckdb" for d in sorted(case_dir.iterdir()) if d.is_dir() and not d.name.startswith(".")
             and (d / f"{d.name}.duckdb").is_file() and host_file(d / f"{d.name}.duckdb")]
    return hosts or sorted(f for f in case_dir.glob("*.duckdb") if f.is_file())


def reload_all(ch: ClickHouse, folders: list[Path], report=None) -> dict:
    """Every case's rows loaded again from its DuckDB files (a ClickHouse moved, rebuilt or emptied): `folders` are
    case folders or folders of case folders (the cases root). A case's host folders not in it any more lose their
    rows (keep_folders). One case at a time; a case that fails is reported and the others go on.
    {"cases": n, "hosts": n, "records": n, "failed": [(case, error)], "seconds"}."""
    report = report or (lambda line: print(line, file=sys.stderr, flush=True))
    t0 = time.time()
    seen, todo = set(), []
    for f in folders:
        f = f.resolve()
        for c in ([f] if case_databases(f) else sorted(d for d in f.iterdir() if d.is_dir() and not d.name.startswith("."))):
            if c not in seen and case_databases(c):
                seen.add(c)
                todo.append(c)
    out = {"cases": 0, "hosts": 0, "records": 0, "failed": []}
    for case_dir in todo:
        dbs = case_databases(case_dir)
        try:
            n = 0
            for db in dbs:
                r = load(db, ch)
                n += r["records"]
                out["hosts"] += len(r["by_host"])
            if host_file(dbs[0]):
                keep_folders(ch, case_dir.name, [db.parent.name for db in dbs])
            out["cases"] += 1
            out["records"] += n
            report(f"{case_dir.name}: {n:,} records from {len(dbs)} file(s)")
        except (ClickHouseError, OSError) as exc:
            out["failed"].append((case_dir.name, str(exc)))
            report(f"{case_dir.name}: FAILED: {exc}")
        except Exception as exc:  # noqa: BLE001 -- a damaged DuckDB file: the other cases still load
            out["failed"].append((case_dir.name, f"{type(exc).__name__}: {exc}"))
            report(f"{case_dir.name}: FAILED: {type(exc).__name__}: {exc}")
    out["seconds"] = round(time.time() - t0, 1)
    return out


def keep_folders(ch: ClickHouse, case: str, folders: list[str]) -> None:
    """Deletes a Case's rows from host folders not in `folders` (a host folder removed from the case, or rows
    loaded from a shared <case>.duckdb with no folder): after a full reload, which loads each host's file."""
    if ch.table_exists():
        _delete(ch, f"DELETE FROM {TABLE} WHERE Case = {{case:String}} AND NOT has({{folders:Array(String)}}, Folder)",
                {"case": case, "folders": _array(folders)})


# ---- search ----

# The search text: words (each must appear, anywhere, ignoring case), "quoted text" as one piece, - in front of a word,
# a phrase or a group excludes it, OR (in capitals) or | between two parts takes either, ( ) groups. Without OR or
# brackets it is what it always was: every piece must appear, none of the excluded. A lowercase "or" is a word.
# A tree: ("term", text) | ("not", node) | ("and", [nodes]) | ("or", [nodes]); None for an empty search.
_TOKEN = re.compile(r'(-?)"([^"]*)"|(-?\()|(\))|(\S+)')


def _tokens(q: str) -> list[tuple[str, str]]:
    """[(kind, text)]: term, -term, (, -(, ), or. A bracket at a word's start or end is a bracket of its own."""
    out = []
    for m in _TOKEN.finditer(q or ""):
        if m.group(2) is not None:
            out.append(("-term" if m.group(1) else "term", m.group(2)))
        elif m.group(3):
            out.append(("-(" if m.group(3).startswith("-") else "(", ""))
        elif m.group(4):
            out.append((")", ""))
        else:
            w = m.group(5)
            if w in ("OR", "|"):
                out.append(("or", ""))
                continue
            close = 0
            while w.endswith(")") and len(w) > 1 and w.count(")") > w.count("("):
                w, close = w[:-1], close + 1
            neg = w.startswith("-") and len(w) > 1
            out.append(("-term" if neg else "term", w[1:] if neg else w))
            out.extend([(")", "")] * close)
    return [t for t in out if t[0] != "term" and t[0] != "-term" or t[1]]


def parse_query(q: str):
    """The search text as a tree (see above), or None when it holds nothing to look for. Unbalanced brackets are
    forgiven: a missing ) closes at the end, a stray one is ignored."""
    toks, i = _tokens(q), 0

    def expr():
        nonlocal i
        alts, cur = [], []
        while i < len(toks):
            kind, text = toks[i]
            if kind == ")":
                i += 1
                if depth[0]:
                    break
                continue                      # a stray ): ignored
            i += 1
            if kind == "or":
                if cur:
                    alts.append(cur)
                cur = []
            elif kind in ("term", "-term"):
                node = ("term", text)
                cur.append(("not", node) if kind == "-term" else node)
            else:                             # ( or -(
                depth[0] += 1
                inner = expr()
                depth[0] -= 1
                if inner is not None:
                    cur.append(("not", inner) if kind == "-(" else inner)
        if cur:
            alts.append(cur)
        groups = [g[0] if len(g) == 1 else ("and", g) for g in alts]
        return None if not groups else groups[0] if len(groups) == 1 else ("or", groups)
    depth = [0]
    return expr()


def parse_text(q: str) -> tuple[list[str], list[str]]:
    """(pieces to look for, pieces excluded), from the tree: what highlighting and the plain searches use. Without OR
    or brackets, exactly the pieces that must and mustn't appear."""
    want, not_want = [], []

    def walk(node, neg):
        if node is None:
            return
        if node[0] == "term":
            (not_want if neg else want).append(node[1])
        elif node[0] == "not":
            walk(node[1], not neg)
        else:
            for n in node[1]:
                walk(n, neg)
    walk(parse_query(q), False)
    return want, not_want


def query_matches(tree, text: str) -> bool:
    """The tree tested against text, already lowercased (the Case files search: the same rules as the record search)."""
    if tree is None:
        return True
    kind = tree[0]
    if kind == "term":
        return tree[1].lower() in text
    if kind == "not":
        return not query_matches(tree[1], text)
    if kind == "and":
        return all(query_matches(n, text) for n in tree[1])
    return any(query_matches(n, text) for n in tree[1])


def query_sql(tree, params: dict, prefix: str = "q") -> Optional[str]:
    """The tree as a ClickHouse condition on Body, each piece a bound parameter (prefix0, prefix1 ...)."""
    if tree is None:
        return None
    kind = tree[0]
    if kind == "term":
        name = f"{prefix}{sum(1 for k in params if k.startswith(prefix))}"
        while name in params:
            name += "_"
        params[name] = tree[1]
        return f"{_contains(name, tree[1])} > 0"
    if kind == "not":
        return f"not ({query_sql(tree[1], params, prefix)})"
    joiner = " and " if kind == "and" else " or "
    return "(" + joiner.join(query_sql(n, params, prefix) for n in tree[1]) + ")"


def parse_filters(values: list[str]) -> list[tuple[str, str, bool]]:
    """f=field:value (or -field:value to exclude) -> [(column, value, exclude)], unknown fields dropped."""
    out = []
    for v in values:
        neg = v.startswith("-")
        field, sep, value = v[1 if neg else 0:].partition(":")
        if sep and field in FIELDS:
            out.append((FIELDS[field], value, neg))
    return out


def _array(values: list[str]) -> str:
    """An Array(String) query parameter's text: ['a', 'b'] with quotes and backslashes escaped."""
    return ArrayParam("[" + ", ".join("'" + v.replace("\\", "\\\\").replace("'", "\\'") + "'" for v in values) + "]")


def where_clause(cases, q: str, filters: list[str], start: Optional[datetime], end: Optional[datetime]
                 ) -> tuple[str, dict]:
    """The WHERE clause and its parameters; every value bound, column names only from FIELDS.
    cases: one Case or a list (th_case_query.py's DuckDB files)."""
    cases = [cases] if isinstance(cases, str) else list(cases)
    params: dict[str, Any] = {"cases": _array(cases)}
    parts = ["has({cases:Array(String)}, Case)"]
    text = query_sql(parse_query(q), params)
    if text:
        parts.append(text)
    for i, (column, value, neg) in enumerate(parse_filters(filters)):
        params[f"f{i}"] = value
        parts.append(f"{column} {'!=' if neg else '='} {{f{i}:String}}")
    if start:
        params["start"] = start.strftime("%Y-%m-%d %H:%M:%S.%f")
        parts.append("Timestamp >= {start:DateTime64(6, 'UTC')} and not NoTime")
    if end:
        params["end"] = end.strftime("%Y-%m-%d %H:%M:%S.%f")
        parts.append("Timestamp < {end:DateTime64(6, 'UTC')} and not NoTime")
    return " and ".join(parts), params


# Histogram bucket sizes, smallest first: (seconds, name). Week, month and year are calendar buckets
# (Monday, the 1st, 1 January); their seconds are only for choosing the size.
_BUCKETS = [(60, "1 minute"), (600, "10 minute"), (3600, "1 hour"), (6 * 3600, "6 hour"), (86400, "1 day"),
            (7 * 86400, "1 week"), (30 * 86400, "1 month"), (365 * 86400, "1 year")]
_SECONDS = dict((name, sec) for sec, name in _BUCKETS)
_DAY = "1 day"  # the coarsest bucket ClickHouse groups by; Python merges into weeks, months and years


def bucket_for(span_seconds: float, bars: int = 60) -> tuple[int, str]:
    for seconds, interval in _BUCKETS:
        if span_seconds / seconds <= bars:
            return seconds, interval
    return _BUCKETS[-1]


def bucket_start(t: datetime, interval: str) -> datetime:
    if interval == "1 year":
        return datetime(t.year, 1, 1)
    if interval == "1 month":
        return datetime(t.year, t.month, 1)
    if interval == "1 week":
        d = datetime(t.year, t.month, t.day)
        return d - timedelta(days=d.weekday())
    sec = _SECONDS[interval]
    epoch = datetime(1970, 1, 1)
    return epoch + timedelta(seconds=int((t - epoch).total_seconds() // sec * sec))


def bucket_next(t: datetime, interval: str) -> datetime:
    if interval == "1 year":
        return datetime(t.year + 1, 1, 1)
    if interval == "1 month":
        return datetime(t.year + (t.month == 12), t.month % 12 + 1, 1)
    return t + timedelta(seconds=_SECONDS[interval])


def _grain(start: Optional[datetime], end: Optional[datetime]) -> str:
    """The bucket ClickHouse groups by. With a From/To range: the finest giving at most 2,000 buckets over it, so
    the histogram of whatever part of the range matches can be as fine as a minute. Without one: an hour (a search
    whose hits span a few hours gets hourly bars; a bar's range then shows minutes). Never coarser than a day:
    Python merges days into weeks (from Monday), months and years."""
    if start and end and end > start:
        seconds, interval = bucket_for((end - start).total_seconds(), bars=2000)
        return interval if seconds <= _SECONDS[_DAY] else _DAY
    return "1 hour"


def histogram(counts: list[tuple[datetime, int]], grain: str, first: datetime, last: datetime
              ) -> tuple[list[tuple[datetime, int, datetime]], str]:
    """counts per grain bucket -> ([(start, count, end)] with empty buckets filled, interval). The interval suits
    the span of first..last, but is never finer than the grain counted."""
    seconds, interval = bucket_for((last - first).total_seconds() or 1)
    if seconds < _SECONDS[grain]:
        interval = grain
    merged: dict[datetime, int] = {}
    for t, n in counts:
        b = bucket_start(t, interval)
        merged[b] = merged.get(b, 0) + n
    out, b, stop = [], bucket_start(first, interval), bucket_start(last, interval)
    while b <= stop and len(out) < 1000:
        nxt = bucket_next(b, interval)
        out.append((b, merged.get(b, 0), nxt))
        b = nxt
    return out, interval


# The record search's sortable columns (its column headers): name -> ClickHouse column. "time", newest first, is the
# default order (the user, 2026-11-22).
SORTS = {"time": "Timestamp", "host": "Host", "type": "ArtifactType", "user": "User", "message": "Message"}


def sort_order(sort: str = "", direction: str = "") -> tuple[str, bool]:
    """(sort column, descending) from the page's sort= and dir=: time is newest first unless dir=asc; another column
    is ascending unless dir=desc."""
    if sort not in SORTS or sort == "time":
        return "time", direction != "asc"
    return sort, direction == "desc"


def order_by(sort: str = "time", desc: bool = True) -> str:
    """The rows' ORDER BY for a sort column (SORTS; anything else is time) and direction. Records without a time, and
    empty values of a text column, come last either way; ties are newest first, then DocId, so pages don't overlap."""
    way = " desc" if desc else ""
    if sort not in SORTS or sort == "time":
        return f"NoTime, Timestamp{way}, DocId{way}"
    col = SORTS[sort]
    return f"{col} = '', {col}{way}, NoTime, Timestamp desc, DocId desc"


def search(ch: ClickHouse, cases, q: str = "", filters: Optional[list[str]] = None,
           start: Optional[datetime] = None, end: Optional[datetime] = None, page: int = 1, per_page: int = 100,
           sort: str = "time", desc: bool = True) -> dict:
    """Counts, field values, a histogram and one page of rows, in two passes: one GROUPING SETS query (the field
    values, the time buckets and the totals), then the page of rows (in order_by(sort, desc)'s order)."""
    t0 = time.time()
    where, params = where_clause(cases, q, filters or [], start, end)
    grain = _grain(start, end)
    keys = [FIELDS[f] for f in FACETS] + [f"if(NoTime, NULL, toStartOfInterval(Timestamp, interval {grain}))"]
    cols = ", ".join(f"{k} as k{i}" for i, k in enumerate(keys))
    sets = ", ".join(f"(k{i})" for i in range(len(keys)))
    _, rows = ch.query(
        f"select {cols}, grouping({', '.join(f'k{i}' for i in range(len(keys)))}) as g, count() as n, "
        f"minIf(Timestamp, not NoTime) as first, maxIf(Timestamp, not NoTime) as last, countIf(NoTime) as no_time "
        f"from {TABLE} where {where} group by grouping sets ({sets}, ()) order by n desc", params)
    total, first, last, no_time = 0, None, None, 0
    facets: dict[str, list] = {f: [] for f in FACETS}
    counts: list[tuple[datetime, int]] = []
    nk = len(keys)
    for r in rows:
        g, n = int(r[nk]), int(r[nk + 1])
        if g == (1 << nk) - 1:  # the () set: grouping()'s bit is set for every key aggregated away (SQL standard)
            total, no_time = n, int(r[nk + 4])
            first, last = (r[nk + 2], r[nk + 3]) if n > no_time else (None, None)
            continue
        i = next(i for i in range(nk) if not (g >> (nk - 1 - i)) & 1)  # the one key this set groups by
        if i < len(FACETS):
            if len(facets[FACETS[i]]) < 10:
                facets[FACETS[i]].append((r[i], n))
        elif r[i] is not None:  # NULL: the records without a time
            counts.append((_dt(r[i]), n))
    hist, interval = [], None
    if first and last:
        hist, interval = histogram(counts, grain, _dt(first), _dt(last))
    page = max(1, page)
    columns, data = ch.query(
        f"select Timestamp, NoTime, Host, ArtifactType, AlertLevel, User, left(Message, 400) as Message, SourcePath, DocId, "
        f"Case from {TABLE} where {where} order by {order_by(sort, desc)} limit {int(per_page)} "
        f"offset {int((page - 1) * per_page)}",
        params)
    return {"total": total, "no_time": no_time, "first": _dt(first) if first else None, "last": _dt(last) if last else None,
            "facets": facets, "histogram": hist, "interval": interval, "columns": columns, "rows": data,
            "page": page, "per_page": per_page, "where": where, "params": params, "seconds": round(time.time() - t0, 3)}


def export_csv(ch: ClickHouse, cases, q: str, filters: list[str], start, end, limit: int = 100_000,
               sort: str = "time", desc: bool = True) -> bytes:
    where, params = where_clause(cases, q, filters, start, end)
    return ch._post(f"select if(NoTime, '', toString(Timestamp)) as timestamp_utc, Host as host, ArtifactType as artifact_type, "
                    f"Parser as parser, AlertLevel as alert_level, User as user, Message as message, "
                    f"SourcePath as source_path, DocId as doc_id from {TABLE} where {where} "
                    f"order by {order_by(sort, desc)} limit {int(limit)} FORMAT CSVWithNames", params,
                    {"readonly": 2, "max_execution_time": 120})


def _dt(v: Any) -> datetime:
    return v if isinstance(v, datetime) else datetime.fromisoformat(str(v))


def cases(ch: ClickHouse) -> list[dict]:
    """Every Case in the table: [{"case", "folders": {folder: rows}, "records"}], by name."""
    if not ch.table_exists():
        return []
    _, rows = ch.query(f"select Case, Folder, count() from {TABLE} group by Case, Folder order by Case, Folder")
    out: dict[str, dict] = {}
    for case, folder, n in rows:
        c = out.setdefault(case, {"case": case, "folders": {}, "records": 0})
        c["folders"][folder] = int(n)
        c["records"] += int(n)
    return list(out.values())


def sizes(ch: ClickHouse) -> dict:
    """The records table's size on disk and each Case's: {"bytes", "rows", "cases": [{"case", "rows", "bytes"}]},
    largest first. Partitioned by Case: each case's parts' bytes_on_disk (exact). A table from before the partition:
    the active parts' bytes shared out by rows (an estimate, close when cases compress alike)."""
    if not ch.table_exists():
        return {"bytes": 0, "rows": 0, "cases": []}
    _, tot = ch.query("select sum(bytes_on_disk), sum(rows) from system.parts where database = {db:String} "
                      "and table = {t:String} and active", {"db": ch.database, "t": TABLE})
    total, part_rows = (int(tot[0][0] or 0), int(tot[0][1] or 0)) if tot else (0, 0)
    if partition_key(ch) == PARTITION_KEY:
        _, parts = ch.query("select partition_id, sum(bytes_on_disk) from system.parts where database = {db:String} "
                            "and table = {t:String} and active group by partition_id", {"db": ch.database, "t": TABLE})
        by_id = {pid: int(b) for pid, b in parts}
        _, rows = ch.query(f"select Case, any(_partition_id), count() from {TABLE} group by Case")
        counted = sum(int(n) for _, _, n in rows)
        out = [{"case": c, "rows": int(n), "bytes": by_id.get(pid, 0)} for c, pid, n in rows]
        return {"bytes": total, "rows": counted, "cases": sorted(out, key=lambda c: (-c["bytes"], c["case"]))}
    _, rows = ch.query(f"select Case, count() from {TABLE} group by Case")
    counted = sum(int(n) for _, n in rows)
    per_row = total / (part_rows or counted or 1)
    out = [{"case": c, "rows": int(n), "bytes": round(int(n) * per_row)} for c, n in rows]
    return {"bytes": total, "rows": counted, "cases": sorted(out, key=lambda c: (-c["bytes"], c["case"]))}


def remove(ch: ClickHouse, case: str, folders: Optional[list[str]] = None) -> dict:
    """Deletes a Case's rows (only these host folders' with `folders`) and gives their space back: a whole case's
    partition is dropped (at once, no space needed); folders: ALTER TABLE DELETE rewrites the case's parts holding
    them (a lightweight DELETE only marks rows, the space returning at some later merge). A table not yet split by
    case is split first (repartition). {"case", "records": rows removed, "seconds"}."""
    t0 = time.time()
    if not ch.table_exists():
        return {"case": case, "records": 0, "seconds": 0.0}
    cond = "Case = {case:String}" + (" AND has({folders:Array(String)}, Folder)" if folders else "")
    params = {"case": case, **({"folders": _array(folders)} if folders else {})}
    _, rows = ch.query(f"select count() from {TABLE} where {cond}", params)
    n = int(rows[0][0]) if rows else 0
    if n and not folders and partition_key(ch) == PARTITION_KEY:
        _drop_case(ch, case)
    elif n:
        check_space(ch, 0, "removing it", "remove it again", case=case)
        try:
            ch.execute(f"ALTER TABLE {TABLE} DELETE WHERE {cond}", params, {"mutations_sync": 2}, timeout=DELETE_TIMEOUT)
        except ClickHouseError as exc:
            if "timed out" in str(exc):
                raise _waited(ch, exc) from None
            raise
    return {"case": case, "records": n, "seconds": round(time.time() - t0, 1)}


def check(ch: ClickHouse) -> int:
    """One line on stdout for theramin's prompt; 0 when reachable."""
    try:
        print(f"ClickHouse {ch.ping()} at {ch.url}")
        return 0
    except ClickHouseError as exc:
        print(f"ClickHouse is not reachable at {ch.url} ({exc})")
        return 1


def main() -> None:
    p = argparse.ArgumentParser(description="A case's records in ClickHouse, for th_case_query.py's /search page")
    p.add_argument("--url", help=f"Default: $THERAMIN_CLICKHOUSE_URL, else {DEFAULT_URL}")
    p.add_argument("--database", help=f"Default: $THERAMIN_CLICKHOUSE_DATABASE, else {DEFAULT_DATABASE}")
    sub = p.add_subparsers(dest="cmd", required=True)
    lp = sub.add_parser("load", help="Load a DuckDB file's records, replacing its Case's (or --folders') rows")
    lp.add_argument("database_file", type=Path, help="<case>.duckdb or <HOST>.duckdb")
    lp.add_argument("--folders", nargs="+", help="Only these host folders' rows")
    sub.add_parser("check", help="Is ClickHouse reachable? One line; exit 0/1")
    sub.add_parser("space", help="Its disk: free bytes, path, largest data part, deletes pending, the latest failure "
                                 "(tab-separated, for theramin doctor)")
    sub.add_parser("sizes", help="The table's size on disk, then each case's rows and share of it (an estimate: "
                                 "bytes shared out by rows), tab-separated, for theramin's disk space summary")
    cp = sub.add_parser("cases", help="Every case in ClickHouse: its host folders and rows; --where says whether its "
                                      "folder is still there")
    cp.add_argument("--where", nargs="+", type=Path, metavar="CASES_ROOT",
                    help="Folders holding case folders (theramin's cases root, ...): each case's folder found or not")
    ap = sub.add_parser("reload-all", help="Load every case's DuckDB files again (a ClickHouse moved, rebuilt or "
                                           "emptied): case folders, or folders of them (the cases root)")
    ap.add_argument("folders", nargs="+", type=Path, metavar="FOLDER")
    sub.add_parser("repartition", help="Split a records table made before 2026-11-19 by case (once; the first load "
                                       "does it too): copied inside ClickHouse, needs free space for its size")
    rp = sub.add_parser("remove", help="Delete a case's rows (or only --folders') and give their space back")
    rp.add_argument("case", help="The case's name in ClickHouse: its folder's name (th_clickhouse.py cases)")
    rp.add_argument("--folders", nargs="+", help="Only these host folders' rows")
    args = p.parse_args()
    ch = ClickHouse(args.url, args.database)
    if args.cmd == "check":
        sys.exit(check(ch))
    if args.cmd == "space":
        try:
            sp = disk_space(ch)
        except ClickHouseError as exc:
            if "UNKNOWN_DATABASE" not in str(exc):
                sys.exit(f"th_clickhouse.py: {exc}")
            # nothing loaded yet (the database is made by the first load): the disk's free space, asked through the
            # system database, which holds no records table -- no parts, no deletes pending
            try:
                sp = disk_space(ClickHouse(args.url, "system"))
            except ClickHouseError as exc2:
                sys.exit(f"th_clickhouse.py: {exc2}")
        fail = " ".join(sp["mutation_failure"].split())[:300]
        print(f"{sp['free']}\t{sp['path']}\t{sp['largest_part']}\t{sp['pending_mutations']}\t{fail}")
        return
    if args.cmd == "sizes":
        try:
            sz = sizes(ch)
        except ClickHouseError as exc:
            sys.exit(f"th_clickhouse.py: {exc}")
        print(f"*\t{sz['rows']}\t{sz['bytes']}")
        for c in sz["cases"]:
            print(f"{c['case']}\t{c['rows']}\t{c['bytes']}")
        return
    if args.cmd == "repartition":
        try:
            r = repartition(ch)
        except ClickHouseError as exc:
            sys.exit(f"th_clickhouse.py: {exc}")
        if not r["rows"]:
            print(f"th_clickhouse.py: {ch.database}.{TABLE} is already split by case (or doesn't exist)", file=sys.stderr)
        return
    if args.cmd == "reload-all":
        missing = [str(f) for f in args.folders if not f.is_dir()]
        if missing:
            sys.exit(f"th_clickhouse.py: not a folder: {', '.join(missing)}")
        r = reload_all(ch, args.folders)
        print(f"th_clickhouse.py: {r['records']:,} records of {r['cases']} case(s), {r['hosts']} host(s) -> {ch.url} "
              f"{ch.database}.{TABLE}, {r['seconds']} s" + (f"; {len(r['failed'])} failed" if r["failed"] else ""),
              file=sys.stderr)
        sys.exit(1 if r["failed"] else 0)
    if args.cmd in ("cases", "remove"):
        try:
            if args.cmd == "cases":
                found = cases(ch)
                for c in found:
                    where = ""
                    if args.where:
                        dirs = [str(r / c["case"]) for r in args.where if (r / c["case"]).is_dir()]
                        dirs += [str(r) for r in args.where if r.name == c["case"] and r.is_dir()]
                        dirs = sorted({str(Path(d).resolve()) for d in dirs})
                        where = "\t" + (", ".join(dirs) if dirs else "no folder")
                    folders = ", ".join(f"{f} {n:,}" for f, n in c["folders"].items())
                    print(f"{c['case']}\t{c['records']:,}\t{folders}{where}")
                if not found:
                    print("No cases in ClickHouse", file=sys.stderr)
            else:
                r = remove(ch, args.case, args.folders)
                print(f"th_clickhouse.py: {r['records']:,} rows of case {r['case']}"
                      + (f" ({', '.join(args.folders)})" if args.folders else "")
                      + f" removed from {ch.url} {ch.database}.{TABLE}, {r['seconds']} s", file=sys.stderr)
        except ClickHouseError as exc:
            sys.exit(f"th_clickhouse.py: {exc}")
        return
    try:
        r = load(args.database_file, ch, args.folders)
    except ClickHouseError as exc:
        sys.exit(f"th_clickhouse.py: {exc}")
    print(f"th_clickhouse.py: {r['records']:,} records ({len(r['by_host'])} hosts) -> {ch.url} "
          f"{ch.database}.{TABLE}, case {r['case']}, {r['seconds']} s", file=sys.stderr)


if __name__ == "__main__":
    main()

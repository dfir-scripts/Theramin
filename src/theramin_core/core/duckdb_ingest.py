#!/usr/bin/env python3
r"""
duckdb_ingest.py
==================
Builds a host's (or a case's) `records` table in a DuckDB file from normalize.py's output, <HOST>/Normalized/*.jsonl
(or .jsonl.zst), read with one fixed schema: `data` is always MAP(VARCHAR, JSON) and the ECS objects are JSON
columns, whatever mix of parsers a host has. The envelope's own columns keep their names (timestamp, artifact_type,
computer_name, source_path, data, ...), so queries read them directly; `timestamp_utc` is `@timestamp` (normalize.py
has already turned every parser's time shape into UTC), and `parser`, `doc_id`, `alert_level` and the references
come from the `theramin` object.

Post-processing (postprocess.py) builds each host's database with build_from_normalized(); replace_source() swaps one
host's rows in place. build_case_database() (th_duckdb.py) does the whole thing for a folder by hand: each host
folder in it (it has the Triage-Timestamp-<HOST>.txt every theramin run writes) is normalized when its Normalized/ is
out of date, then every Normalized/ under the folder goes into one file. Each build is a fresh file, never patched.
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from pathlib import Path
from typing import Callable, Optional

import duckdb

from theramin_core.core import normalize, zjsonl
from theramin_core.core.resources import limit_duckdb

log = logging.getLogger("duckdb_ingest")

# Normalized/*.jsonl (normalize.py) is read with a fixed schema, so `data`
# is always MAP(VARCHAR, JSON) and the ECS objects are JSON columns,
# whatever mix of parsers a case holds.
_NORMALIZED_COLUMNS = {
    "@timestamp": "VARCHAR",
    "message": "VARCHAR",
    "host": "STRUCT(name VARCHAR)",
    **{k: "JSON" for k in ("event", "user", "group", "file", "process", "registry", "url",
                           "source", "destination", "winlog", "rule", "threat")},
    "theramin": (
        "STRUCT(parser VARCHAR, artifact_type VARCHAR, kind VARCHAR, alert_level VARCHAR, timestamp_raw VARCHAR, "
        "timestamp_desc VARCHAR, timestamp_method VARCHAR, timestamp_flags JSON, time_zone VARCHAR, "
        "source_tool VARCHAR, source_path VARCHAR, user_raw VARCHAR, doc_id VARCHAR, times JSON, event_ref JSON, registry_ref JSON, "
        '"data" MAP(VARCHAR, JSON))'
    ),
}

# The original envelope columns keep their names, so existing queries and
# canned_queries.py work unchanged; the ECS objects are added beside them.
_RECORDS_SELECT = """
    SELECT
        theramin.timestamp_raw AS "timestamp",
        theramin.timestamp_desc AS timestamp_desc,
        theramin.kind AS kind,
        theramin.artifact_type AS artifact_type,
        host.name AS computer_name,
        theramin.user_raw AS "user",
        theramin.source_tool AS source_tool,
        theramin.source_path AS source_path,
        theramin."data" AS "data",
        filename,
        regexp_extract(filename, '([^/\\\\]+)$', 1) AS basename,
        CAST(TRY_CAST("@timestamp" AS TIMESTAMPTZ) AS TIMESTAMP) AS timestamp_utc,
        theramin.timestamp_method AS timestamp_method,
        theramin.timestamp_flags AS timestamp_flags,
        theramin.time_zone AS time_zone,
        theramin.times AS times,
        theramin.parser AS parser,
        theramin.alert_level AS alert_level,
        theramin.event_ref AS event_ref,
        theramin.registry_ref AS registry_ref,
        theramin.doc_id AS doc_id,
        message,
        "event" AS ecs_event, "user" AS ecs_user, "group" AS ecs_group, "file" AS ecs_file,
        process AS ecs_process, registry AS ecs_registry, url AS ecs_url, "source" AS ecs_source,
        destination AS ecs_destination, winlog AS ecs_winlog, rule AS ecs_rule, threat AS ecs_threat
    FROM read_json(?, columns = {columns}, format = 'newline_delimited', filename = true)
"""


def _is_host_folder(folder: Path) -> bool:
    """A folder theramin wrote for one image: it always writes Triage-Timestamp-<HOST>.txt."""
    return any(folder.glob("Triage-Timestamp-*.txt"))


def _normalize_host_folders(case_dir: Path) -> dict:
    """Runs normalize.run_tree() on case_dir (a host folder) or each host folder in it (a case), where Normalized/
    is missing or out of date. {folder: records}."""
    hosts = [case_dir] if _is_host_folder(case_dir) else sorted(
        d for d in case_dir.iterdir() if d.is_dir() and _is_host_folder(d))
    ran = {}
    for folder in hosts:
        if not normalize.tree_is_current(folder):
            ran[str(folder)] = normalize.run_tree(folder)["records"]
    return ran


def default_database_path(case_dir: Path) -> Path:
    """Where build_case_database() writes to when not given an explicit
    path -- one file at the root of whatever directory was ingested
    (a single computer's own folder, or a multi-image case root)."""
    return case_dir / "case.duckdb"


def build_case_database(case_dir: Path, database_path: Optional[Path] = None) -> tuple[Path, dict]:
    """One `records` table in a fresh .duckdb file from every Normalized/ under case_dir (a host folder, or a case
    of several), each host folder normalized first when it is out of date. Returns (database_path, stats). Never
    raises for "nothing to ingest": stats['ok'] is False with a reason."""
    database_path = database_path or default_database_path(case_dir)
    stats: dict = {"ok": False, "total_records": 0}
    if not case_dir.is_dir():
        stats["reason"] = f"No such folder: {case_dir}"
        log.warning(stats["reason"])
        return database_path, stats
    stats["normalized"] = _normalize_host_folders(case_dir)
    files = [str(p) for d in sorted(case_dir.glob(f"**/{normalize.NORMALIZED_DIR}")) if d.is_dir()
             for p in zjsonl.jsonl_files(d)]
    if not files:
        stats["reason"] = f"No normalized records under {case_dir} (no host folder with parser output)"
        log.warning(stats["reason"])
        return database_path, stats
    stats["source_files"] = len(files)
    build_from_normalized(files, database_path, stats)
    return database_path, stats


def build_from_normalized(glob_pattern, database_path: Path, stats: Optional[dict] = None) -> dict:
    """Builds `database_path` (a fresh file) from normalized ECS JSONL
    matching `glob_pattern` (one glob or a list of files). Returns stats."""
    stats = stats if stats is not None else {"ok": False, "total_records": 0}

    def fill(con) -> None:
        con.execute(
            "CREATE TABLE records AS " + _RECORDS_SELECT.format(columns=repr(_NORMALIZED_COLUMNS)),
            [glob_pattern],
        )

    _write_new(database_path, fill, stats)
    return stats


def _write_new(database_path: Path, fill: Callable, stats: dict) -> None:
    """`fill(con)` creates the records table in a new file beside
    `database_path`, renamed over it once complete: a failure leaves the
    old database as it was (it used to be deleted first), and DuckDB never
    gives back the space of deleted rows (sample-case: 4.56 GB after three
    hosts replaced in place, 3.09 GB built fresh)."""
    database_path.parent.mkdir(parents=True, exist_ok=True)
    new_path = database_path.with_name(database_path.name + ".new")
    for leftover in (new_path, Path(str(new_path) + ".wal")):
        leftover.unlink(missing_ok=True)
    con = duckdb.connect(str(new_path))
    try:
        limit_duckdb(con)
        con.execute("SET TimeZone = 'UTC'")  # explicit, not relied on as an unstated default
        fill(con)
        _table_stats(con, stats)

        # Index the columns queries filter on: artifact_type (e.g.
        # "evtx:event_id_4624"), parser, and computer_name for a file of
        # several hosts. Cheap relative to ingestion itself.
        con.execute("CREATE INDEX idx_artifact_type ON records (artifact_type)")
        con.execute("CREATE INDEX idx_parser ON records (parser)")
        con.execute("CREATE INDEX idx_computer_name ON records (computer_name)")
        con.close()
        os.replace(new_path, database_path)
        Path(str(database_path) + ".wal").unlink(missing_ok=True)  # the old file's, if it had one
        stats["ok"] = True
    except BaseException:
        con.close()
        for leftover in (new_path, Path(str(new_path) + ".wal")):
            leftover.unlink(missing_ok=True)
        raise


class SchemaMismatch(RuntimeError):
    """The database's records table isn't the Normalized/ schema (an older
    build): replace_computer() can't add to it, the caller rebuilds."""


def replace_source(normalized_dir: Path, database_path: Path) -> dict:
    """Adds one computer's Normalized/ folder to `database_path` -- a case's
    shared file, created if missing -- replacing the rows loaded from that
    folder before (matched by `filename`, not by computer name) and leaving
    every other folder's. Written as a new file (_write_new()): the other
    folders' rows copied from the old one, then this folder's read. Raises
    SchemaMismatch for a file built with a different column set."""
    glob_pattern = [str(p) for p in zjsonl.jsonl_files(normalized_dir)] or str(normalized_dir / "*.jsonl")
    if not database_path.exists():
        return build_from_normalized(glob_pattern, database_path)
    stats: dict = {"ok": False, "total_records": 0, "replaced_source": str(normalized_dir)}
    select = _RECORDS_SELECT.format(columns=repr(_NORMALIZED_COLUMNS))
    prefix = str(normalized_dir) + "/"

    def fill(con) -> None:
        con.execute(f"ATTACH '{escaped_sql_literal(str(database_path))}' AS old (READ_ONLY)")  # no parameters in ATTACH
        try:
            expected = [r[0] for r in con.execute(f"DESCRIBE SELECT * FROM ({select}) LIMIT 0", [glob_pattern]).fetchall()]
            existing = [r[0] for r in con.execute("DESCRIBE old.records").fetchall()]
        except duckdb.CatalogException as exc:  # no records table
            raise SchemaMismatch(str(exc)) from exc
        if expected != existing:
            raise SchemaMismatch(f"{database_path}: records columns differ from the Normalized/ schema")
        # IS NOT TRUE: a row with no filename is kept, as DELETE ... WHERE starts_with() kept it.
        con.execute("CREATE TABLE records AS SELECT * FROM old.records WHERE starts_with(filename, ?) IS NOT TRUE",
                    [prefix])
        stats["deleted"] = con.execute("SELECT count(*) FROM old.records WHERE starts_with(filename, ?)",
                                       [prefix]).fetchone()[0]
        con.execute("DETACH old")
        con.execute("INSERT INTO records " + select, [glob_pattern])

    _write_new(database_path, fill, stats)
    return stats


def _table_stats(con, stats: dict) -> None:
    total = con.execute("SELECT count(*) FROM records").fetchone()[0]
    by_parser = con.execute(
        "SELECT parser, count(*) FROM records GROUP BY parser ORDER BY 2 DESC"
    ).fetchall()
    by_computer = con.execute(
        "SELECT computer_name, count(*) FROM records GROUP BY computer_name ORDER BY 2 DESC"
    ).fetchall()
    # a time normalize.py set aside as out of range (timestamp_flags "out_of_range") isn't unparsed: counted apart
    unparsed_timestamps, out_of_range = con.execute(
        "SELECT count(*) FILTER (WHERE NOT ranged), count(*) FILTER (WHERE ranged) FROM ("
        "SELECT coalesce(CAST(timestamp_flags AS VARCHAR), '') LIKE '%\"out_of_range\"%' AS ranged FROM records "
        "WHERE timestamp IS NOT NULL AND timestamp_utc IS NULL)"
    ).fetchone()
    stats["timestamp_methods"] = dict(con.execute(
        "SELECT coalesce(timestamp_method, 'none'), count(*) FROM records GROUP BY 1 ORDER BY 2 DESC"
    ).fetchall())

    stats["total_records"] = total
    stats["records_by_parser"] = dict(by_parser)
    stats["records_by_computer"] = dict(by_computer)
    stats["unparsed_timestamps"] = unparsed_timestamps
    stats["out_of_range_timestamps"] = out_of_range
    if unparsed_timestamps:
        # Not fatal (the raw `timestamp` string is always kept
        # alongside timestamp_utc), but worth surfacing loudly -- a
        # genuinely new timestamp shape this module hasn't seen yet
        # is exactly the kind of thing that should be investigated,
        # not silently swallowed into a NULL.
        log.warning(
            "%d record(s) have a non-null timestamp that neither cast path could parse -- "
            "see module docstring for the shapes this handles; a new one may have shown up.",
            unparsed_timestamps,
        )


class QueryError(ValueError):
    """A rejected or failing user-submitted query -- a normal, expected
    outcome (bad SQL, disallowed statement type), not an engine crash.
    Callers (the API route) turn this into a 400, not a 500."""


def escaped_sql_literal(s: str) -> str:
    """Doubles an embedded single quote -- standard SQL string-literal
    escaping. Shared with canned_queries.py (imported from here, not
    duplicated) since both this module's discover_artifact_type_keys()
    STRUCT fallback and that module's query-building functions splice
    values directly into SQL text rather than through a parameter-
    binding path (run_query()'s single-statement contract has none)."""
    return s.replace("'", "''")


def quoted_sql_identifier(s: str) -> str:
    """Doubles an embedded double quote and wraps in double quotes --
    standard SQL identifier-quoting. See escaped_sql_literal()'s own
    docstring for why this is shared, not duplicated, across modules."""
    return '"' + s.replace('"', '""') + '"'


# Deliberately narrow, not a blocklist: only SELECT/WITH...SELECT is
# accepted, everything else (PRAGMA/SET/ATTACH/INSTALL/LOAD/COPY/CREATE/
# INSERT/...) is rejected outright rather than enumerated as forbidden.
# This is on top of, not instead of, opening the connection itself
# read_only=True below -- that's the real enforcement (DuckDB itself
# refuses any actual write against a read-only handle); this check exists
# to reject statement types read-only mode doesn't itself block (ATTACH
# another file, INSTALL/LOAD an extension, PRAGMA session settings) and
# to give a clean 400 message before the engine gets involved at all.
_ALLOWED_SQL_KEYWORDS = {"select", "with"}


def _validate_readonly_sql(sql: str) -> str:
    body = sql.strip().rstrip(";").strip()
    if not body:
        raise QueryError("Empty SQL statement.")
    if ";" in body:
        raise QueryError("Only a single SQL statement is allowed (no semicolons in the body).")
    first_word = body.split(None, 1)[0].lower() if body.split(None, 1) else ""
    if first_word not in _ALLOWED_SQL_KEYWORDS:
        raise QueryError(
            f"Only a single read-only SELECT or WITH...SELECT statement is allowed -- got '{first_word}'."
        )
    return body


def _serialize_cell(value, is_json_column: bool = False):
    """Coerces one result cell into something JSON-serializable for the
    HTTP response. Deliberately stringifies rather than trying to
    faithfully round-trip every DuckDB type (TIMESTAMP, MAP, DECIMAL,
    BLOB, ...) -- this backs a plain results table, not a typed API.

    CONFIRMED REAL, checked directly against this project's own `data`
    column (MAP(VARCHAR, JSON), from build_case_database()) before
    shipping: DuckDB's Python client returns each MAP value as its own
    already-JSON-encoded string (e.g. the raw text '"inetinfo.exe"', not
    the Python str 'inetinfo.exe') -- a plain json.dumps() over the
    outer dict would double-encode every value (rendering as
    "flagged": "true" instead of "flagged": true, nested arrays as an
    escaped string instead of a real JSON array, etc.), technically
    correct but needlessly unreadable in the results table. Parsing each
    string value as JSON first (falling back to the raw string if it
    isn't valid JSON) undoes that double-encoding before the final dump.

    `is_json_column=True` handles the SAME double-encoding, but for a
    value pulled out of `data` as its OWN top-level column (e.g.
    `data['clsid'] AS clsid`, what the flattened "Browse by Artifact
    Type" query below builds one of per field) rather than nested inside
    the whole-map dict above. Confirmed directly against a real query
    (`cursor.description` reports such a column's DuckDB type as the
    literal string 'JSON', distinct from 'VARCHAR'/'MAP(VARCHAR, JSON)'/
    etc. -- see run_query()'s own column_types) that DuckDB hands this
    back the identical way: a str holding already-JSON-encoded text
    ('"Foo"', '0', 'true'), never a native Python value. Parsed into its
    native value here so a flattened results table shows `Foo`/`0`/
    `true`, not literal quoted JSON text -- confirmed against this
    project's own real autostart:active_setup data before shipping."""
    if is_json_column and value is not None and isinstance(value, str):
        try:
            return json.loads(value)
        except (json.JSONDecodeError, ValueError):
            return value
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, dict):
        parsed = {}
        for k, v in value.items():
            if isinstance(v, str):
                try:
                    parsed[k] = json.loads(v)
                except (json.JSONDecodeError, ValueError):
                    parsed[k] = v
            else:
                parsed[k] = v
        try:
            return json.dumps(parsed, default=str)
        except TypeError:
            return str(parsed)
    if isinstance(value, list):
        try:
            return json.dumps(value, default=str)
        except TypeError:
            return str(value)
    return str(value)


def run_query(database_path: Path, sql: str, row_limit: int = 1000) -> dict:
    """
    Executes a single user-submitted SELECT/WITH statement against an
    already-built case .duckdb file -- the backend for the SQL-box query
    interface. Opens the connection READ-ONLY (duckdb.connect(...,
    read_only=True)): combined with _validate_readonly_sql()'s prefix
    check above, this endpoint can never write to a case's database no
    matter what SQL is submitted, which matters here specifically since
    this is the one place in the app that runs arbitrary user-typed SQL
    rather than a fixed, reviewed query.

    Row-capped via `SELECT * FROM (<user query>) LIMIT row_limit + 1`
    rather than fetching everything and truncating in Python -- avoids
    materializing a multi-million-row result (this project's own real
    case data) just to throw most of it away.

    Raises QueryError for a rejected statement, a missing database file,
    or any duckdb.Error the engine itself raises (syntax error, unknown
    column, etc.) -- all expected, user-correctable outcomes, deliberately
    not left to bubble up as an unhandled exception.
    """
    body = _validate_readonly_sql(sql)
    if not database_path.exists():
        raise QueryError(f"No database found at {database_path} -- build it first.")

    try:
        con = duckdb.connect(str(database_path), read_only=True)
    except duckdb.Error as exc:
        raise QueryError(f"Could not open {database_path}: {exc}") from exc

    try:
        try:
            cursor = con.execute(f"SELECT * FROM ({body}) AS _theramin_query LIMIT {row_limit + 1}")
            columns = [d[0] for d in cursor.description]
            # Column-level type name (e.g. 'JSON', 'VARCHAR', 'MAP(VARCHAR,
            # JSON)', 'TIMESTAMP') -- confirmed directly that str() on the
            # DuckDBPyType object cursor.description hands back gives exactly
            # these clean names. Used below to unwrap a scalar `data['key']`
            # column (typed 'JSON') the same way the whole-map `data` column
            # already gets unwrapped -- see _serialize_cell()'s own docstring.
            is_json_column = [str(d[1]) == "JSON" for d in cursor.description]
            raw_rows = cursor.fetchall()
        except duckdb.Error as exc:
            raise QueryError(str(exc)) from exc
    finally:
        con.close()

    truncated = len(raw_rows) > row_limit
    raw_rows = raw_rows[:row_limit]
    rows = [
        [_serialize_cell(v, is_json_column=is_json_column[i]) for i, v in enumerate(row)]
        for row in raw_rows
    ]
    return {"columns": columns, "rows": rows, "row_count": len(rows), "truncated": truncated}


def artifact_type_has_registry_ref(database_path: Path, artifact_type: str) -> bool:
    """Whether any record of `artifact_type` carries a registry_ref (False for a
    database built before the column existed), so the "Browse by Artifact
    Type" view adds its registry_reference column only where it says something."""
    if not database_path.exists():
        return False
    try:
        con = duckdb.connect(str(database_path), read_only=True)
    except duckdb.Error as exc:
        raise QueryError(f"Could not open {database_path}: {exc}") from exc
    try:
        if "registry_ref" not in {r[0] for r in con.execute("DESCRIBE records").fetchall()}:
            return False
        return con.execute("SELECT count(*) FROM records WHERE artifact_type = ? AND registry_ref IS NOT NULL",
                           [artifact_type]).fetchone()[0] > 0
    except duckdb.Error as exc:
        raise QueryError(str(exc)) from exc
    finally:
        con.close()


def discover_artifact_type_keys(database_path: Path, artifact_type: str) -> list[str]:
    """
    Returns every key that `data` actually carries a non-null value for,
    for one artifact_type, alphabetically -- backs the flattened "Browse
    by Artifact Type" view (canned_queries.build_flattened_artifact_
    type_query()), which needs to know the per-artifact_type field set
    before it can build one named column per field. Different
    artifact_type values in the same `records` table can and do have
    entirely different key sets, so this has to be discovered per
    artifact_type, not assumed.

    HANDLES BOTH POSSIBLE `data` TYPES -- CONFIRMED REAL, not a
    theoretical edge case: see build_case_database()'s own module
    docstring for why `data` is usually, but not GUARANTEED to be,
    inferred as MAP(VARCHAR, JSON) -- a small case (few parsers run, low
    field diversity) can get a STRUCT instead, and `map_keys()` (the
    natural approach for MAP) raises a Binder Error outright against a
    STRUCT rather than returning an empty result, confirmed directly.
      - MAP: `map_keys(data)` scoped to this artifact_type's own rows
        already returns exactly the keys THIS artifact_type populates
        (a MAP only ever holds the keys a given record's own JSON had --
        no cross-artifact_type padding), the cheap, direct case.
      - STRUCT: its field set is the union of every field ANY
        artifact_type in the whole corpus ever used, null-padded
        elsewhere -- so the candidate list has to come from the STRUCT's
        own static schema (via `UNNEST(data)`, which DuckDB expands into
        one column per struct field), then narrowed down to only the
        fields that are actually non-null for at least one row of THIS
        artifact_type (a single batched `count(data['field'])` per
        candidate -- `count()` skips NULLs -- confirmed cheaper and
        exact, vs. fetching sample rows and checking in Python).

    Field names are spliced into SQL text for the STRUCT path (via
    escaped_sql_literal()/quoted_sql_identifier(), same reasoning as
    canned_queries.py's own query-building functions) since a STRUCT
    field name has to be a literal at bind time, not a runtime
    parameter -- confirmed directly: STRUCT field access is a
    compile-time lookup, unlike a MAP's runtime key lookup, which is why
    `map_keys()` fails outright above.
    """
    if not database_path.exists():
        raise QueryError(f"No database found at {database_path} -- build it first.")
    try:
        con = duckdb.connect(str(database_path), read_only=True)
    except duckdb.Error as exc:
        raise QueryError(f"Could not open {database_path}: {exc}") from exc
    try:
        try:
            data_type = str(con.execute("SELECT data FROM records LIMIT 0").description[0][1])
            if data_type.startswith("MAP"):
                rows = con.execute(
                    "SELECT DISTINCT unnest(map_keys(data)) AS k FROM records WHERE artifact_type = ? ORDER BY k",
                    [artifact_type],
                ).fetchall()
                return [r[0] for r in rows]

            candidate_fields = [d[0] for d in con.execute("SELECT UNNEST(data) FROM records LIMIT 0").description]
            if not candidate_fields:
                return []
            count_exprs = ", ".join(
                f"count(data['{escaped_sql_literal(f)}']) AS {quoted_sql_identifier(f)}" for f in candidate_fields
            )
            counts = con.execute(
                f"SELECT {count_exprs} FROM records WHERE artifact_type = ?", [artifact_type],
            ).fetchone()
            return sorted(f for f, c in zip(candidate_fields, counts) if c > 0)
        except duckdb.Error as exc:
            raise QueryError(str(exc)) from exc
    finally:
        con.close()


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Build one queryable .duckdb file from a host folder's (or a case's) normalized records.",
    )
    parser.add_argument("case_dir", type=Path, help="A host folder (<case>/<HOST>), or a case folder of several")
    parser.add_argument("-o", "--output", type=Path, default=None, help="Override the .duckdb output path")
    parser.add_argument("--normalized-dir", type=Path, default=None,
                        help="Build from this Normalized/ folder only, as it is (nothing normalized first)")
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s", stream=sys.stderr)
    if args.normalized_dir:
        database_path = args.output or args.case_dir / f"{args.case_dir.name}.duckdb"
        files = [str(p) for p in zjsonl.jsonl_files(args.normalized_dir)]
        stats = build_from_normalized(files or str(args.normalized_dir / "*.jsonl"), database_path)
        stats.setdefault("source_files", len(files))
    else:
        database_path, stats = build_case_database(args.case_dir, database_path=args.output)

    if not stats["ok"]:
        log.error("Failed: %s", stats.get("reason", "unknown error"))
        sys.exit(1)

    log.info(
        "Wrote %s: %d records from %d source file(s) across %d computer(s).",
        database_path, stats["total_records"], stats["source_files"], len(stats["records_by_computer"]),
    )
    if stats["unparsed_timestamps"]:
        log.warning("%d record(s) had an unparseable timestamp -- see warning above.", stats["unparsed_timestamps"])


if __name__ == "__main__":
    main()

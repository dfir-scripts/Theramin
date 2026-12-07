"""How much of the machine post-processing and the case server use: normalize's worker processes, DuckDB's memory,
and ClickHouse's share of RAM (which install-forensic-tools.sh and theramin's option 5 -> e write into ClickHouse's
config.d/theramin.xml). Sized from the machine each time unless /etc/theramin.conf says otherwise:

    TH_WORKERS=              normalize's worker processes (empty: min(4, CPUs))
    TH_DUCKDB_MEMORY=        DuckDB's memory limit: 6GB, 512MB, 40% (empty: see duckdb_memory)
    TH_CLICKHOUSE_RAM_RATIO= ClickHouse's share of RAM, 0.1-0.9 (empty: 0.5)

An environment variable of the same name wins over the file (a run of th_postprocess.py by hand, the tests).

Why DuckDB gets a limit: DuckDB's own default is 80% of RAM and ClickHouse may take half, so on an 8 GB machine the
two could ask for 130% between them. With ClickHouse installed here, DuckDB gets what ClickHouse leaves less 10%
(0.9 - ratio, at least 20%): 40% with the default ratio. Without it, DuckDB's own default.
"""
from __future__ import annotations

import logging
import os
import re
from pathlib import Path
from typing import Optional

log = logging.getLogger("resources")

SETTINGS_FILE = Path("/etc/theramin.conf")
# ClickHouse's package: ClickHouse runs on this machine (its config.d isn't readable but by root and clickhouse)
CLICKHOUSE_DIR = Path("/etc/clickhouse-server")
CLICKHOUSE_RATIO = 0.5
MAX_WORKERS = 4
MIN_DUCKDB_SHARE = 0.2


def settings() -> dict[str, str]:
    """The settings file's KEY=VALUE lines (as systemd's EnvironmentFile reads them): THERAMIN_CASES_DEFAULTS or
    THERAMIN_CONF, else /etc/theramin.conf; {} when there is none."""
    env = os.environ.get("THERAMIN_CASES_DEFAULTS") or os.environ.get("THERAMIN_CONF")
    try:
        text = (Path(env) if env else SETTINGS_FILE).read_text(encoding="utf-8")
    except OSError:
        return {}
    values = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        values[key.strip()] = value.strip().strip('"').strip("'")
    return values


def setting(key: str) -> str:
    """The environment's value, else the settings file's; "" when neither sets it."""
    value = os.environ.get(key)
    return (value if value is not None else settings().get(key, "")).strip()


def shared_state() -> Optional[Path]:
    """THERAMIN_SHARED_STATE: a folder (on the cases share) that every machine's case server and post-processing use
    for each case's state -- state/<case>/: its IOC list, Ask logs, LLM permission, saved reports -- and the saved
    keyword lists (keywords/). None: this machine's own (/var/lib/theramin-cases), as on one machine."""
    value = setting("THERAMIN_SHARED_STATE")
    return Path(value) if value else None


LOCAL_CASES_STATE = Path("/var/lib/theramin-cases/state")


def cases_state() -> Path:
    """Each case's state folder's parent: THERAMIN_CASES_STATE (environment), else <shared state>/state, else the case
    server's own /var/lib/theramin-cases/state."""
    env = os.environ.get("THERAMIN_CASES_STATE")
    if env:
        return Path(env)
    shared = shared_state()
    return shared / "state" if shared else LOCAL_CASES_STATE


def ram_bytes() -> int:
    """This machine's RAM, or the cgroup's limit when smaller (a container, a systemd unit with MemoryMax)."""
    try:
        total = os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES")
    except (ValueError, OSError):
        total = 0
    for limit_file in ("/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/memory/memory.limit_in_bytes"):
        try:
            limit = Path(limit_file).read_text().strip()
        except OSError:
            continue
        if limit.isdigit() and 0 < int(limit) < (total or int(limit) + 1):
            total = int(limit)
    return total


def workers() -> int:
    """TH_WORKERS, else min(MAX_WORKERS, CPUs)."""
    raw = setting("TH_WORKERS")
    if raw:
        if raw.isdigit() and int(raw) >= 1:
            return int(raw)
        log.warning("TH_WORKERS=%s: not a number of workers (1 or more); sizing from the CPUs", raw)
    return min(MAX_WORKERS, os.cpu_count() or 1)


def clickhouse_ratio() -> float:
    """TH_CLICKHOUSE_RAM_RATIO (0.1-0.9), else 0.5."""
    raw = setting("TH_CLICKHOUSE_RAM_RATIO")
    if raw:
        try:
            ratio = float(raw)
            if 0.1 <= ratio <= 0.9:
                return ratio
        except ValueError:
            pass
        log.warning("TH_CLICKHOUSE_RAM_RATIO=%s: not between 0.1 and 0.9; using %s", raw, CLICKHOUSE_RATIO)
    return CLICKHOUSE_RATIO


def clickhouse_here() -> bool:
    path = Path(os.environ.get("THERAMIN_CLICKHOUSE_DIR") or CLICKHOUSE_DIR)
    try:
        return path.is_dir()
    except OSError:
        return False


_SIZE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*(%|[KMGT]i?B?|B)?\s*$", re.I)
_UNITS = {"": 1, "B": 1, "K": 2**10, "M": 2**20, "G": 2**30, "T": 2**40}


def parse_memory(raw: str, ram: int) -> Optional[int]:
    """Bytes of "6GB", "6GiB", "512M", "40%" (of ram); None when it isn't one of those."""
    m = _SIZE.match(raw or "")
    if not m:
        return None
    n, unit = float(m.group(1)), (m.group(2) or "").upper()
    if unit == "%":
        return int(ram * n / 100) if 0 < n <= 100 and ram else None
    value = int(n * _UNITS[unit[:1]] if unit else n)
    return value if value > 0 else None


def duckdb_memory() -> Optional[int]:
    """DuckDB's memory limit in bytes, or None for DuckDB's own default."""
    ram = ram_bytes()
    raw = setting("TH_DUCKDB_MEMORY")
    if raw:
        value = parse_memory(raw, ram)
        if value is not None:
            return value
        log.warning("TH_DUCKDB_MEMORY=%s: not a size (6GB, 512MB) or a share (40%%); sizing it automatically", raw)
    if not clickhouse_here() or not ram:
        return None
    return int(ram * max(MIN_DUCKDB_SHARE, 0.9 - clickhouse_ratio()))


def limit_duckdb(con) -> None:
    """Applies duckdb_memory() to a connection (SET, not connect()'s config: DuckDB refuses a second connection to
    an open file with another config, and the case server opens the same files from several places)."""
    value = duckdb_memory()
    if value is not None:
        con.execute(f"SET memory_limit = '{max(value // 2**20, 64)}MiB'")  # MB would be 10^6


def describe() -> str:
    """One line: what this machine gets (th_postprocess.py prints it)."""
    mem = duckdb_memory()
    ram = ram_bytes()
    parts = [f"{os.cpu_count() or 1} CPUs, {ram / 2**30:.1f} GB RAM", f"normalize workers {workers()}",
             f"DuckDB memory {mem / 2**30:.1f} GB" if mem else "DuckDB memory: its default (80% of RAM)"]
    if clickhouse_here():
        parts.append(f"ClickHouse up to {clickhouse_ratio():.0%} of RAM")
    return "resources: " + ", ".join(parts)

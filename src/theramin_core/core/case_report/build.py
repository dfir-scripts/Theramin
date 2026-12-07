"""Putting a case together: one page per case (and its memory page), the command line."""
from __future__ import annotations

import argparse
import html
import json
import os
import shutil
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Optional
from urllib.parse import quote
try:
    from theramin_core.core.case_query import DEFAULT_PORT as PIVOT_PORT, DEFAULT_WINDOW as PIVOT_WINDOW, PIVOT_SQL
except ImportError:  # installed in /opt/venv/bin as th_case_query.py; without it the page has no pivot buttons
    try:
        from th_case_query import DEFAULT_PORT as PIVOT_PORT, DEFAULT_WINDOW as PIVOT_WINDOW, PIVOT_SQL
    except ImportError:
        PIVOT_PORT = PIVOT_WINDOW = PIVOT_SQL = None
try:
    import duckdb
except ImportError:  # reported by main()
    duckdb = None
try:
    from theramin_core.core.resources import limit_duckdb
except ImportError:  # a standalone copy
    def limit_duckdb(con):  # noqa: D103
        return None

from .. import brand, dfir_reference
from . import summary_cache
from .pack import pack
from ._common import _resolver, memprocfs_install
from .read import read_database
from .linux import linux_section
from .netlogs import netlogs_section
from .overview import detections_section, evtx_archives_section, highlights_section, mpdetection_logs_section
from .accounts import (
    credentials_section, logons_section, rdp_section, sessions_section, setupapi_section, ssh_section, usb_section,
    users_section, web_logs_section,
)
from .what_ran import (
    amcache_extra_section, amcache_files_section, bam_section, other_execution_section, pca_section,
    powershell_history_section, prefetch_file_table, prefetch_section, shimcache_section,
)
from .persistence import autostart_section, bits_section, services_section, tasks_section, wmi_section
from .files import (
    browser_section, file_history_section, jumplist_section, lnk_section, recent_section, recyclebin_section,
    shellbags_on_disk, shellbags_section, srum_section, store_copies_section, timeline_section, userassist_section, writable_section,
    feature_usage_section,
)
from .host import (
    adcs_section, audit_section, group_policy_section, hosts_file_section, network_section, security_section, software_section,
    system_section, web_section,
)
from .memory import memory_section
from .shadow import shadow_copies_section
from .appx_events import appx_events_section
from .registry_deleted import registry_deleted_section
from .registry_replay import registry_replay_section
from .domain_controller import dc_auth_section
from .rdp_cache import rdp_cache_section
from .rdp_map import rdp_map
from .incidents import incidents
from .lateral import lateral_map, lateral_section
from .keyword_hits import keyword_section, read_hits
from .ip_addresses import ip_addresses_section, read_ip_addresses
from .lolbas import lolbas_section, read_lolbas
from theramin_core.core import case_leads, gtfobins_catalogue, lolbas_catalogue, rkhunter_catalogue, sigma_rules
from .reference import event_log_section, processing_section, registry_reference_section, source_files_section, symbols_section


def find_databases(paths: list[Path]) -> list[Path]:
    found: list[Path] = []
    for p in paths:
        if p.is_file() and p.suffix == ".duckdb":
            found.append(p)
        elif p.is_dir():
            found += sorted(p.glob("*.duckdb")) + sorted(p.glob("*/*.duckdb"))
    seen, out = set(), []
    for f in found:
        r = f.resolve()
        if r not in seen:
            seen.add(r)
            out.append(f)
    return out


def build_host(name: str, db: Path, recs: dict, event_names: dict[str, str]) -> dict:
    resolve, _ = _resolver(recs, event_names)
    counts = {at: len(recs[at]) for at in sorted(recs) if not at.startswith("_")}
    for e in recs.get("_events", []):
        key = f"evtx {e['event_id']}"
        counts[key] = counts.get(key, 0) + 1
    counts = dict(sorted(counts.items()))
    host = {
        "name": name, "database": str(db), "counts": counts, "detections": detections_section(recs),
        "credentials": credentials_section(recs, name, db), "logons": logons_section(recs, resolve),
        "highlights": highlights_section(recs, resolve), "event_log": event_log_section(recs),
        "registry_ref": registry_reference_section(recs),
        "other_execution": other_execution_section(recs),
        "powershell": powershell_history_section(recs), "ssh": ssh_section(recs), "setupapi": setupapi_section(recs), "usb": usb_section(recs),
        "system": system_section(recs), "network": network_section(recs), "hosts_file": hosts_file_section(recs), "security": security_section(recs),
        "software": software_section(recs), "users": users_section(recs, event_names),
        "tasks": tasks_section(recs, resolve), "rdp": rdp_section(recs, resolve),
        "autostart": autostart_section(recs), "services": services_section(recs), "wmi": wmi_section(recs), "bits": bits_section(recs, resolve),
        "prefetch": prefetch_section(recs), "amcache_files": amcache_files_section(recs),
        "userassist": userassist_section(recs), "feature_usage": feature_usage_section(recs), "timeline": timeline_section(recs), "recent": recent_section(recs), "lnk": lnk_section(recs),
        "jumplists": jumplist_section(recs), "recyclebin": recyclebin_section(recs, resolve),
        "browser": browser_section(recs), "srum": srum_section(recs, resolve),
        "bam": bam_section(recs, resolve), "pca": pca_section(recs), "sessions": sessions_section(recs, resolve),
        "shimcache": shimcache_section(recs), "shellbags": shellbags_section(recs), "audit": audit_section(recs),
    }
    host["prefetch_files"] = prefetch_file_table(host["prefetch"])
    host["writable"] = writable_section(recs, host)
    host["file_history"] = file_history_section(name, db, recs, host)
    shellbags_on_disk(name, db, recs, host)
    host["weblogs"] = web_logs_section(recs)  # before web_section, which pops each root's "found"
    host["webfiles"] = web_section(recs)
    host["group_policy"] = group_policy_section(recs)
    host["store_copies"] = store_copies_section(recs)
    host["shadow"] = shadow_copies_section(recs)
    host["software"]["deployments"] = appx_events_section(recs)   # the AppX deployment log, beside the AppX apps
    host["registry_deleted"] = registry_deleted_section(recs)
    host["registry_replay"] = registry_replay_section(recs)
    host["domain_controller"] = dc_auth_section(recs)
    host["lateral"] = lateral_section(recs)
    host["rdp_cache"] = rdp_cache_section(db, recs)
    host["adcs"] = adcs_section(recs)
    host["amcache_extra"] = amcache_extra_section(recs)
    host["memory"] = memory_section(recs)
    host["symbols"] = symbols_section(recs)
    host["processing"] = processing_section(name, db)
    host["sources"] = source_files_section(db, recs)
    host["mpdetection_logs"] = mpdetection_logs_section(db, recs)
    host["evtx_archives"] = evtx_archives_section(db, name)
    host["memory_only"] = host["memory"]["present"] and not any(n for k, n in counts.items() if not k.startswith("memory_"))
    host["kind"] = recs.get("_kind") or "windows"   # linux (a UAC collection), network (the Network host), windows
    host["linux"] = linux_section(recs)
    host["netlogs"] = netlogs_section(recs)
    return host


def _record_count(db: Path) -> Optional[int]:
    """The records table's row count, or None when it can't be read."""
    try:
        con = duckdb.connect(str(db), read_only=True)
        try:
            return con.execute("select count(*) from records").fetchone()[0]
        finally:
            con.close()
    except Exception:  # noqa: BLE001
        return None


def live_sections(name: str, db: Path, recs: dict) -> dict:
    """The host's sections that also read files outside its database (secretsdump's file, the RDP cache images, the
    post-processing record, the source files' links, the symbols this machine has): rebuilt on every build, also for
    a host whose summary is kept (summary_cache)."""
    return {"credentials": credentials_section(recs, name, db), "rdp_cache": rdp_cache_section(db, recs),
            "processing": processing_section(name, db), "sources": source_files_section(db, recs),
            "symbols": symbols_section(recs), "mpdetection_logs": mpdetection_logs_section(db, recs),
            "evtx_archives": evtx_archives_section(db, name)}


def build_case(paths: list[Path], title: Optional[str] = None, keyword_lists: Optional[list[dict]] = None,
               cache: bool = False) -> dict:
    """A computer found in more than one database is taken from the most
    recently written one (a re-run, or an older case-wide file beside the
    per-host ones); the others are listed under problems.
    keyword_lists: keyword_hits.case_lists(...) to run against each host's records (the Keyword hits page); None:
    no keyword hits (the page says so).
    cache: use and keep each database's host summaries (summary_cache: post-processing's builds); a host whose
    database, code, keyword lists and rules are unchanged isn't read again.
    Databases are taken newest first, each read and its hosts built with one connection held open (DuckDB keeps
    the file's pages between the reads while one is open: on the SMB share 58 -> 42 s a host)."""
    dbs = find_databases(paths)
    order = sorted(range(len(dbs)), key=lambda i: (-_mtime(dbs[i]), i))  # max() by mtime, the first on a tie
    db_problems: dict[int, list] = {}
    built: dict[str, tuple[int, dict, list]] = {}       # computer -> (database index, host, its problems)
    copies: dict[str, list[int]] = defaultdict(list)    # computer -> every database index holding it
    for i in order:
        db = dbs[i]
        want = summary_cache.key(db, keyword_lists) if cache else None
        entry = summary_cache.load(db, want) if want else None
        if entry is not None:
            # kept by whichever machine built it: the paths are put back to this machine's
            for p in entry["problems"]:
                if "database" in p:
                    p["database"] = str(db)
            db_problems[i] = entry["problems"]
            for comp in entry["comps"]:
                copies[comp].append(i)
            for comp, kept in entry["hosts"].items():
                if comp not in built:
                    host = kept["host"]
                    host["database"] = str(db)
                    host.update(live_sections(comp, db, kept["live"]))
                    built[comp] = (i, host, kept["problems"])
            if all(c in built for c in entry["comps"]):
                continue
            # A computer the kept entry didn't build (it was in a newer file then, or wasn't kept): read the database
            # after all, and build its computers again from it (they are kept again together).
            for comp in entry["comps"]:
                copies[comp].remove(i)
                if comp in built and built[comp][0] == i:
                    del built[comp]
        db_problems[i], fresh = _build_database(db, i, keyword_lists, built, copies)
        if cache and want and fresh is not None:
            summary_cache.save(db, {"key": want, **fresh})
    problems = [p for i in range(len(dbs)) for p in db_problems.get(i, [])]
    hosts = []
    for comp in sorted(built):
        i, host, host_problems = built[comp]
        problems += host_problems
        hosts.append(host)
        for other in sorted(copies[comp]):
            if other != i:
                problems.append({"database": str(dbs[other]), "error": f"{comp} skipped: newer copy in {dbs[i]}"})
    if title is None:
        first = paths[0].resolve() if paths else Path(".")
        title = first.stem if first.is_file() else first.name
    install = memprocfs_install()
    lmap = lateral_map(hosts)
    return {"title": title, "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "databases": [str(d) for d in dbs], "problems": problems, "hosts": hosts,
            # RDP connections across the case (the "RDP connections" page): every host's RDP events and client history
            "rdp_map": rdp_map(hosts),
            # Lateral movement across the case: network logons, explicit credentials, admin shares, what remote
            # sessions ran, a DC's service tickets for computers, and RDP, resolved to hosts as the RDP map does
            "lateral_map": lmap,
            # Incidents: leads on several hosts joined by those edges and by what the leads share, scored in code
            "incidents": incidents(hosts, lmap),
            "memprocfs": {k: v for k, v in install.items() if k != "infodb_ids"}, "dfir_reference": dfir_reference.info(),
            # the LOLBAS catalogue the LOLBAS binaries page was built with (where from, when, SHA-256)
            "lolbas_catalogue": lolbas_catalogue.source(),
            # and the GTFOBins catalogue of the Linux hosts' GTFOBins page
            "gtfobins_catalogue": gtfobins_catalogue.source(),
            # and SigmaHQ's Linux rules of the Sigma page (the release, its licence)
            "sigma_rules": {**sigma_rules.source(), "licence_text": _read(sigma_rules.DRL)},
            # and rkhunter's rootkit lists of Files worth a look
            "rkhunter_catalogue": rkhunter_catalogue.source(),
            "tools": tool_versions()}


def _read(path: Path) -> Optional[str]:
    try:
        return path.read_text(encoding="utf-8")
    except OSError:
        return None


def _mtime(db: Path) -> float:
    try:
        return db.stat().st_mtime
    except OSError:
        return 0.0


def _build_database(db: Path, index: int, keyword_lists: Optional[list], built: dict, copies: dict
                    ) -> tuple[list, Optional[dict]]:
    """Read one database and build each of its computers not already built from a newer file. (problems, the entry
    to keep, or None when the database couldn't be read)."""
    hold = None
    if duckdb is not None:
        try:
            hold = duckdb.connect(str(db), read_only=True)   # the reads below share its open database
            limit_duckdb(hold)
        except Exception:  # noqa: BLE001 -- read_database reports why
            hold = None
    try:
        by_host, sid_names, error = read_database(db)
        if error:
            return [{"database": str(db), "error": error}], None
        problems = []
        if not by_host:
            if _record_count(db) == 0:
                # every parser found nothing (post-processing writes an empty records table): said, not a failure
                problems.append({"database": str(db), "error": "no records: the parsers found nothing on this host's source",
                                 "empty": True})
            else:
                problems.append({"database": str(db), "error": "no system, software, user or audit records"})
        entry = {"comps": sorted(by_host), "problems": problems, "hosts": {}}
        keyword_rows = ip_rows = lolbas_rows = lead_rows = None
        keyword_problems: list = []
        ip_problems: list = []
        lolbas_problems: list = []
        lead_problems: list = []
        first = True
        for comp in sorted(by_host):
            copies[comp].append(index)
            if comp in built:
                continue
            recs = by_host[comp]
            live = {k: recs[k] for k in summary_cache.LIVE_RECORDS if k in recs}
            try:
                live = summary_cache.decode(summary_cache.encode(live))  # as they were before the sections ran
            except TypeError:
                live = None
            host = build_host(comp, db, recs, sid_names.get(comp, {}))
            host_problems: list = []
            if keyword_lists is not None:
                if keyword_rows is None:
                    keyword_rows = _keyword_hits(db, keyword_lists, keyword_problems)
                host["keyword_hits"] = keyword_section(keyword_rows.get(comp, {}), keyword_lists)
            if ip_rows is None:
                ip_rows = _ip_addresses(db, ip_problems)
            host["ip_addresses"] = ip_addresses_section(ip_rows.get(comp, []))
            if lolbas_rows is None:
                lolbas_rows = _saved_query_rows(db, read_lolbas, "LOLBAS binaries", lolbas_problems, ("user",))
            host["lolbas"] = lolbas_section(lolbas_rows.get(comp, []), sid_names.get(comp, {}))
            if lead_rows is None:
                lead_rows = _leads(hold, db, lead_problems)
            host["leads"] = {"rows": lead_rows.get(comp, [])}
            if first:  # a database's keyword/IP/LOLBAS/lead problems once, with its first computer (as before)
                host_problems = keyword_problems + ip_problems + lolbas_problems + lead_problems
                first = False
            built[comp] = (index, host, host_problems)
            if live is not None:
                entry["hosts"][comp] = {"host": host, "live": live, "problems": host_problems}
        return problems, entry
    finally:
        if hold is not None:
            hold.close()


def tool_versions() -> dict:
    """What built this summary, for the client report's Method section: theramin-core's version (None when it isn't
    installed as a package, e.g. run from a checkout's src/)."""
    try:
        from importlib.metadata import version
        core = version("theramin-core")
    except Exception:  # noqa: BLE001
        core = None
    return {"theramin_core": core}


def _keyword_hits(db: Path, lists: list[dict], problems: list) -> dict:
    """read_hits on one database (each host's records); a failure is a problem, not a missing summary."""
    try:
        import duckdb
        from theramin_core.core.resources import limit_duckdb
        con = duckdb.connect(str(db), read_only=True)
        limit_duckdb(con)
    except Exception as exc:  # noqa: BLE001
        problems.append({"database": str(db), "error": f"keyword hits not read: {type(exc).__name__}: {exc}"})
        return {}
    try:
        return read_hits(con, lists, db.parent.name)
    except Exception as exc:  # noqa: BLE001
        problems.append({"database": str(db), "error": f"keyword hits not read: {type(exc).__name__}: {exc}"})
        return {}
    finally:
        con.close()


def _leads(hold, db: Path, problems: list) -> dict:
    """case_leads.for_summary on one database (each host's leads, scored from its records: no model), on the
    connection the build holds open, else one of its own; a failure is said on stderr (as dc_auth's), and the host
    has no leads."""
    con = hold
    try:
        if con is None:
            import duckdb
            from theramin_core.core.resources import limit_duckdb
            con = duckdb.connect(str(db), read_only=True)
            limit_duckdb(con)
        return case_leads.for_summary(con, db)
    except Exception as exc:  # noqa: BLE001
        print(f"case_report.py: leads not scored for {db}: {type(exc).__name__}: {exc}", file=sys.stderr)
        return {}
    finally:
        if con is not None and con is not hold:
            con.close()


def _ip_addresses(db: Path, problems: list) -> dict:
    """read_ip_addresses on one database; a failure is a problem, not a missing summary."""
    return _saved_query_rows(db, read_ip_addresses, "IP addresses", problems)


def _saved_query_rows(db: Path, reader, label: str, problems: list, needs: tuple = ()) -> dict:
    """A saved-query reader (read_ip_addresses, read_lolbas) on one database: {computer: rows}. A failure is a
    problem, not a missing summary; a database without the columns the queries read (a test's or a memory-only one)
    gives nothing."""
    try:
        import duckdb
        from theramin_core.core.resources import limit_duckdb
        con = duckdb.connect(str(db), read_only=True)
        limit_duckdb(con)
    except Exception as exc:  # noqa: BLE001
        problems.append({"database": str(db), "error": f"{label} not read: {type(exc).__name__}: {exc}"})
        return {}
    try:
        columns = {r[0] for r in con.execute("select column_name from (describe records)").fetchall()}
        if not {"doc_id", "computer_name", "timestamp_utc", "artifact_type", "data", *needs} <= columns:
            return {}  # not a theramin case database (a test's or a memory-only one): no event records to read
        return reader(con, db.parent.name)
    except Exception as exc:  # noqa: BLE001
        problems.append({"database": str(db), "error": f"{label} not read: {type(exc).__name__}: {exc}"})
        return {}
    finally:
        con.close()


# ---------------------------------------------------------------------------
# HTML
# ---------------------------------------------------------------------------

def disk_case(case: dict) -> dict:
    """The case summary's part (case_summary.html): hosts with a disk image or collection, each with a line about its
    memory image, if any; the memory pages are CaseMemory.html's."""
    hosts = []
    for h in case["hosts"]:
        if h.get("memory_only"):
            continue
        m = h.get("memory") or {}
        hosts.append({**h, "memory": {"present": bool(m.get("present")), "system": m.get("system") or {},
                                      "process_count": len(m.get("processes") or []), "findevil_total": m.get("findevil_total", 0)}})
    pivots = {"port": PIVOT_PORT, "window": PIVOT_WINDOW, "sql": PIVOT_SQL} if PIVOT_SQL else None
    return {**case, "hosts": hosts, "mode": "case", "pivots": pivots}


def _memory_sources(sources: Optional[dict]) -> dict:
    """The memory records' part of a host's source files (CaseMemory.html's pages)."""
    types = {k: v for k, v in ((sources or {}).get("types") or {}).items() if k.startswith("memory_")}
    files = (sources or {}).get("files") or []
    used = sorted({i for v in types.values() for i, _ in v})
    new = {old: n for n, old in enumerate(used)}
    return {"files": [files[i] for i in used], "types": {k: [[new[i], n] for i, n in v] for k, v in types.items()}}


def memory_case(case: dict) -> dict:
    """CaseMemory.html's part: every host with a memory image, its memory pages' data only."""
    hosts = [{"name": h["name"], "database": h["database"], "memory_only": True, "memory": h["memory"], "symbols": h["symbols"],
              "processing": h["processing"], "sources": _memory_sources(h.get("sources")),
              "counts": {k: v for k, v in h["counts"].items() if k.startswith("memory_")}}
             for h in case["hosts"] if (h.get("memory") or {}).get("present")]
    return {**case, "hosts": hosts, "mode": "memory"}


def render_html(case: dict) -> str:
    """case_summary.html from build_case()'s case (its disk part, unless the case is already a memory_case())."""
    if case.get("mode") not in ("case", "memory"):
        case = disk_case(case)
    # packed: field names and repeated texts written once (pack.py; the page unpacks it)
    data = json.dumps(pack(case), ensure_ascii=False, default=str).replace("</", "<\\/")
    title = ("Case memory: " if case["mode"] == "memory" else "Case summary: ") + case["title"]
    return PAGE.replace("__TITLE__", html.escape(title)).replace("__DATA__", data)


# The page: its shell, styles and script, in page/ beside this file, put together into
# the one self-contained page render_html() fills in (__TITLE__, __DATA__).
_PAGE_DIR = Path(__file__).resolve().parent / "page"
PAGE = ((_PAGE_DIR / "page.html").read_text(encoding="utf-8")
        .replace("__FAVICON__", brand.FAVICON_LINK, 1)
        .replace("__THEME_SCRIPT__", brand.THEME_SCRIPT, 1)
        .replace("__THEME_STYLE__", brand.THEME_CSS, 1)
        .replace("__BRAND__", brand.brand(), 1)
        .replace("__TOGGLE__", brand.TOGGLE, 1)
        .replace("__CASE_REPORT_STYLE__", (_PAGE_DIR / "style.css").read_text(encoding="utf-8"), 1)
        .replace("__CASE_REPORT_SCRIPT__", (_PAGE_DIR / "script.js").read_text(encoding="utf-8"), 1))


MEMORY_PAGE = "CaseMemory.html"

# theramin's settings (install-forensic-tools.sh; theramin menu option 5 -> e): TH_CASES_ROOT,
# TH_CASES_PORT: /etc/theramin.conf
SETTINGS_FILE = Path("/etc/theramin.conf")


CASES_UNIT = Path("/etc/systemd/system/theramin-cases.service")


def behind_caddy(values: dict) -> bool:
    """The case server's port speaks HTTPS (theramin's Caddy in front; its certificate names 127.0.0.1):
    TH_CASES_LOGIN=caddy, or empty when a full install set Caddy up (the service runs --login settings). An install
    updated with --code-only only still has the login link."""
    login = (values.get("TH_CASES_LOGIN") or "").strip().lower()
    if login in ("caddy", "token"):
        return login == "caddy"
    try:
        return "--login settings" in CASES_UNIT.read_text(encoding="utf-8")
    except OSError:
        return False


def case_server_base(case_dir: Path) -> Optional[str]:
    """The case server's address for this case, https://127.0.0.1:<port>/cases/<folder> (http:// with
    TH_CASES_LOGIN=token), when theramin's settings file
    is there: the case server serves the case folders under TH_CASES_ROOT and every case folder theramin has used
    elsewhere (its case registry), so a summary opened as a file points its pivots there. None without a settings
    file (a summary written elsewhere: the pivots go to a one-case th_case_query.py on DEFAULT_PORT), for the cases
    root itself, and for a host folder. A case sharing its folder's name with another is <name>~2 on the server;
    its summary's links use the plain name.
    Settings file: THERAMIN_CASES_DEFAULTS or THERAMIN_CONF, else /etc/theramin.conf (KEY=VALUE lines, as systemd's
    EnvironmentFile reads them)."""
    from theramin_core.core import resources
    resources.SETTINGS_FILE = SETTINGS_FILE  # tests patch it
    values = resources.settings()
    if not values:
        return None
    root, port = values.get("TH_CASES_ROOT"), values.get("TH_CASES_PORT") or "8780"
    if not port.isdigit():
        return None
    try:
        folder = case_dir.resolve()
        if root and folder == Path(root).resolve():
            return None
        if any(folder.glob("Triage-Timestamp-*.txt")) or (folder / "Normalized").is_dir():
            return None  # a host folder
    except OSError:
        return None
    scheme = "https" if behind_caddy(values) else "http"
    return f"{scheme}://127.0.0.1:{port}/cases/{quote(folder.name)}"


def _write_whole(path: Path, text: str) -> None:
    """Written beside it as .<name>.new and renamed over it: a reader (the case server, a browser) gets the old page
    or the new one, never one half written (a 13-host case's page is 140 MB). The old file's permissions are kept."""
    tmp = path.with_name(f".{path.name}.new")
    try:
        tmp.write_text(text, encoding="utf-8")
        if path.exists():
            try:
                shutil.copymode(path, tmp)
            except OSError:
                pass
        os.replace(tmp, path)
    except BaseException:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise


def write_pages(case: dict, summary: Path) -> dict:
    """case_summary.html (the disk hosts) and, beside it, CaseMemory.html (the hosts with a memory image); each only
    when it has a host. {"case_summary": path or None, "case_memory": path or None, "disk_hosts": n, "memory_hosts": n}."""
    disk, memory = disk_case(case), memory_case(case)
    base = case_server_base(summary.parent) if disk.get("pivots") else None
    if base:
        disk = {**disk, "pivots": {**disk["pivots"], "base": base}}
    out = {"case_summary": None, "case_memory": None, "disk_hosts": len(disk["hosts"]), "memory_hosts": len(memory["hosts"])}
    if disk["hosts"] or not memory["hosts"]:
        _write_whole(summary, render_html(disk))
        out["case_summary"] = str(summary)
    if memory["hosts"]:
        page = summary.parent / MEMORY_PAGE
        _write_whole(page, render_html(memory))
        out["case_memory"] = str(page)
    return out


def _summarize(case: dict, output: Path) -> None:
    for p in case["problems"]:
        print(f"WARNING: {p['database']}: {p['error']}", file=sys.stderr)
    names = ", ".join(h["name"] for h in case["hosts"]) or "no hosts"
    script = Path(sys.argv[0]).name
    script = "case_report.py" if script == "__main__.py" else script  # python -m theramin_core.core.case_report
    print(f"{script}: {len(case['hosts'])} host(s) ({names}) -> {output}", file=sys.stderr)


def main() -> None:
    p = argparse.ArgumentParser(description="Write a self-contained HTML case summary (system, network, security "
                                            "settings, software, users and groups, scheduled tasks, Remote Desktop, audit "
                                            "policy) from DuckDB files.")
    p.add_argument("paths", nargs="+", type=Path, help="A case folder (host folders below it), a host folder, or .duckdb files")
    p.add_argument("-o", "--output", type=Path, default=None,
                   help="Default: <first path>/case_summary.html; memory images go to CaseMemory.html beside it")
    p.add_argument("--title", default=None, help="Default: the first path's folder name")
    p.add_argument("--json", type=Path, default=None, help="Also write the page's data as JSON")
    args = p.parse_args()
    if duckdb is None:
        sys.exit("duckdb is not installed in this Python environment")
    case = build_case(args.paths, args.title)
    first = args.paths[0]
    output = args.output or ((first.parent if first.is_file() else first) / "case_summary.html")
    written = write_pages(case, output)
    if args.json:
        args.json.write_text(json.dumps(case, indent=2, default=str), encoding="utf-8")
    _summarize(case, ", ".join(x for x in (written["case_summary"], written["case_memory"]) if x))
    sys.exit(0 if case["hosts"] else 1)


if __name__ == "__main__":
    main()


__all__ = [
    'MEMORY_PAGE',
    'PAGE',
    '_PAGE_DIR',
    '_summarize',
    'build_case',
    'build_host',
    'case_server_base',
    'disk_case',
    'find_databases',
    'main',
    'memory_case',
    'render_html',
    'write_pages',
]

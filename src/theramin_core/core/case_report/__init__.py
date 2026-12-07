r"""
case_report.py
===============
A self-contained HTML case summary from DuckDB, installed as
/opt/venv/bin/th_case_report.py:

    th_case_report.py /cases/MYCASE [-o summary.html] [--json data.json]

Reads every `records` table it finds -- `<path>/*.duckdb` and
`<path>/*/*.duckdb`, so a theramin case root (one `<HOST>/<HOST>.duckdb`
per image), a single host folder, or a folder with one database for
several computers (th_duckdb.py's `case.duckdb`) all work -- and groups by
`computer_name`. Sections: overview, detections, event highlights (service
installs, log clears, Defender, PowerShell script blocks), logons, USB and storage
devices, credentials (theramin's
secretsdump output, else the SAM and LSA-secrets parsers), system, network,
security settings, software, users and groups, scheduled tasks, Remote Desktop,
Prefetch, Amcache files, BAM/DAM, PCA, UserAssist, Windows Timeline
(ActivitiesCache), autostart, services,
WMI, Shimcache, recent files and MRUs, LNK files, jump lists, ShellBags,
Recycle Bin, browser history (summarized), SRUM (summarized), audit
policy; each per host and across all hosts. Opened read-only; a database another process is
writing (or one older than the `times`/`ecs_*` columns) is reported in
the page instead of stopping the run.

Everything here is already in the parsers' records; the page only
selects and lays it out. SID names come from, in order: the SAM's own
accounts and aliases, the ProfileList folder name, Security-log events
that carry both a SID and a name (4624 and the like), and Microsoft's
well-known SID table ("Security identifiers", learn.microsoft.com,
fetched 2026-10-18).

Event IDs and names for scheduled tasks and Remote Desktop follow the
scheduled-task and RDP pages of dfir-scripts.github.io (the
`theramin_core/core/reference/windows_event_reference.json` build); RDPClient
1024/1102 aren't on those pages and are named after their own messages.
An event ID is only matched in its own channel: 106, 142 and 1024 are
also written by AppReadiness, Ntfs, WinRM, PushNotification and others.

The package: _common (shared helpers), read (the readers), one module per menu
group (overview, accounts, what_ran, persistence, files, host, memory,
reference; shadow, the Volume shadow copies page), build (the page and the command line); the page itself is
page/. Every name stays importable from here as before. To monkeypatch a
constant or function in a test, patch the module that defines and uses it
(e.g. case_report.read for ALERT_LIMIT and _read_sessions): patching it
here changes nothing the code reads.
"""
from ._common import *  # noqa: F401,F403
from .read import *  # noqa: F401,F403
from .overview import *  # noqa: F401,F403
from .accounts import *  # noqa: F401,F403
from .what_ran import *  # noqa: F401,F403
from .persistence import *  # noqa: F401,F403
from .files import *  # noqa: F401,F403
from .host import *  # noqa: F401,F403
from .memory import *  # noqa: F401,F403
from .shadow import *  # noqa: F401,F403
from .reference import *  # noqa: F401,F403
from .build import *  # noqa: F401,F403
from .build import main  # noqa: F401

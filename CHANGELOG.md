# Changes

Newest first. Changes since the last release are listed under Unreleased until they are given a version. To
update a checkout, see the guide, [Updating Theramin](docs/GUIDE.md#7-updating-theramin).

## Unreleased

Nothing yet.

## 0.1.0 -- 2026-12-06 -- Initial release

The first public release of theramin: a rework of the siftgrab script from
[dfir-scripts](https://github.com/dfir-scripts), with its external tools replaced by native Python parsers checked
against reference tools on real images. Licensed GPL-3.0-or-later.

**Sources**
- Disk images (E01/Ex01, AFF, raw and split raw, VHD/VHDX, VMDK and its split extents, an OVF export by its `.ovf`, VDI, qcow2) mounted
  read-only by theramin itself, every partition, other volumes' `$MFT` and USN journal included; BitLocker volumes
  with a recovery key. A folder of links to images is read through the links.
- Mounted images, KAPE and CyLR collections, and zips or 7z archives of either (KAPE's Deflate64 zips and 7z
  archives are extracted first);
  `theramin detect` says what a path holds.
- One system (option 2) or a whole folder of sources (option 3) into one case; two images of one computer go into
  `<HOST>` and `<HOST>-2`.
- With the cases folder on a network share, each host is processed on a local disk (`TH_WORK_DIR`) and then copied
  into its case.
- Other evidence for a host (option 4): IIS and HTTP.sys logs, memory images (MemProcFS in the background) or
  MemProcFS JSON, THOR / THOR Lite JSON results.
- Linux systems from UAC collections (options 2 and 3, live or `uac -p offline` from a mounted image): a UAC tar.gz, zip or folder runs Linux steps (system and
  accounts, logins, a live collection's running processes and network sockets, packages (with the package manager's check of every
  installed file), containers, storage and network settings, cron and systemd persistence, SSH keys, shell history, /var/log with auditd's audit.log and
  Apache's access, error and mod_ssl logs, the systemd journal where the text logs don't reach, the bodyfile timeline), shown
  in the case summary on Linux pages of their own (accounts, logins and SSH with failed logons followed by a logon from the same address, processes and network, persistence, shell history, auditd's
  audit log: keystrokes, sudo commands, logins, account and SELinux changes, SELinux denials; files worth a look; GTFOBins:
  SUID programs, sudo rules and command lines the GTFOBins catalogue knows; SigmaHQ's Linux detection rules on its
  commands, audit records, logs and files; signs of covering tracks: history sent nowhere, logons removed from wtmp,
  logs emptied, set back or silent; rkhunter's known rootkit files and folders in the bodyfile).
- Linux disk images (options 2 and 3): the system mounted read-only as its own tree by its `/etc/fstab`, with no
  journal or log replay and LVM volumes mapped read-only under theramin's own names; UAC's offline profile (UAC is
  installed, pinned) collects it and the Linux steps read the collection.
- Firewall, VPN, proxy and syslog logs of any make (option 4 → 5): `th_log_profile.py` reports each source's shape,
  the standard fields its columns look like, the largest transfers and denied traffic, and what the log can answer,
  and saves an editable profile per source; `th_log_load.py` loads every line into the case's Network host, times in
  UTC, with `source.ip`, `destination.port`, `user.name`, `url.original` and the rest searchable; the case summary's
  Network logs pages show sources, connections, beaconing (each source → destination pair scored per day with
  RITA's beacon score: even intervals, alike sizes, spread over the day, duration), denied traffic, the largest
  transfers, web requests, users and VPN. A source of 1 GB or more keeps its plain connections as hourly summaries
  per source, destination and port (denies, users, VPN and web requests stay whole records; `--connections` chooses),
  and the pages count them as the connections they stand for.

**Parsers** (about 50): registry (system, software, network, USB, autostart, user activity, ShellBags, Shimcache,
Amcache, BAM, services, deleted keys and values, transaction logs replayed first), event logs (evtx_dump, Hayabusa),
`$MFT` and the USN journal, Prefetch, SRUM, jump lists and shortcuts, browsers, WebCache, WMI persistence, BITS,
scheduled tasks, PowerShell history, ActivitiesCache, PCA, the Windows Search index, User Access Logging, Recycle
Bin, Group Policy, DNS server, AD CS, the hosts file, Store/AppX packages, the RDP bitmap cache, Microsoft Defender's
detection logs (MPDetection), and more. Archived event logs (`Archive-*.evtx`) are read only with
`--evtx-archives`; otherwise the summary lists them with the command that adds them. What the registry's
transaction logs changed is recorded key by key. SRUM
tables the usual reader can't open are read with a second one. Times out of range (before 1980, or after the host
was processed) leave the timeline and are flagged instead.

Each host's evidence files are zipped into the case, named after the host, with a SHA-256 manifest:
`files_<HOST>.zip`, `registry_<HOST>.zip` (every hive as found on the disk with its transaction logs, and the
replayed copies the parsers read), and the credential material (SAM, SECURITY, a domain controller's whole NTDS
folder) in zips of their own.

**The case**
- One DuckDB database per host, the records normalized to ECS; a record search across every case (ClickHouse,
  stored per case; every word, "phrases", -exclude, OR and brackets, the same in every search box), newest first,
  with sortable, resizable columns.
- The case summary, its menu in an examination's order (triage, the case as a whole, then each host's artifacts):
  Ranked first (the highest-scoring activity clusters and leads) and Start here (what the pages flag, most serious
  first), then a page per subject -- accounts,
  logons, execution, persistence, file activity, Remote Desktop and its connection map, volume shadow copies,
  detections (Hayabusa, THOR, Defender's detection logs), LOLBAS binaries, the registry's transaction logs, a
  domain controller's authentication (failures, brute force, password spray, Kerberoasting and AS-REP roasting
  patterns, domain trusts created or changed and the tickets across them), lateral movement across the
  case (network logons, explicit credentials, admin shares, what remote sessions ran, service tickets, RDP), activity clusters (leads on several hosts joined by that movement and by the accounts, addresses and programs they share, scored with their reasons), a case timeline (every host's leads, the movement between hosts and the activity clusters on one zoomable time line, and a map of hosts for the same period), keyword and IOC hits, IP addresses in the event logs -- with the records behind each row.
- Every table can be narrowed to a time window (UTC) from the header, and the case search's words can be locked
  as every table's filter while you move between pages.
- Any row can be flagged, with a note, or hidden; flags, notes and hidden rows export to a file that another analyst
  or computer imports. A client report built from the flags, as Markdown or PDF.
- The case information on the Overview's Case card (name, number, examiner, client, incident date, summary, points
  of contact, notes) is set in theramin's menu or, on the case server, with **Edit case information** in the
  browser, shown at once and kept with the case at its next post-processing.
- The case server (on from theramin's first run until stopped in its menu): every case behind a user name and password over HTTPS (Caddy in front, its own certificate
  authority, `http://` redirected to `https://`; `theramin users`; the Ask log, LLM permissions, leads runs and flags record who), with record search, keyword lists, saved queries, a `$MFT`
  file-system browser, the case's files and evidence zips, and an optional Ask AI panel (Ollama, LM Studio, vLLM or
  Claude, set in theramin's menu; or, per analyst, Ollama on their own computer) answering with read-only queries and citing the records it used
  (told where common answers are on a Windows host, and asked once more when an answer cites no record or an ID that
  isn't one). `theramin playbook` (menu l, or the Ask
  AI page) turns each host's alerts close in time (and the bundled event reference's low-noise events) into leads,
  scored from their records in post-processing (the summary's Leads page, no model needed) with the reasons listed,
  and has Ask AI explain the highest from the lead's window (the `lead_window` tool: an hour of a host's records
  reduced to what matters, common benign patterns marked), then each activity cluster across its hosts from its leads' accounts,
  shown on the case server's Playbook page with every cited
  record a link; your own questions of every host run with `--playbook FILE`. The pages show when they are waiting
  on the server. The case server shows each case's summary in the installed version's page, so page fixes and new
  pages reach older cases too.

**Running it**
- One menu (`sudo theramin`), the same runs from the command line (`theramin process`, `collections`), a line per
  step and a report per host, `theramin doctor` to check an install, `theramin space` for disk use.
- Option 3 given a folder again skips the sources already in the case (`--again` processes them again); several
  machines can be given the same folder, each claiming an image before it mounts it.
- Cases listed, deleted, purged or unloaded from the menu; deleted cases' leftovers cleaned up. Case names are
  unique. Each case records its status, owner, keep-until date and legal hold (a case on hold isn't deleted).
- A case or a single host exported as one checked bundle and imported on another server; a closed case archived
  (taken out of search, or exported and removed); one host removed from a case, its search rows and summary part
  with it.
- `theramin configure` (menu `c`) sizes theramin to the machine it runs on, for a prepared VM moved to other
  hardware. `sudo ./install-forensic-tools.sh --code-only` updates theramin's own code in seconds, offline.
- One machine by default; more machines process into its cases folder and search, its case server showing every
  case to everyone with a login (the guide, [Several machines](docs/GUIDE.md#26-several-machines)). The installer
  asks on a new machine whether it is the main server or a processor; a processor joins with a one-time code from
  the main server (which opens its ClickHouse to the processors' network when the first code is made), and its menu has the processing options only. Processors take the main server's version from the share (a `theramin-resources` folder beside the cases folder,
  which keeps the cases folder for cases only)
  (`theramin update`); a machine running another version is warned about;
  a case from a machine that wasn't joined is marked "not in search yet" until the main server loads it. Runs under WSL 2 too
  (`scripts/wsl_check.sh` checks a distribution).

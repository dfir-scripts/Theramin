# Theramin: user and administration guide

This guide covers server setup, evidence processing, browser-based analysis, and case management, including moving, archiving, and removing cases. It explains the recommended workflow and the operational details that matter at each stage.

For detailed options and page descriptions, see the [Reference](REFERENCE.md). For release-specific changes, see the [Release notes](../CHANGELOG.md).

## Where to start

| Role or task | Recommended sections |
|---|---|
| New user | [1. How Theramin fits together](#1-how-theramin-fits-together), then [12. A first case](#12-a-first-case-start-to-finish) |
| Server administrator | [2. Planning](#2-planning-a-server) through [11. Troubleshooting](#11-logs-and-troubleshooting) |
| Analyst | [15. Working a case in the browser](#15-working-a-case-in-the-browser) and [16. Analyst playbook](#16-analyst-playbook-working-a-case-step-by-step) |
| Case manager | [17. Case structure](#17-what-a-case-is-made-of) through [25. Case management guidelines](#25-case-management-rules-of-thumb) |
| Multi-machine deployment | [26. Several machines](#26-several-machines) |

## Contents

- [1. How Theramin fits together](#1-how-theramin-fits-together)
- **Administration**
  - [2. Planning a server](#2-planning-a-server)
  - [3. Installing](#3-installing)
  - [4. Settings](#4-settings)
  - [5. The case server](#5-the-case-server)
  - [6. ClickHouse](#6-clickhouse)
  - [7. Updating Theramin](#7-updating-theramin)
  - [8. Backups](#8-backups)
  - [9. Reinstalling and wiping](#9-reinstalling-and-wiping)
  - [10. Security](#10-security)
  - [11. Logs and troubleshooting](#11-logs-and-troubleshooting)
- **Using Theramin**
  - [12. A first case, start to finish](#12-a-first-case-start-to-finish)
  - [13. Adding evidence](#13-adding-evidence)
  - [14. The command line](#14-the-command-line)
  - [15. Working a case in the browser](#15-working-a-case-in-the-browser)
  - [16. Analyst playbook: working a case step by step](#16-analyst-playbook-working-a-case-step-by-step)
- **Managing cases**
  - [17. What a case is made of](#17-what-a-case-is-made-of)
  - [18. Adding, re-processing and re-running hosts](#18-adding-re-processing-and-re-running-hosts)
  - [19. When records are re-normalized](#19-when-records-are-re-normalized)
  - [20. Moving a host to another case](#20-moving-a-host-to-another-case)
  - [21. Renaming a case](#21-renaming-a-case)
  - [22. Moving a case to another server](#22-moving-a-case-to-another-server)
  - [23. Archiving a case](#23-archiving-a-case)
  - [24. Removing a case and cleaning up](#24-removing-a-case-and-cleaning-up)
  - [25. Case management rules of thumb](#25-case-management-rules-of-thumb)
- [26. Several machines](#26-several-machines)

---

## 1. How Theramin fits together

![Theramin workflow: evidence ingestion, parsing, normalization, per-host DuckDB storage, case summaries, and ClickHouse search served over HTTPS](images/theramin-overview.png)

Theramin accepts Windows images and KAPE or CyLR collections, Linux images and UAC collections, and logs from firewalls, VPN gateways, proxies, and syslog sources. Evidence can be submitted through the menu or command line.

Processing follows these stages:

1. **Collect and parse.** Images are mounted read-only. Approximately 50 parsers produce artifact records in `<case>/<HOST>/*.jsonl`. Linux images are collected with UAC before the Linux processing steps run. Logs from devices that were not imaged are assigned to a **Network** host folder in the case.
2. **Normalize and store.** Post-processing converts parser output to a common record structure and builds a DuckDB database for each host.
3. **Build summaries and search.** Post-processing generates the case summary and loads records into ClickHouse.
4. **Review.** The `theramin-cases` service provides the summary, record search, pivots, keyword lists, saved queries, case files, and Ask AI over HTTPS on port 8780, with username and password authentication.

### Core components

| Component | Purpose |
|---|---|
| **Case folder** | A directory such as `/cases/ACME-2026-014`, containing one host folder per processed system and the case summary. |
| **Host folder** | `<case>/<HOST>/`, containing parser output, normalized records, the host's DuckDB database, and ZIP copies of source files. Host data is self-contained within this folder. |
| **Normalized records** | A common structure with a UTC timestamp, host, user, artifact type, message, and applicable Elastic Common Schema fields for users, processes, files, registry data, and networks. Artifact-specific fields are retained. See [A record's shape](REFERENCE.md#a-records-shape). |
| **DuckDB** | One file per host, with a single `records` table. Supplies data for summaries, pivots, saved queries, leads, and Ask AI's read-only queries. |
| **ClickHouse** | A server-wide search database used for record search and keyword lists. Its rows are copies of the DuckDB records and can be reloaded from those files. |
| **Case server** | The `theramin-cases` web service. Runs as a dedicated unprivileged user, reads case data, and stores application state separately. |

The normalized structure allows searches and queries to span different artifact types. Ask AI uses the same normalized records rather than a separate evidence representation.

### Data stored outside the case folder

> [!IMPORTANT]
> A case folder does not contain all case-related state. Account for the following data when moving, renaming, backing up, or deleting a case.

| Data | Location | Rebuildable from the case folder? |
|---|---|---|
| Search records | ClickHouse, under `/var/lib/clickhouse`, identified by the case folder's **name** | Yes. Option 6 reloads them. |
| IOC list, Ask log, LLM permission, leads runs, saved client reports (`Reports/`), and browser-edited case information until option 6 writes it to `case_info.json` | `/var/lib/theramin-cases/state/<case name>/` | No. Copy this state separately or include it in a case export. |
| Case registry entry: path, name, and first use | `/var/lib/theramin/cases.tsv` | Yes. An operation that uses the folder registers it. |
| Analyst flags, hidden rows, and client report drafts | Browser local storage, keyed by case name | No. **My flags → Export flags** saves these items to a file. |

---

# Administration

## 2. Planning a server

Use Ubuntu on x86_64 hardware or a virtual machine. Installation requires internet access. The server does not need a desktop environment; analysts access it from their own browsers.

### Memory and CPU

| Workload | RAM | CPUs |
|---|---|---|
| One or two typical hosts per case, with up to a few million records each | 8 GB | 2–4 |
| Multi-host cases or a domain controller with full event logs containing 10 million or more records | 16 GB or more | 4 or more |

ClickHouse and DuckDB share system memory. The default sizing targets approximately 6 GB for ClickHouse, with DuckDB using much of the remaining allocation. Post-processing uses up to four normalization workers. Review the generated limits under [Settings](#4-settings).

### Disk capacity

The following estimates apply per host unless noted otherwise:

| Data | Approximate space required |
|---|---|
| Parser output and `Normalized/` | Tens to hundreds of MB after compression; typical compression ratios are 20–40×. |
| Host DuckDB database | 0.6 GB per million records. |
| `Artifact/` ZIP files: source files, `$MFT`, event logs, and registry hives | 100–200 MB for a workstation; more for a server. |
| ClickHouse records | 100–150 MB per million records, plus space to rewrite a part when replacing a host, up to approximately 1.5 GB. |
| ClickHouse load staging | `/tmp` must accommodate a Parquet export of the largest host. |
| DuckDB rebuild staging | A host's new DuckDB file is built beside the old file during re-processing. |
| ZIP image extraction | Space for the extracted image plus 1 GB. |

> [!TIP]
> Place `TH_CASES_ROOT` on a large local volume. Monitor free space in `/var/lib/clickhouse` and `/tmp` as well as the cases volume; filling the root filesystem can interrupt processing.

### Evidence storage and network access

Images can be read from a mounted evidence share, such as `/mnt/evidence`. Theramin reads the source images without writing to them. Set `TH_SOURCE_ROOT` to the evidence directory so source prompts start there.

The case server uses HTTPS on port 8780 with username and password authentication. To restrict it to the server itself, bind to `127.0.0.1` and use SSH tunnels. See [Security](#10-security).

## 3. Installing

Replace `<owner>` with the repository owner:

```bash
git clone https://github.com/<owner>/theramin.git
cd theramin
sudo ./install-forensic-tools.sh
```

Run the installer from a repository checkout. It installs:

- The `theramin` command in `/usr/local/bin`, stamped with the installed commit. Check it with `theramin --version`.
- The `th_*.py` commands in `/opt/venv`, with dependencies pinned by `constraints.txt`.
- ClickHouse 26.8 LTS, held at that version and listening locally by default.
- The `theramin-cases` service, initially **not started**.
- evtx_dump, Hayabusa and its rules, secretsdump, BitsParser, yarp in `/opt/yarp_venv`, and MemProcFS. Option 4 runs MemProcFS on a memory image as a background job, or imports forensic JSON from a MemProcFS run elsewhere.

A first installation creates `/etc/theramin.conf` with resource settings sized for the machine.

> [!IMPORTANT]
> Review the installer's final configuration summary, including resource limits and the case server's access addresses.

### Post-installation checklist

1. Run `sudo theramin`, select **5 → e**, and configure `TH_CASES_ROOT`, `TH_SOURCE_ROOT`, and the bind address.
2. Create an account for each analyst with `sudo theramin users add NAME` or **5 → u**. Select **5 → 1** to start the case server, enable startup at boot, and display its addresses. The menu's first-run startup behavior is described in [The case server](#5-the-case-server).
3. If `ufw` is active and the server is not bound to `127.0.0.1`, allow access with `sudo ufw allow 8780/tcp`.
4. Optionally configure an LLM for Ask AI. See [Working a case in the browser](#15-working-a-case-in-the-browser).
5. Run `sudo theramin doctor` or menu **d** to check tools, settings, and services and view suggested fixes.

## 4. Settings

Configuration is stored in `/etc/theramin.conf`. Select **5 → e** to open it in `$EDITOR` and apply changes. Theramin restarts the case server if it is running, and restarts ClickHouse if its memory allocation changes.

| Setting | Default | Purpose |
|---|---|---|
| `TH_CASES_ROOT` | `/cases` | Parent directory for new cases. This must be a container of cases, not a case folder itself. |
| `TH_CASES_PORT` | `8780` | Case server port. |
| `TH_CASES_BIND` | `0.0.0.0` | `0.0.0.0` listens on all interfaces; `127.0.0.1` restricts access to the local machine for SSH tunneling. |
| `TH_SOURCE_ROOT` | Empty | Starting directory for source prompts in options 2–4. Tab completion starts here. |
| `TH_EXTRACT_DIR` | Empty | Directory for extracting archived images before mounting. With no value, Theramin uses local `/var/tmp/theramin`, falling back to the cases folder for an image that will not fit. |
| `TH_WORK_DIR` | Empty | Local working directory for processing hosts whose case is on a network share. Completed host data is copied into the case. With no value, processing writes directly to the case. |
| `TH_WORKERS` | Installer-sized | Normalization process count: one per CPU, up to four. |
| `TH_CLICKHOUSE_RAM_RATIO` | Installer-sized | ClickHouse's share of RAM, from 0.1 to 0.9. Automatic sizing targets approximately 6 GB, with a ratio between 0.3 and 0.5. |
| `TH_DUCKDB_MEMORY` | Installer-sized | DuckDB memory limit, specified as a size such as `6GB` or `512MB`, or a percentage such as `40%`. |

> [!NOTE]
> Ratio and percentage-based memory limits follow changes to a VM's RAM; fixed-size limits remain fixed. `TH_WORKERS` is a count. After changing the VM's CPU count, run menu **c** or `sudo theramin configure`. Empty resource values use automatic sizing. Each `th_postprocess.py` run prints its effective resources, for example `resources: 4 CPUs, 7.7 GB RAM, ...`.

### Cases on a network share

Direct processing on a share produces many small writes and flushes from parser output and DuckDB builds. Set `TH_WORK_DIR` to a local directory with a few GB free per host to reduce this overhead.

Theramin processes and post-processes each host locally, copies the completed host into its case, then builds the case summary in the case folder. See [TH_WORK_DIR](REFERENCE.md#cases-and-sources).

### Reconfiguring a prepared VM

Menu **c**, **Configure this machine**, or `sudo theramin configure`, recalculates resource settings and configures source, case, and extraction directories without reinstalling or requiring internet access.

The command displays:

- Detected CPU and memory resources.
- Suggested settings and the reasons for them.
- Mounted disks and shared folders, including free space.

After confirmation, it writes `/etc/theramin.conf`, preserves a `.bak` copy, and restarts ClickHouse and the case server where needed. The menu displays a red warning if the current hardware differs from the hardware used for sizing.

Use `sudo theramin configure --yes` to apply sizing without prompts, for example at a VM's first start. See [Configuring this machine](REFERENCE.md#configuring-this-machine-theramin-configure).

## 5. The case server

The `theramin-cases` service discovers:

- Folders under `TH_CASES_ROOT` that contain a DuckDB file.
- Case folders registered through Theramin operations elsewhere on the machine.

The root page, `/`, lists cases and provides cross-case search. Each case is available at `/cases/<name>/`.

### Service controls

Use menu option **5**. When the service is running, its addresses appear above the status.

| Choice | Action |
|---|---|
| **1** | Start the server and enable startup at boot. Display access addresses and any unreadable cases. |
| **2** | Stop the server and disable startup at boot. |
| **3** | Restart the server. |
| **u** | Add users, change passwords, remove users, or list accounts; also available through `sudo theramin users`. |
| **a** | Set, check, or remove the shared AI model used by Ask AI. See [Configuring an optional AI model](#configuring-an-optional-ai-model). |
| **p** | Add a processor: another machine that processes into the same cases. See [Several machines](#26-several-machines). |
| **e** | Edit `/etc/theramin.conf`. |

Option 5 also lists registered cases, including host counts, ClickHouse row counts, creation time, folder paths, and previously deleted cases. Use option 8 to delete or purge cases or inspect unreadable folders. See [Removing a case and cleaning up](#24-removing-a-case-and-cleaning-up).

The installer leaves a new case server stopped. The first `sudo theramin` menu run starts it and enables startup at boot. Once stopped with **5 → 2**, it remains stopped until **5 → 1** starts it again. Reinstallation restarts the service only if it was running.

### Authentication and HTTPS

[Caddy](https://caddyserver.com), installed from Ubuntu's package, sits in front of the case server. It accepts HTTPS connections on port 8780 and authenticates browsers with a username and password.

The application listens only on `127.0.0.1:8781`. It requires a secret token that Caddy adds to authenticated requests.

#### User accounts

Use the following commands, or **5 → u**:

```bash
sudo theramin users add NAME
sudo theramin users password NAME
sudo theramin users remove NAME
sudo theramin users list
```

Adding a user prompts for the password twice. Passwords must contain at least 10 characters and are stored as bcrypt hashes in `/etc/caddy/theramin-users`. Changes apply immediately. If no accounts exist, the page displays instructions for creating one.

The authenticated username is recorded with Ask log entries, case LLM permissions, leads runs, and flags created on served summaries (**Flagged by**). Request logs include the username and browser address before each request; inspect them with `journalctl -u theramin-cases`.

> [!WARNING]
> An authenticated user can access every case on the server and use its LLM. Create separate accounts for analysts and remove accounts when access is no longer required.

#### Certificate trust

Caddy creates its own certificate authority at first start. Certificates cover the machine's names and addresses, `localhost`, and additional comma-separated DNS names configured in `TH_CASES_NAMES`.

Browsers warn until this authority is trusted. To configure lasting trust, import the following file into the browser's or operating system's certificate authority store:

```text
/var/lib/caddy/.local/share/caddy/pki/authorities/local/root.crt
```

The Caddy site configuration is regenerated at each case server start to include new addresses. Run `sudo theramin caddy` to regenerate it manually. Requests using `http://` on the port are redirected to `https://` at the same address.

#### Legacy token login

To use the older plain-HTTP login-link mode, set `TH_CASES_LOGIN=token` in `/etc/theramin.conf` and run a full installation. A `--code-only` update retains an existing legacy login link until the next full installation.

### Case-folder permissions

The service runs as `theramin-cases` with read-only access to case folders. Unreadable cases are not listed. Common causes include a share mounted for one user or a case stored in a private home directory.

Possible fixes include:

- Grant read and directory-traversal permissions with `chmod -R o+rX <case>`, and `o+x` on parent directories. This grants access to other local users as well; use it only where that access is appropriate.
- Mount the share for all required users. FUSE mounts such as VMware's `vmhgfs-fuse` use `allow_other`; CIFS mounts use `file_mode` and `dir_mode`.
- Store cases under `TH_CASES_ROOT` with permissions that allow the service to read them.

### Writable state and logs

The case server writes application state only under `/var/lib/theramin-cases`, not into case folders. This directory contains:

- The shared secret token used between Caddy and the application.
- LLM configuration and keys: `llm.toml` and `llm_keys.env`.
- Shared keyword lists in `keywords/`.
- Per-case state in `state/<case>/`.

Inspect the application and proxy logs with:

```bash
journalctl -u theramin-cases
journalctl -u caddy
```

The Caddy log includes authentication and certificate-related events.

## 6. ClickHouse

By default, ClickHouse runs as `clickhouse-server` on `127.0.0.1:8123`, without a password, and stores data in `/var/lib/clickhouse`. Multi-machine deployments require the separate configuration described in [Several machines](#26-several-machines).

All cases use the `theramin.records` table. Records are associated with a case by its folder **name**, and with a host by its **host folder name**.

| Task | Command or menu option |
|---|---|
| Check availability | `th_clickhouse.py check` or `systemctl status clickhouse-server` |
| List indexed cases | `th_clickhouse.py cases --where /cases` |
| Reload a host, replacing its indexed rows | `th_clickhouse.py load /cases/CASE/HOST/HOST.duckdb` |
| Reload a case | Option 6 on the case |
| Remove a case's search rows | `th_clickhouse.py remove CASE` |
| Remove one host's search rows | `th_clickhouse.py remove CASE --folders HOST` |

If ClickHouse is unavailable during interactive processing, Theramin offers two choices: start it and press Enter, or continue with DuckDB only and use option 6 later.

Before loading, post-processing checks available space. If capacity is insufficient, it reports a message such as `ClickHouse has N GB free ..., this load needs about M` and stops the load. Free space and run option 6 again; work already completed is reused.

> [!TIP]
> ClickHouse search rows can be rebuilt from the host DuckDB files. Backing up those case files is sufficient to preserve the data needed to rebuild the search index.

## 7. Updating Theramin

```bash
cd theramin                             # your checkout
git pull
sudo ./install-forensic-tools.sh
theramin --version                      # the commit now installed
sudo theramin doctor                    # anything the update left missing or broken
```

Existing cases remain usable after an update; immediate post-processing is not required. The effect of an update depends on the component changed:

| Component | When the change takes effect |
|---|---|
| Search, case server pages, and Ask AI | Immediately after the update. |
| Generated summary, `case_summary.html` | At the next case post-processing run, such as adding a host or running option 6. If summary code changed, the first run rebuilds every host's summary section once; subsequent runs generally build only new host sections. Large hosts can take several minutes each. |
| Normalization | At the next case post-processing run after a normalizer change. The CHANGELOG identifies these changes. Every affected host is re-normalized, which can take several minutes per host. See section 19. |
| New or changed parser | Only when the source host is processed again. Use option 2 with a full parser run and replace the existing host folder. Post-processing alone does not run parsers. See section 18. |
| Multi-machine deployments | Install the same version on all machines before any machine post-processes a case. Mixed versions can repeatedly invalidate each other's generated summary sections. See section 26. |

### Code-only updates

If an update changes only Theramin code and adds no dependency, tool, or setting, use:

```bash
sudo ./install-forensic-tools.sh --code-only
```

This installs theramin-core without changing its dependencies, updates the yarp scripts and `/usr/local/bin/theramin`, and restarts the case server. It works offline and typically takes seconds.

The installer reports when a new dependency requires a full installation. Run the installer without `--code-only` in that situation, or whenever you are unsure whether a code-only update is sufficient.

> [!TIP]
> Review `git log --stat` for changes to `normalize.py` between the installed and target commits to identify updates that may trigger re-normalization at the next option 6 run.

## 8. Backups

| Data to back up | Purpose |
|---|---|
| Case folders | Evidence-derived data, organized as self-contained host folders. |
| `/var/lib/theramin-cases/state/` | Per-case IOC lists, Ask logs, LLM permissions, leads runs, saved reports, and other application state that cannot be rebuilt from evidence-derived records. |
| `/var/lib/theramin-cases/keywords/` | Saved keyword lists shared across cases. |
| `/var/lib/theramin-cases/llm.toml` and `/var/lib/theramin-cases/llm_keys.env` | Shared LLM configuration and API keys, configured through **5 → a**. Files use mode `0600`; treat them as secrets. |
| `/etc/theramin.conf` | Server configuration. |
| `/var/lib/theramin/cases.tsv` | Registry of case locations, including folders outside `TH_CASES_ROOT`. |
| `/var/lib/theramin/archives.tsv` | Archive locations and reserved case names. Keep an independent bundle inventory as described in section 23. |

To export a case and its server state as a single checked bundle, use `sudo theramin case export CASE --to DIR`. See sections 22 and 23.

Browser-local flags, hidden rows, and report drafts require a separate **My flags → Export flags** export. They are not preserved by copying server directories.

ClickHouse can be reloaded from DuckDB. `/opt/venv` and installed tools can be recreated by the installer.

> [!IMPORTANT]
> Preserve timestamps when copying case folders. Use `rsync -a`, `cp -a`, or `tar`; file times participate in freshness checks. See [When records are re-normalized](#19-when-records-are-re-normalized).

## 9. Reinstalling and wiping

The following options belong to `install-forensic-tools.sh`:

| Option | Removes | Result |
|---|---|---|
| `--reinstall` | Installer-managed components and leftovers from older installations. | Reinstalls Theramin and restores the case server's prior running state. |
| `--wipe` | The same components, plus the Theramin ClickHouse database and `/var/lib/theramin-cases`. | Removes the installation without reinstalling. |
| `--wipe-all` | Everything removed by `--wipe`, plus `/etc/theramin.conf`. | Removes the installation and configuration without reinstalling. |

All three refuse to run while Theramin or post-processing is active, list affected paths and their sizes, and require a typed confirmation.

> [!WARNING]
> Wipe operations remove case server state, including data that cannot be regenerated from host records. Back it up before proceeding.

> [!NOTE]
> Case folders, the case registry, and apt packages are not removed by these options. After a wipe, run the installer without an option to restore Theramin, then use option 6 on each case to reload ClickHouse.

## 10. Security

### Access boundaries

An authenticated account can read every case on the server, use the shared LLM, and select an Ollama instance on the analyst's computer for their own questions. Only root can change the shared LLM configuration. Create one account per analyst with `sudo theramin users add NAME`, and remove it when access is no longer required.

HTTPS uses Caddy's local certificate authority. Browsers display a warning until that authority is trusted; see section 5. On an untrusted network, set `TH_CASES_BIND=127.0.0.1` and connect through SSH:

```bash
ssh -L 8780:127.0.0.1:8780 user@theramin-host
```

Then open `https://127.0.0.1:8780/`.

The backend port, `127.0.0.1:8781`, requires Caddy's secret token. The token is stored in `/var/lib/theramin-cases/token` and `/etc/caddy/Caddyfile`, with access restricted to root, Caddy, and the service. Connecting directly to the backend does not bypass authentication without that token.

### ClickHouse exposure

The default local ClickHouse instance has no password. Do not expose ports 8123 or 9000 in a single-machine deployment. When processors are added, ClickHouse accepts password-authenticated connections from their network only (section 26); keep inter-machine traffic on a trusted network or VPN.

### Credentials and evidence files

Sensitive files—including SAM, SECURITY, NTDS.dit, DPAPI keys, browser login stores, `.ssh` private keys, and secretsdump output—are packaged separately in `credentials_<HOST>.zip` and `registry_credentials_<HOST>.zip`.

The case server lists these archives but does not open, search, or serve them.

Images are mounted with `ro`. ZIP sources are mounted with `fuse-zip -r` where supported, or extracted into a temporary working directory that is removed afterward. Analysis after parsing operates on derived records rather than the original evidence files.

### Case data and LLMs

Profiles that send data off the processing machine, such as Claude or a remote server not marked private, require per-case permission on the Ask page before they can answer questions. Review this setting against the case's data-handling requirements.

## 11. Logs and troubleshooting

Start with `sudo theramin doctor` or menu **d**. It checks installed tools, settings, ClickHouse availability and disk space, case server status, and leftovers from earlier runs. It reports issues without making changes.

| Symptom | Check or action |
|---|---|
| `ClickHouse is not reachable` | `systemctl status clickhouse-server` and `journalctl -u clickhouse-server`. |
| Case missing from cross-case search | Run option 6 on the case; it may have been processed while ClickHouse was unavailable. |
| Case missing from the case server | Use **8 → 4** to check permissions. The case must contain at least one processed host. |
| Case server does not open | Check `systemctl status theramin-cases`, `journalctl -u theramin-cases -n 30`, the firewall, and `TH_CASES_BIND`. |
| `Log in first` | Appears only with the legacy token login (`TH_CASES_LOGIN=token`). Reopen the access link shown at the top of option 5. |
| Post-processing reported an error | Inspect `<case>/postprocess_summary.json` and `<case>/<HOST>/Normalized/postprocess_summary.json` for status, stage, and error details. |
| Option 3 skipped a source | Review the final skipped-source list. Use `theramin detect PATH` to inspect the source. |
| Menu reports remaining data for deleted cases | Use option 8 to inspect and clean up. |
| Ask has no LLM | Configure the shared model through **5 → a** and use **Check** to diagnose it, or select Ollama on the analyst's computer from the Ask page. |

### Per-host run logs

| File | Contents |
|---|---|
| `run_report.txt` | Final processing report: successful steps, notes and failures, slowest steps, and loaded data. |
| `theramin-run.log` | Output from each step, grouped under `==== [n/N] step` headers. |
| `Triage-Timestamp-<HOST>.txt` | Source, start and finish times, and per-parser timings used by the summary's **Processing time** page. |

Use `--verbose` to print step output to the console as well. For menu runs:

```bash
sudo THERAMIN_VERBOSE=1 theramin
```

---

# Using Theramin

## 12. A first case, start to finish

1. **Create the case:** run `sudo theramin` and choose option **1**. Enter a folder (press Enter for one under `TH_CASES_ROOT`), a case name, and a summary of the incident and scope. These details appear at the top of the case summary's Overview. On the case server, **Edit case information** updates them.
2. **Add a system:** choose option **2**. Enter the source—an image file, mounted image, collection folder or zip—and accept the case folder. The menu runs every parser. Theramin mounts the source as needed, parses it, post-processes the results, loads ClickHouse and writes the case summary. Allow a few minutes for a workstation collection; full images and domain controllers can take longer.
3. **Add the remaining systems:** use option **2** for each system, or option **3** for a folder of images and collections.
4. **Open the case:** the first time, run `sudo theramin users add NAME`, then choose option **5** → `1`. After that, the server remains running. Open `https://<this machine>:8780/`, log in and select the case.
5. **Add the case's IOCs:** open Keyword lists, type or upload the indicators, then choose **Save as this case's IOC list**. Run option **6** on the case to include the hits on the summary's Keyword & IOC hits and Alerts pages.
6. **Report:** start from **Start here** and flag relevant rows as you review them, with a note on each. Select **Create Report** at the top right, write the executive summary and conclusions, choose the findings, then use **Print / Save as PDF**.

## 13. Adding evidence

### Supported sources

Theramin identifies sources from their bytes, not their file names.

| Source | How it is read |
|---|---|
| A folder with `Windows\System32\config`, such as an extracted KAPE/CyLR collection or a mounted volume | Read in place. |
| E01/Ex01, AFF, VHD/VHDX, VMDK (including snapshot chains), VDI, QCOW2, raw/dd/split `.001`, `/dev/sdX` | Mounted read-only. Each NTFS volume is mounted under its Windows drive letter. For a Linux image, the filesystem tree is mounted read-only using its `/etc/fstab`, including LVM, collected with UAC, then processed through the Linux steps. See *Linux disk images* in the reference. |
| A Linux system's folder, such as an image mounted by hand | Collected with UAC in place, then processed through the Linux steps. |
| A zip of a collection (CyLR, KAPE) | Mounted with `fuse-zip -r`. KAPE Deflate64 zips, and all zips when fuse-zip is not installed (Ubuntu 26.04), are extracted with 7z. |
| A zip of a disk image | Extracted to a hidden scratch folder, mounted and processed; the scratch contents are then deleted. |
| A 7z archive of a collection or disk image (`.7z`, or `.7z.001` for a split archive) | Listed with 7z using its index only, then extracted to the same scratch folder used for a Deflate64 zip, processed and deleted. A 7z archive needs enough space for its extracted contents. |
| A UAC collection of a Linux system: `uac-<host>-linux-<time>.tar.gz`, its zip or the extracted folder | Archives are extracted to the same scratch folder, then processed through the Linux steps. See *Linux systems: UAC collections* in the reference. |

Theramin lists, with a reason, sources it does not read: password-protected zips and 7z archives, zips containing only zips, L01 files, and later image segments and extents. Later segments and extents are read through the first one.

To inspect what a path contains without processing it, run `theramin detect PATH`.

### Menu options

- **2:** add one system: a Windows image or collection, a Linux image, or a Linux UAC collection. UAC collections are named from `uac.log`. If the folder contains several sources, the run stops and asks you to use option **3**.
- **3:** process every source under a folder, up to four levels deep. The run ends with a list of anything not processed.
- **4 (Add other evidence to a host):** add evidence that is not a disk image or collection to a host folder. Use the host's existing name to place it alongside that system's disk records, in the same search and timeline. Select the evidence type first, as described below.

#### Option 4: other evidence

| Selection | Input and procedure | Results and follow-up |
|---|---|---|
| **1, IIS and HTTP.sys logs** | Provide a folder of log files, a From/To date range in UTC, and choose whether to keep every request or only those that stand out. Files are identified by IIS's or HTTP.sys's `#Software:` header on the first line, regardless of file name. | Output: `<HOST>/Web_Logs/iis_logs_<HOST>.jsonl`. |
| **2, a memory image** | Starts a **memory job**. MemProcFS scans the image in the background at lower priority, leaving the menu available for disk-image processing. | After scanning, the job imports results into `<HOST>/Memory/` and post-processes the host. Follow progress with option **4** → `j` or `theramin memory status`. Pages are written to `<case>/CaseMemory.html`; MemProcFS's own output is retained in `<HOST>/Artifact/MemProcFS-json.zip`. A 9 GB Windows 10 dump took about a minute on 4 CPUs in the reported run; timings depend on the input and system. |
| **3, MemProcFS forensic JSON you already have** | Provide the `forensic/json` folder from a MemProcFS run elsewhere, containing `general.json`, `timeline.json` and optionally `registry.json`. | The host name is pre-filled with the computer name found by MemProcFS. |
| **4, THOR / THOR Lite scan results** | Provide the `--jsonfile` written by THOR with `--jsonv2`. | A scan of a folder of collections is split into one host per collection. See *THOR scan results* in the reference. |
| **5, firewall, VPN, proxy and syslog logs** | Provide a folder of logs in plain, `.gz`, `.bz2` or `.xz` format. Parsing uses log structure and fields rather than separate vendor parsers. Theramin first reports what each log type contains: fields, largest transfers, denies and the questions it can answer. It also provides an editable profile per source. At "Host:", press Enter for the case's **Network** host (devices that were not imaged), or enter a case host for that system's own logs. Supply the time zone and year for timestamps that omit them, then the dates. | Records are loaded and post-processed. See *Network and device logs* in the reference. |
| **j, memory jobs** | View each job's state: scanning N%, importing, post-processing, done, or failed with a reason. | Stop a job or remove finished jobs' folders. |

### Prompts during a run

- **BitLocker:** enter the recovery key or `p:<password>`. Press Enter to skip the volume.
- **Two Windows installs on one disk:** option **2** asks which installation to use; option **3** takes the first.
- **An existing host folder:** Theramin asks before replacing it.
- **Host name:** the host folder is named from the computer name in the SYSTEM hive.

### Choosing parsers

The menu runs all parsers, which is the recommended approach for a new host. To run a subset, use the command-line `--parsers` option with a comma-separated list of these names:

```text
mft, usnjrnl, registry, regmerge, regdeleted, lnks, evtx, amcache, prefetch, shimcache, shellbags, ntlm_hash,
recbin, srum, browser, winindex, services, current.mdb, bits, winactivities, eventtranscript, pca, bam,
objects_data, pshistory, ssh, setupapi, hostsfile, rdpcache, appx, artifacts, symbols, defender
```

> [!WARNING]
> `--parsers` does not add results to an already processed host. An existing host folder stops the run. `--overwrite` replaces the entire folder before processing, leaving only the selected parsers' output. To update a processed host after a software update, process it again in full.

### Linux systems: UAC does the collecting

Theramin reads Linux systems through [UAC](https://github.com/tclahr/uac) (Unix-like Artifacts Collector). The installer places a pinned release in `/opt/uac` and checks its checksum. Every Linux source becomes a UAC collection, which is then read by the same Linux processing steps.

#### Live collection

On a running system, run UAC as root with `./uac -p ir_triage /destination`. Give Theramin the resulting `uac-<host>-linux-<time>.tar.gz`, its zip or the extracted folder. Use option **2** for one collection or option **3** for several.

Only a collection from a running system contains `live_response/`. Its processes, including programs, hashes and start times, and its network sockets appear on the Linux page *Processes & network (live)*.

#### Offline collection

For a disk image (E01, VMDK, raw and other supported formats), option **2** or **3** mounts the filesystems read-only using the system's own `/etc/fstab`. LVM volumes are mapped read-only, with no journal replay. Theramin asks for the case folder, runs UAC's offline profile on the mounted tree (`uac -p offline`), then reads the collection. One line shows progress. The images tested so far took 2 to 6 minutes for this collection step; this is not a timing guarantee.

An offline disk has no running processes, so *Processes & network (live)* remains empty. The other Linux pages use the artifacts available in the offline collection. For a Linux system's folder that you mounted yourself, processing starts at the same UAC collection step.

#### Linux pages

The host is named from the system's `etc/hostname`, or the host name in `uac.log`. The case summary provides these Linux pages:

- **System & accounts**
- **Logins & SSH**
- **Processes & network (live)**
- **Packages, storage & containers**
- **Persistence**
- **Shell history**
- **Audit log (auditd)**
- **Files worth a look**
- **GTFOBins:** SUID programs, sudo rules and command lines recognised by the GTFOBins catalogue.
- **Sigma rules:** SigmaHQ's Linux detection rules applied to the host's commands, audit records, logs and files.
- **Covering tracks:** history sent nowhere, logons removed from wtmp, and logs emptied, set back or silent.

The systemd journal covers areas that text logs may not, including systems without rsyslog and the first boot. See *Linux systems: UAC collections* and *Linux disk images* in the reference for details.

## 14. The command line

The command-line equivalents of options **2** and **3** run unattended for scripts and repeat processing. They do not prompt; a missing required answer is an error.

Square brackets in the examples below indicate optional arguments; do not type the brackets.

```bash
sudo theramin process --source /mnt/images/host1.E01 --case /cases/ACME-2026-014
sudo theramin process --source /mnt/images/host1.E01 --case /cases/ACME-2026-014 --overwrite   # again, replacing it
sudo theramin process --source /mnt/images/host1.E01 --case /cases/ACME-2026-TEST --parsers evtx,prefetch
sudo theramin collections --source /mnt/kape/ACME --case /cases/ACME-2026-014
theramin detect /mnt/kape/ACME
sudo th_postprocess.py /cases/ACME-2026-014 [--hosts HOST ...] [--clickhouse]     # option 6
```

### Processing options

| Option | Purpose |
|---|---|
| `--parsers LIST` | Run only the listed parsers; names are checked. |
| `--host NAME` | Set the host folder name (`process` only). |
| `--overwrite` | Replace an existing host folder (`process` only). This removes the entire existing folder before processing. |
| `--no-clickhouse` | Do not load ClickHouse. Option **6** can load it later. |
| `--bitlocker-key KEY` | Supply a BitLocker recovery key or `p:<password>`. |
| `--partition N` | Select the Windows installation when there are two. |
| `--ignore-other-runs` | Run even if another Theramin instance is running. Memory jobs never count as another run. |
| `--evtx-archives` | Also parse archived event logs (`Archive-*.evtx`). These are excluded by default; the summary lists them with the command to add them. |
| `--again` | For `collections` only: process sources already in the case again. By default, they are skipped, so the same folder can be submitted after a stop or when new images have been added. |

### Memory images

```bash
sudo theramin memory start --image /mnt/evidence/WKS-01.raw --case /cases/ACME-2026-014 --host WKS-01 [--registry]
theramin memory status
sudo theramin memory stop WKS-01-20261109-171103
sudo theramin memory clean
```

### Exit codes

| Code | Meaning |
|---|---|
| **0** | Completed. |
| **1** | Stopped before or during processing: for example, a bad option, an existing host folder, ClickHouse being down or another run. |
| **2** | Parsing completed, but post-processing reported a problem. |
| **3** | `collections` skipped a source. The run ends with a list. |
| **4** | A parser step failed; the other steps ran. Codes **2** and **3** take precedence over **4**. |

## 15. Working a case in the browser

Each case at `/cases/<name>/` provides the following pages.

### Case review and queries

| Page | Purpose | Needs ClickHouse |
|---|---|---|
| **Case summary** (`/`) | Opens on the Overview, with **Ranked first** (top activity clusters and leads) and **Start here** (flagged items, most serious first, linked to their pages). The menu follows an examination, as described below. | no |
| **Record search** | Search every record using words, `"exact"` phrases and `-exclude`, with counts for filtering, a histogram, ±5 min links and CSV output. | yes |
| **Keyword lists** | Search many terms in one pass using stock lists, saved lists or the case's IOC list; counts are shown per host and type. | yes |
| **Saved queries** | Run tested SQL reports, including failed logons, explicit credentials, process counts, event counts and IP addresses. Supports **Run for all time** and CSV output. | no |
| **Ask** | An LLM answers questions through read-only queries of the DuckDB files and cites records. Check the cited records. Its **Leads** panel runs the leads, with model explanations of each lead and activity cluster. | no |
| **Playbook** (in the header, once a leads run has been made) | Shows the leads table in descending score order, with an account of each lead and activity cluster and its cited records. | no |
| **Reference** | Offline copy of the dfir-scripts Windows forensic reference. | no |

The Case summary menu starts with **Triage**: Activity clusters, Leads, Alerts, Notable events, Keyword & IOC hits and My flags. **Across the case** contains Case timeline, Lateral movement, RDP map and IP addresses. The menu then covers each host's system profile, access and logons, execution, persistence, files and user activity, and deleted and recovered items. Linux and Network logs pages appear where those hosts are present.

On a summary row, `{}` opens the underlying records; the clock and file buttons provide pivots. The Case card's **Edit case information** changes the case details.

### File system pages

These pages appear under **File system** and do not need ClickHouse.

| Page | Purpose |
|---|---|
| **Browse filesystem** | Browse each host's folders and files from its `$MFT`, including deleted entries. Open folders in place as a tree (▸), list everything below a folder, filter by name, or sort by size or a timestamp. Opening a file shows its `$MFT` entries and USN history; `{}` opens the full record, and a timestamp opens events around that time. |
| **Evidence files** | Find files copied from disk in each host's `Artifact/` zips (`files_<HOST>.zip`, `registry_<HOST>.zip`), then view or download them. |
| **Case files** | Browse and search parser output, including JSONL, CSV and the timeline. |

### IOC lists and summary filters

**The case's IOC list** is one list per case, stored in the case server's state rather than the case folder. It appears first on Keyword lists. After changing it, run option **6** to update the summary's Keyword & IOC hits and Alerts pages.

The **Time window** in the summary header narrows every table to a UTC period, such as the hours or days of an incident. Rows with times outside the window are excluded, and each table reports how many. **Clear** restores them.

**Lock search**, beside the time window, applies a text filter across summary pages. Enter words in the case search box and lock them. Every page opened from the menu filters its tables by those words until you choose **Unlock**.

### How searching works

Theramin provides several search interfaces with different syntax. Searches are case-insensitive, and words match within values: `admin` finds `Administrator`.

| Where | Search scope |
|---|---|
| Summary: **Search the whole case** box and **Lock search** | Rows shown on the summary pages, across every host. |
| Summary: a table's **Filter…** box | That table's rows. |
| **Record search** (case server) | Every case record in ClickHouse. |
| **Case files** search (case server) | Parser output files, line by line. |
| **Keyword lists** | Every record, with one term per line and a separate count for each term. |
| **Saved queries** | DuckDB files, through SQL. |

| Search interface | Every word must match (AND) | `"exact phrase"` | `-word` excludes (NOT) | OR, brackets |
|---|---|---|---|---|
| Summary search, **Lock search** and table filters | yes | yes | yes | yes |
| **Record search** | yes | yes | yes | yes |
| **Case files** search | yes | yes | yes | yes |
| **Keyword lists** | Each line is one term, spaces included. | The whole line is the phrase. | no | Lines together act as OR. |
| **Saved queries** | As defined by the SQL. | As defined by the SQL. | As defined by the SQL. | yes, in SQL |

#### Combining filters

In the summary, the case search box, **Lock search** and each table's filter interpret text in the same way as Record search. Combine them with **Time window**, a table's checkboxes or its own filter to narrow the results. A row must pass every active filter.

In Record search, `psexec -PSEXESVC "\\admin$"` finds records containing `psexec` and the text `\\admin$`, but not `PSEXESVC`. Select a count beside the results—host, artifact type, user, alert level and so on—to include only those rows, or select `⊖` to exclude them. These filters and the search text must all match.

#### OR, grouping and exclusions

Except in keyword lists, uppercase `OR` or `|` matches either side. Brackets group terms, and `-` before a bracket excludes the whole group. Adjacent words must all match, and AND binds more closely than OR: `a b OR c` is `(a b) OR c`.

- `mimikatz OR procdump OR "sekurlsa"`: any of the three.
- `(psexec OR paexec) -svchost`: either tool, without svchost.
- `"\\admin$" -(backup OR veeam)`: admin share access that is not the backup software's.

A lowercase `or` is an ordinary search word. To search for a bracket or `|` itself, put it in quotes: `"Program Files (x86)"`.

#### Multiple terms and SQL

A keyword list counts every term in one pass. Each count opens that term's Record search.

For comparisons, counting or joins across artifacts, use a saved query. An `.sql` file in `~/.config/theramin/queries` appears on the Saved queries page with a form for its parameters.

#### Search limits

Summary searches cover what its pages show, not every record. Use Record search for all records. On the Credentials page, hashes and secret values are searched only while they are shown.

### Flags and hidden rows

Flags on summary rows are stored in your browser, per case name. They do not transfer to another browser or follow a renamed case.

To hide a row you have reviewed or ruled out, select the eye beside its flag. The table's count reports how many rows are hidden. **Show hidden** restores them in a dimmed state, with an eye on each row to unhide it. Hidden-row state is stored in the browser in the same way as flags. Hiding a flagged row does not remove its flag.

### Configuring an optional AI model

To configure **the case server's model**, run `sudo theramin`, choose option **5**, then **a**:

1. Select **Set or change**, then choose Ollama, LM Studio, vLLM or Claude.
2. Enter the server address—a name or IP address is enough—or the API key for Claude.
3. Choose a model from the returned list. It must support tool calls.
4. Select **Check** when the menu offers it.

No model is configured until you set one. **Remove** removes the configured model.

To use **your own computer instead**, open Ask page → **Who answers your questions**, choose **Ollama on my computer**, select a model from the list and choose **Save**. Your Ollama must accept connections from the case server; configure `OLLAMA_HOST=0.0.0.0:11434` and the firewall accordingly.

> [!NOTE]
> AI use is optional. If the case server's model sends data off the machine—Claude, or a server elsewhere that is not marked as yours—permission must be granted once for each case before it answers any questions.

## 16. Analyst playbook: working a case step by step

Complete the preparation stage, then work through four analysis passes in order. Flag every data point you review, whether it appears suspicious or not. The order helps avoid focusing only on the first alert; the flags let your lead check what you reviewed as well as what you concluded.

| Stage | Focus | Time |
|---|---|---|
| Before you start | Write down the question and scope. | 10 minutes |
| 1. Orient | Identify the systems, time coverage and what Theramin has already highlighted. | 20 minutes per case |
| 2. Alerts | Review rules and keyword-list results. | 30-60 minutes |
| 3. Walk the data points | Follow the same page order on every system. | 2-4 hours per system |
| 4. Pivot | Build a timeline around each lead. | As long as the leads last |

This playbook is for a case Theramin has already processed, viewed in the case summary served by the case server. Page names refer to the summary's menu. Times are UTC unless a page states otherwise.

### Before you start (10 minutes)

Before opening any data, write the case question in one sentence and put it where your lead can see it.

- [ ] **The question.** Use a specific question, such as "Did anyone get into the file server, and when?", rather than "look for bad stuff". Ask your lead if the question is unclear.
- [ ] **The incident window.** Record the earliest and latest suspected activity. Start with this window and widen it as needed.
- [ ] **Case information.** Check the Overview's case card for the name and summary. If it is empty, fill it in using **Edit case information** on the card (case server) or option **1**.
- [ ] **Scope.** Check which systems are in the case under Case files & tools → Case hosts, and record any requested systems that are missing.
- [ ] **Time zones.** Note each system's time zone from the System page. The summary uses UTC, while client material, log excerpts and screenshots often use local time. Record the offset.
- [ ] **Access.** Open the case through the case server's link, not as a file. Record dialogs, pivots, search and saved queries only work when the case is served.

> [!CAUTION]
> Do not change anything on the server or download evidence files to your own machine unless your lead authorises it.

### Pass 1: Orient (20 minutes per case)

Understand each system before judging its activity. For example, a PowerShell download may be expected on an administrator's jump box but require investigation on a receptionist's laptop.

1. **Overview, per system.** Note the Windows version, role (workstation, server or domain controller), domain, users, last boot and last shutdown. If event logs continue past the last shutdown, the System page reports it; record that discrepancy.
2. **Ranked first and Start here.** **Ranked first** shows the highest-scoring activity clusters and leads, which you will review in Pass 2. **Start here** lists items in three levels: *look first*, *worth a look* and *context*. Read both without acting on them yet. Copy every *look first* item into your notes as a lead for Pass 3.
3. **Processing time and the run report.** Check that every step ran. A failed step represents a missing data source, not evidence that nothing happened. Record it as a gap.
4. **Time range.** In Event log overview, note the oldest and newest event for each log. A Security log covering only the last two days limits conclusions about earlier logons.

By the end of Pass 1, you should be able to describe each system, who uses it, the time span covered by its data and what is missing.

### Pass 2: Alerts (30-60 minutes)

Treat alerts as questions, not findings. Rules from Hayabusa, Sigma and THOR match patterns that may also occur in administration, software updates and security-tool activity.

1. **Alerts → This case's IOCs.** Review hits on the client's or your lead's indicators first. Treat each hit as a lead.
2. **Alerts → Detections by rule.** Work from the most severe rules downward. For each rule:
   - Open the newest alerts and read the full records, not just the one-line summaries.
   - Decide whether the activity is explained (state the reason), suspicious (a lead), or unclear (a question for your lead).
   - Flag the rule's row and put the decision in the note.

   **Critical and high alerts** shows one row per distinct alert. Its count opens each occurrence, and each occurrence opens the full record. At the bottom, **Microsoft Defender detection log** shows Defender's own detections from its MPDetection logs, which may remain when its event log has been cleared.
3. **Leads, then Activity clusters.** **Leads** groups a system's alerts that are close in time and scores each lead from its records: alert level, public addresses, programs written to user folders and services run from those folders. The reasons are listed; read the highest-scoring leads first. **Activity clusters** links leads on different systems through lateral movement occurring during both leads, or through a shared account, address, service or program. A cluster identifies leads to review together. A score sets review priority; it is not a verdict. With an AI model configured, a leads run (menu **l**) explains each lead and activity cluster from its records, citing them.
4. **Keyword & IOC hits.** Review the stock lists: attacker tools, credential access, LOLBins, remote access, defence evasion, discovery, exfiltration and anti-recovery. A hit is only a word in a record. Open the samples and check the underlying activity.
5. **Notable events.** Explain log clearing, new services, new accounts and audit policy changes.

> [!TIP]
> If you cannot explain in one sentence why an alert is harmless, treat it as a lead.

### Pass 3: Walk the data points (2-4 hours per system)

Review the same six areas in the same order on every system, even if Pass 2 has already identified suspicious activity. The order follows a common intrusion sequence: access, execution, persistence, file activity, network activity and attempts to cover tracks.

Answer each area's question in a sentence in your notes, including when you find "nothing unusual". The examples below are context for review, not automatic findings.

#### Area 1: Accounts and access

**Pages:** Users & groups, Logons, Logon sessions, Domain controller authentication, Credentials, Remote Desktop, SSH (Access & logons); RDP connections (map), Lateral movement (Across the case); USB & storage devices.

**Question:** Who logged on, from where and how, and was anything new created?

| Usually normal | Worth a closer look |
|---|---|
| Interactive logons by known users during working hours; service accounts. | New local accounts; logon type 10 (RDP) or 3 from unknown addresses; explicit credentials (4648) used to many hosts; logons at unusual hours; a public address in the RDP map; a service or process running in another host's network logon (Lateral movement). |

#### Area 2: Program execution

**Pages:** Prefetch, Amcache files, BAM / DAM, Shimcache, PCA, PowerShell history, Programs in user-writable folders, Other execution evidence.

**Question:** What programs ran, when, by whom and from where?

| Usually normal | Worth a closer look |
|---|---|
| Programs in Program Files and Windows, run repeatedly over months. | Programs in Users, ProgramData, Temp or Downloads; programs run once or twice in the incident window; renamed tools; encoded PowerShell. |

#### Area 3: Persistence

**Pages:** Autostart, Services, Scheduled tasks, WMI, BITS jobs.

**Question:** What makes something start again after a reboot?

| Usually normal | Worth a closer look |
|---|---|
| Entries signed by known vendors and installed with the software. | Entries created in the incident window; paths to writable folders; scripts or unusual command lines; any WMI event subscription. |

#### Area 4: Files and user activity

**Pages:** Recent files & MRUs, LNK files, Jump lists, ShellBags, Recycle Bin, Browser history, SRUM, Volume shadow copies.

**Question:** What did the user or attacker open, browse, download or delete?

| Usually normal | Worth a closer look |
|---|---|
| Office documents and the user's own folders. | Archives (zip, 7z, rar) made in the incident window; browsing other users' folders or shares; ShellBag folders no longer on disk, potentially a staging folder that was zipped and deleted; large uploads in SRUM; deleted shadow copies. |

#### Area 5: Network

**Pages:** Network settings, IP addresses (event logs), Hosts file, Web server logs, Web server files.

**Question:** What did the system communicate with, and was its name resolution changed?

| Usually normal | Worth a closer look |
|---|---|
| The domain's own servers and update sites. | Public addresses with few events; a changed hosts file; new web files on a server. |

#### Area 6: Anti-forensics and configuration

**Pages:** Security settings, Audit policy, Deleted registry entries, Event log overview, Software.

**Question:** Did anyone try to hide, disable or remove things?

| Usually normal | Worth a closer look |
|---|---|
| Policy set by Group Policy. | Logs cleared (1102, 104); Defender disabled; audit policy lowered; deleted Run keys or services; tools installed and removed. |

If a system has memory results, review the Memory pages after area 6: Memory overview, FindEvil, Processes and Connections & DNS.

Flag suspicious rows where you find them and explain why in the note. Do not wait for Pass 4.

### Pass 4: Pivot on each lead

Work on one lead at a time. Ask what happened immediately before and after it, on the same system and on other systems. Each answer may explain the lead or produce new leads.

If the lead belongs to an activity cluster on the **Activity clusters** page, start with the other systems' leads in that cluster and the lateral movement linking them. **Case timeline** puts the activity in order: the first system involved, how activity moved between systems and what happened on each system in between.

1. **Pin the time.** Open the lead's record with `{}` and note its exact UTC time.
2. **Look around it.** Pivot to the time view (±5 minutes) on the same system. Read every record in that window, not just alerts.
3. **Follow the file.** For a path, open its $MFT and USN history. Check creation, renaming and deletion, and which other files appeared alongside it.
4. **Follow the name.** Search the user name, program name, IP address or hash in Record search across the case. A hit on another system becomes a lead on that system.
5. **Ask the saved queries.** logon_summary, explicit_credentials, process_creation, execution_evidence, network_connections, rdp_activity, scheduled_task_changes and services_installed answer common follow-up questions. On a domain controller, dc_failed_authentication and dc_tgt_by_account follow an account or address through domain authentication. Use **Run, all time** first, then narrow the results.
6. **Write it in the timeline.** Flag the record with a note stating *what happened, on which system, as which user*.
7. **Repeat** for new leads produced by the pivot, until the leads explain each other or there are no further leads to follow.

A lead is resolved only when it is explained. Stop pivoting on a lead when it is explained, or pause it as stalled when two consecutive pivots produce nothing new. Record which outcome applies. A stalled lead remains unresolved; it is not an explained lead. Also follow the escalation rules below, including the 30-minute limit without progress.

### Recording what you find

Record every observation as a flag with a note, and state your confidence in every note. Flags are stored in the browser. At the end of each day, use My flags → **Export flags** and send the file to your lead. In a summary served by the case server, each flag identifies its author under **Flagged by**.

A useful note answers four questions in one or two sentences:

- **What:** describe the action, not just the artifact. Use "7z.exe ran from C:\Users\Public" rather than "Prefetch entry".
- **When:** give the UTC time and say whether it is exact, as with an event, or a bound, as with a registry key's last write or a file's modified time.
- **Who and where:** identify the user, system and source address.
- **Confidence:** use one of the levels below.

| Level | Meaning | Example |
|---|---|---|
| Confirmed | Two independent sources agree. | Prefetch and a 4688 event show the same program at the same time. |
| Likely | One strong source. | A Prefetch run, with no event log for that time. |
| Possible | Indirect or partial evidence. | Shimcache lists the file; that alone does not prove it ran. |
| Explained | Checked and harmless, with the reason recorded. | "Defender update, signed, runs on every host". |

Record "explained" flags too. They show your lead what you covered and help the next analyst avoid repeating the same checks. **Create Report** at the top right builds the report from these flags, so write notes suitable for use as client-facing findings.

### When to stop and call your lead

> [!WARNING]
> Call your lead immediately, without finishing the pass, if you find any of the following:
>
> - Signs the attacker may still be active: activity in the last 24 hours, or a remote access tool still installed.
> - Credentials taken or used widely: NTDS.dit copies, LSASS dumps, or one account logging on to many systems.
> - Possible data leaving: large uploads in SRUM, archives made before an outbound connection, or cloud sync tools appearing.
> - Ransomware or wiping: mass renames, deleted shadow copies or ransom notes.
> - A system or user outside the agreed scope.

Also call when you are stuck: 30 minutes on one lead without progress is the limit. Bring the lead, the pivots you tried and the result of each.

### For the lead: helping an analyst through it

Give the analyst a narrow assignment and fixed checkpoints. Review their flags as well as their conclusions. Gaps can arise when an analyst stops after the first lead or lacks enough context to recognise normal activity, not only from difficulty reading an artifact.

#### Set the case up for them

- Write the case question and incident window in the case information using option **1**, so they appear on the Overview.
- Put the client's indicators in the case's IOC list using Keyword lists → **Save as this case's IOC list**, then run option **6**. The indicators appear first on Alerts.
- Specify which systems the analyst should skip and why.

#### Slice the work

Choose one of three approaches to suit the analyst:

| Slice | Assignment | Suitable for |
|---|---|---|
| One system, end to end | All four passes on one system. | A first case, to learn the complete order on a small assignment. |
| One area, every system | For example, area 3 (persistence) on every system. | Learning normal activity through comparison; twelve systems side by side can make an unusual one stand out. |
| One lead | A single Start here item or alert, through Pass 4. | Teaching pivoting or providing a manageable task when the analyst is stuck. |

A useful progression is to have the analyst shadow your case, then review one system in a case, then work a whole case with checkpoints.

#### Checkpoints

Meet briefly at four fixed points. Ask the same questions each time so the analyst learns to ask them independently.

| After | Ask | Review |
|---|---|---|
| Pass 1 | What is each system, what time does the data cover, and what is missing? | Per-system notes. |
| Pass 2 | Which alerts did you explain, and how? | Rule rows flagged "explained". |
| Each area of Pass 3 | What is normal on this system, and what is not? | At least one flag per area. |
| Before the report | What is confirmed, and what is only possible? | The confidence word in each note. |

#### Review from the flags file

Ask for the saved flags file at each checkpoint and open it with **Import flags** in your own browser. Check:

1. **Coverage:** every area of Pass 3 has a flag, even if only "explained". An area without a flag indicates skipped coverage.
2. **Start here:** every *look first* item has a flag with a decision. Compare the analyst's decisions with yours to identify gaps in their understanding.
3. **Confidence:** no finding is marked confirmed from only one source, and no Shimcache or Amcache entry is treated as proof of execution on its own.

If you disagree, do not rewrite the note yourself. Ask which pivot would resolve the disagreement and let the analyst run it.

### Checklist, per system

Copy this checklist into your notes for each system. Tick an item when it has a sentence and at least one flag.

- [ ] Question, window and scope written down
- [ ] Pass 1: role, users, time zone, data time range, missing steps
- [ ] Pass 1: every *look first* item from Start here copied as a lead
- [ ] Pass 2: case IOC hits checked
- [ ] Pass 2: every alert rule decided (explained, lead, or question)
- [ ] Pass 2: leads and activity clusters read, highest score first
- [ ] Pass 2: Keyword & IOC hits and Notable events checked
- [ ] Pass 3, area 1: accounts and access
- [ ] Pass 3, area 2: what ran
- [ ] Pass 3, area 3: persistence
- [ ] Pass 3, area 4: files and user activity
- [ ] Pass 3, area 5: network
- [ ] Pass 3, area 6: anti-forensics and configuration
- [ ] Pass 3: memory pages, if there is memory
- [ ] Pass 4: each lead pivoted until explained or stalled, and which one written down
- [ ] Every note has what, when, who and a confidence level
- [ ] Flags saved and sent to the lead

---

# Managing cases

## 17. What a case is made of

A case contains its metadata, summary, post-processing results, and a separate folder for each host:

```text
/cases/ACME-2026-014/
  case_info.json              name and summary (option 1)
  case_summary.html           the summary, rebuilt by every post-processing run
  CaseMemory.html             memory pages (option 4), when any
  postprocess_summary.json    the last post-processing run
  WKS-01/                     one host folder per system; everything for it is in here
    Triage-Timestamp-WKS-01.txt  run_report.txt  theramin-run.log
    Application_Execution/ File_System/ Network_Info/ Persistence/ Registry_Settings/ USB/ ...   *.jsonl.zst
    WindowsEventLogs/ Sigma_Alerts/
    Artifact/files_HOST.zip  credentials_HOST.zip  registry_HOST.zip  registry_credentials_HOST.zip  *-manifest.jsonl
    Normalized/               *.jsonl.zst, normalize_stats.json
    WKS-01.duckdb
  DC-01/ ...
```

Folder names determine identity:

- **The case folder name** identifies the case in ClickHouse, the case server URL, the state folder, and browser flags. Choose a unique, permanent name (section 25).
- **The host folder name** identifies the host in ClickHouse (`Folder`) and determines its DuckDB filename (`<HOST>/<HOST>.duckdb`).

## 18. Adding, re-processing and re-running hosts

| Task | Procedure |
|---|---|
| Add a system to a case | Use option 2 (or 3) with the existing case folder. Other hosts are unchanged, and the case remains viewable while processing runs. |
| Process a system again from scratch | Use option 2 and confirm replacement of the host folder (`--overwrite` on the command line). |
| Add or rerun a parser on a host | Use option 2 with **all** parsers and replace the host folder. Replacement deletes the entire folder first; selecting only some parsers leaves only their output. |
| Add web logs or memory to a host | Use option 4 with that host's name. |
| Rebuild the summary and reload ClickHouse | Use option 6 on the case, or `--hosts HOST` on the command line for one host. |
| Apply a changed IOC list | Use option 6. |

Option 6 performs incremental post-processing; it does not run parsers. When an existing DuckDB file is retained during a rebuild, the new file is built beside it and swapped in when complete. This supports continued reading during those rebuilds, but does not guarantee access to a host being replaced: `--overwrite` deletes that host's entire folder before processing starts. Other hosts remain available.

### Concurrent processing

A memory job can run while disk images are processed. Two disk images can also be processed from separate terminals, although they compete for the same CPUs and disks.

Post-processing is memory-intensive and runs one job at a time per machine. A second job waits with the message "waiting: another post-processing run is going" and starts when the first finishes.

Replacing a host with `--overwrite` deletes its memory output along with the rest of the host folder. Run that host's memory job again after replacement finishes.

## 19. When records are re-normalized

Post-processing checks each host automatically. It re-normalizes records when any of these conditions applies:

1. The normalizer code differs from the version used for the previous run, such as a Theramin update that changed `normalize.py`.
2. A parser output file is newer than `Normalized/normalize_stats.json`, such as after rerunning a parser or option 4.
3. The set of parser output files has changed because a file was added or deleted.
4. `normalize_stats.json` is missing or unreadable.

Otherwise, post-processing reuses `Normalized/`. It reuses the host's DuckDB file when that file is newer than `normalize_stats.json`.

To force both normalization and DuckDB to rebuild, use `th_postprocess.py CASE --hosts HOST --renormalize`. This is needed only when a file was edited without changing its timestamp, or when you do not trust the results of a failed or interrupted run.

> [!IMPORTANT]
> **Preserve file timestamps when copying.** Use `rsync -a`, `cp -a`, or `tar` for case and host folders. Copies that reset timestamps change the freshness comparisons described above and can trigger unnecessary re-normalization or database rebuilds, increasing processing time.

## 20. Moving a host to another case

Host folders are self-contained and use relative paths. Moving a host therefore does not require re-normalization.

The first command below removes the host's search rows from case A. It is a destructive search operation; the following steps move the host folder and rebuild the affected summaries.

```bash
sudo th_clickhouse.py remove CASE_A --folders HOST           # 1. its search rows leave case A
sudo mv /cases/CASE_A/HOST /cases/CASE_B/                    # 2. move (rsync -a across disks)
sudo th_postprocess.py /cases/CASE_B --hosts HOST --clickhouse   # 3. load under case B; B's summary rebuilt
sudo th_postprocess.py /cases/CASE_A                         # 4. A's summary without it
```

- **If case B already has a host with that name:** move the folder under another name, such as `.../CASE_B/HOST-2`, and delete `HOST.duckdb` inside it. Run step 3 with `--hosts HOST-2`. It rebuilds DuckDB from `Normalized/` without re-normalizing, taking about a minute per million records.
- **IOCs:** case B's IOC list applies to the moved host from step 3 onward.
- **Browser flags:** flags set on the host in case A's summary remain associated with case A.

To keep a copy of the host in both cases, copy instead of moving and omit steps 1 and 4.

## 21. Renaming a case

The case folder name identifies the case in ClickHouse and the case server's state. Move the state folder along with the case folder:

```bash
sudo mv /var/lib/theramin-cases/state/OLD /var/lib/theramin-cases/state/NEW   # IOC list, Ask log, LLM permission
sudo mv /cases/OLD /cases/NEW
```

Then complete these steps in Theramin:

1. Run option 6 on `/cases/NEW`. It loads the rows under `NEW`, rebuilds the summary links, and registers the new case name.
2. Run option 8 → 3 (purge) on `OLD`. This destructive operation removes the old ClickHouse rows and Theramin's old case record, freeing the name for reuse. The removal safeguards in section 24 apply.
3. Use option 1 on the new folder to edit the displayed case name in `case_info.json`.

> [!WARNING]
> Browser flags are stored under the old case name and will not appear on the renamed case. Before renaming, save them through My flags → **Export flags**, then import them into the renamed case.

## 22. Moving a case to another server

### Transfer a complete case

1. **Check the Theramin commit on both servers.** Run `theramin --version` on each and use the same commit where possible. Different normalizer versions trigger re-normalization on the target server's first post-processing run; other code changes may also require summary rebuilds. These steps can increase transfer time.
2. **Export on the old server.** Use menu `x` → 1, or:
   ```bash
   sudo theramin case export /cases/2026-044-acme --to /mnt/transfer
   ```
   The export creates `2026-044-acme-<time>.theramin-case.tar.zst`. It contains the case folder and its case server state: the IOC list, Ask log, LLM permission, and saved reports. The export records every file's SHA-256 and places a manifest and `.sha256` beside the bundle. Post-processing of the case waits while the export reads it; export is refused if a host is still being processed.
3. **Import on the new server.** Use menu `x` → 2, or:
   ```bash
   sudo theramin case import /mnt/transfer/2026-044-acme-20261118T194500Z.theramin-case.tar.zst
   ```
   Every file is checked against the manifest before anything is put in place. The case is imported into `TH_CASES_ROOT` under its exported name; a complete-case import cannot change that name. Import is refused if a case with that name already exists. Use option 8 to remove the existing case first, subject to its removal safeguards.

   The state is placed in the case server's state location, the case is registered, and `case_transfers.json` records where and when it came from. Post-processing then runs once, reusing `Normalized/` and DuckDB files when applicable, loading ClickHouse, and rebuilding the summary for the new server. Use option 8 → 4 to confirm that the case server can read the case.
4. **Remove the old server's search data.** Use option 8 → 5 (unload, keeping the case folder) or option 8 → 2 (delete) so its ClickHouse rows no longer occupy disk. These are destructive operations; the safeguards in section 24 apply.

Saved keyword lists in `/var/lib/theramin-cases/keywords/*.txt` are shared across cases and are not included in the bundle. Copy the lists you need separately.

### Transfer one host

Use a host bundle when a host is processed on one machine and examined on another, or when it needs to be split into its own case:

```bash
sudo theramin case export /cases/2026-044-acme --host FILESERVER01 --to /mnt/transfer
sudo theramin case import /mnt/transfer/2026-044-acme-FILESERVER01-<time>.theramin-case.tar.zst --name 2026-044-acme
```

The import adds the host to the case specified by `--name`. That case may already contain other hosts, or it is created if needed. Without `--name`, the destination case uses the source case's name. Import is refused if the destination already has a host with that name.

Only the imported host is post-processed, and the case summary is rebuilt to include it. The case information and case server state are not included in a host transfer; they remain with the case.

### Transfer by hand

A manual transfer produces the same result without the bundle checks. Use `rsync -a` to copy the case folder and `/var/lib/theramin-cases/state/CASE/` to the same locations on the destination server. Run `chown -R theramin-cases:` on the state folder, then run option 6 on the case. Preserve file timestamps with `-a`; see [section 19](#19-when-records-are-re-normalized).

## 23. Archiving a case

Archiving removes a closed case from search and can also remove it from the machine. Use menu `x` → 4, or one of the commands below. Both remove ClickHouse rows; `--to` also removes local case data after a verified export.

| Data or action | `sudo theramin case archive CASE --keep-here` | `sudo theramin case archive CASE --to /archive` |
|---|---|---|
| ClickHouse rows, which account for much of the storage use (~100 MB per million records) | Removed | Removed |
| Case folder, DuckDB files, summary, and server state | Retained; the summary and Saved queries still work | Exported, then removed after the bundle is read back and every file is checked |
| Status in option 5 | `archived` | `archived: <bundle>`; the case name remains reserved |
| Restore | Run option 6 on the case | Run `sudo theramin case import <bundle>` |

Both commands set the case status to archived and record the archive location and time in the `archive` field of `case_info.json`. These changes are made before export so the bundle includes them. Restoring the case sets it active again.

### Archive safeguards

- `--to` is refused for a case on legal hold.
- Both commands require you to type the case name for confirmation, or use `--yes` on the command line.
- Both refuse to run while post-processing is active, while something is using the case, or while another folder has the same case name.
- If export or verification fails, no data is removed and the status change is reverted.

`theramin space` lists archived cases and their bundle locations. Its "Could be freed" section lists closed or archived cases that remain in search.

Option 8 → 3 (purge) on an archived case removes the local archive record and frees the case name. This is a destructive record-removal operation, subject to the removal safeguards in section 24; it never touches the bundle itself.

Parser output and evidence ZIPs are already compressed. DuckDB files compress by about 2.5 times; for example, a 2.35 GB case produced a 0.98 GB bundle.

**Keep a separate copy of the bundle list.** Archive records are stored on this machine in `/var/lib/theramin/archives.tsv`. Each bundle also has a `.manifest.json` beside it that lists the contents without requiring the bundle to be opened.

## 24. Removing a case and cleaning up

Option 8 (**Remove cases**) contains six choices. Main-menu choice 7 remains unused so the other options retain their numbers. Delete, purge, unload, host removal, and cleanup are destructive operations; review what each removes before confirming.

| Option 8 → | Removes | Keeps |
|---|---|---|
| **1** Clean up deleted cases | ClickHouse rows and state for cases whose folders are gone, such as after `rm -rf` | Data on an unmounted share; those cases are shown as not checked |
| **2** Delete a case | The case folder, ClickHouse rows, and case server state: Ask log, LLM permission, IOC list, and saved reports | Theramin's case record; option 5 continues to list it as deleted |
| **3** Purge a case | Everything Delete removes, plus its entries in `/var/lib/theramin/cases.tsv` and its memory job folders | No local Theramin case record remains; external copies and browser data are outside its scope |
| **4** Cases the server can't read | Nothing; lists affected cases and the fixes | All data |
| **5** Unload a case | ClickHouse rows and case server state | The case folder and Theramin's case record; option 6 loads it again |
| **6** Remove a host from a case | One host's folder, its ClickHouse rows, and its contribution to the rebuilt summary | Other hosts in the case, and the case's flags and notes |

### Delete, purge, and unload

These choices first show the case list, then accept a case folder or name. If two folders share a name, specify the folder. Each requires you to type the case name for confirmation. A case that has already been deleted can still be purged.

Delete, purge, and unload all require ClickHouse. They refuse to run:

- While post-processing is active.
- While a process or memory job is using the case.
- While the case's share is unmounted.

If another case folder has the same name, the name-based ClickHouse rows and server state are retained for that other case.

A case whose `case_info.json` has `legal_hold` set to yes cannot be deleted or purged. Unloading is allowed. Lift the hold only as a deliberate decision before removal: `sudo th_case_info.py <case folder> --set legal_hold=no`.

### Remove one host

Option 8 → 6 asks for the case, then a host, and requires you to type the host name again. Use it for a system added to the wrong case or one that is out of scope.

To move a host to another case:

1. Export the host first with menu `x` → 1.
2. Import the bundle into the destination case with `x` → 2.
3. Remove the host from the original case.

Host removal is refused if the host is the case's only host (delete the case instead), if the case is on legal hold, or if the host is still being processed. The removal is recorded in the case's `case_transfers.json`.

> [!NOTE]
> Removing or importing a host triggers post-processing, not a parser rerun: search rows are rewritten or loaded, and the case summary is rebuilt. This can take several minutes for a large case or host. Let it finish before using the case. See [Removing one host](REFERENCE.md#removing-one-host).

### Clean up deleted cases

Option 8 → 1 lists cases whose folders are gone but whose ClickHouse rows or state remain. Confirm with `yes`, or select names, to remove the remaining data. The menu title indicates when cleanup is needed.

> [!WARNING]
> These operations cannot remove flags or report drafts stored in browsers, or copies made outside Theramin, including downloaded reports, bundles, and backups.

### Review disk usage before removal

Menu `s` (**Disk space summary**, `sudo theramin space`) shows disk usage, each case's size by data type (evidence ZIPs, parsed output, Normalized, DuckDB, and its share of ClickHouse), and space that could be freed. It includes the relevant option or command for each action. Review it before removing a case to make room.

> [!TIP]
> Use option 8 → 2 instead of `rm -rf`. If you delete a folder manually, run option 8 → 1 afterward to clean up its remaining rows and state.

## 25. Case management rules of thumb

- **Use unique, permanent case names**, such as `<year>-<number>-<client>`. The folder name is the case's identity in ClickHouse and the case server. Theramin refuses a name used by another case, including a deleted case until it is purged. `theramin doctor` lists folders that already share a name from earlier use.
- **Keep cases under `TH_CASES_ROOT`.** Folders elsewhere are registered and served, but can lead to permission problems, unmounted shares, and option 8's "not checked" status.
- **Use one host folder per system.** Add memory and web logs to the disk host by specifying its name in option 4.
- **Avoid editing host-folder files by hand.** Process the system again instead (section 18).
- **Use option 6 for incremental post-processing.** It does only the post-processing work that is out of date; it does not rerun parsers. Use it after an update, after changing a case's IOC list, or when a summary or search appears stale. The normalization and cache checks are described in section 19.
- **Transfer cases with their state.** `theramin case export` / `case import` provide checked transfers (sections 22–23). For manual transfers, use `rsync -a` and move the state folder when moving or renaming a case (sections 20–22).
- **Remove cases with option 8, not `rm -rf`.** A deleted folder's ClickHouse rows continue to occupy disk until option 8 → 1 removes them.

## 26. Several machines

By default, one machine handles processing, the case server, and search. If it cannot process images fast enough, additional machines can process into the same shared cases folder.

### Machine roles

The **main machine** runs the case server, manages logins (`theramin users`), and hosts the ClickHouse search index. Its cases folder is on a share. Other machines mount that share and process images into it.

The case server shows every case in the shared folder to every user with a login, regardless of which machine processed it. No additional case-server configuration is needed for this visibility.

```text
other machine 1 ─┐                                   ┌─ main machine: case server, logins
other machine 2 ─┼─► shared cases folder (SMB/NFS) ◄─┤
                 └──────► ClickHouse on the main machine (search)
```

The other machines also need to load search data into the main machine's ClickHouse. Joining a processor as described below configures this connection.

An unjoined machine can still process into the share. Its cases appear on the main machine immediately, but have no search results until option 6 on the main machine loads their rows. This takes minutes and does not rerun parsers. Option 5 marks such cases as "not in search yet".

### Setting it up

**On the main machine, once:** place the cases folder on the share using option c or `TH_CASES_ROOT`. Its ClickHouse answers only the main machine until a processor is added. The first `add-processor` (below) offers to let the main machine's network reach it, with a password and only from that network, and restarts ClickHouse. Only processing machines need this access; analysts read cases through the case server.

**For each other machine:**

1. On the main machine, run `sudo theramin add-processor`, or use option 5, then **p**. It prints a command line with a one-time code valid for one hour.
2. On the other machine, mount the share at any path, at the folder that holds the cases folder, so that `theramin-resources` beside it is also available. Get the main machine's version of Theramin from it:

   ```bash
   git -c safe.directory='*' clone /mnt/share/theramin-resources/repo.git theramin
   ```

   Each installation on the main machine publishes the commit it runs there, so no internet access is needed. An existing checkout can be kept: step 3 installs it, and `theramin update` later moves it to the main machine's version.
3. In that checkout, run `sudo ./install-forensic-tools.sh`. If Theramin has never been installed on the machine, the installer asks for its role. Select **2, Processor for a main server**, then enter this machine's path to the share and the code. The line printed by `add-processor` supplies the same values without prompts: `sudo ./install-forensic-tools.sh --join /mnt/cases --code K7QF-M2XD-9HTR`.

   The installer reads the main machine's ClickHouse address and password from the share, checks that access is allowed, and installs Theramin without a local case server (`--role processor`). No credentials need to be copied manually; logins are managed only on the main machine.
4. Run `sudo theramin doctor` and confirm that ClickHouse on the main machine responds.

If a processor is outside that network, give the main machine the complete list with its address added, for example `sudo theramin add-processor --clients 10.0.0.0/24,10.0.1.7`.

### Processor menu

A processor's menu contains the processing options:

| Option | Function |
|---|---|
| 1 | New case |
| 2–4 | Add evidence |
| x | Export a case: export and verify |
| c | Configure |
| s | Disk space |
| d | Check the installation |
| u | Update Theramin to the main machine's version |

The menu header identifies the main server and its case server address. Each processor run post-processes the hosts it added so they reach the case server complete.

The following operations run on the main server: case server (5), rerunning post-processing (6, because the main server holds the IOC and keyword lists), removing cases (8), importing, archiving, and leads (l). Entering one of these options on a processor displays that requirement.

### Working this way

- **Process on any machine as usual**, using `sudo theramin` or `theramin process`, and select a case in the shared folder. With option 3, several machines can use the same image folder: each claims an image before mounting it and skips images claimed by another machine. Option 2 does not claim images; assign each image to only one machine.
- **Multiple machines can add hosts to the same case concurrently.** Post-processing takes turns using a lock in the case folder. A waiting run identifies the machine it is waiting for.
- **Keep the same version on every machine.** Update the main machine with `git pull`, then run the installer; the installation publishes its commit in `theramin-resources`. Then, between runs, update each processor with `sudo theramin update` or **u** in its menu. This moves the processor's checkout to the main machine's commit and installs it: only Theramin's own code, or a full installation when the installer or dependencies changed. Theramin warns about version differences in the menu, before a run, and in `theramin doctor`. Use `theramin machines` to list the machines.
- **Manage IOC and saved keyword lists on the main machine.** Its case server stores these lists. Their hits appear in the case summary after post-processing on the main machine with option 6.
- **Stop runs with Ctrl+C, not Ctrl+Z.** A suspended run retains the case lock and leaves other machines waiting.

For case state on the share (`--shared-state`) and manual processor setup (`--clickhouse-url`), see [Roles](REFERENCE.md#roles-one-machine-or-a-main-server-with-processors).

Every login can see every case, as on a single machine. Inter-machine traffic is cleartext: there is no TLS between the machines. Use a trusted network or a VPN such as WireGuard.

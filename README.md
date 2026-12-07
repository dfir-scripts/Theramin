<p align="left">
  <picture>
    <img src="theramin.gif" alt="The Theramin Browser" width="780">
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/theramin-logo-white.png">
    <img src="docs/images/theramin-logo.png" alt="The Theramin logo: a theremin" width="180">
  </picture>
</p>

# Theramin

**Process disk images, triage collections, and logs into searchable forensic cases.**

Theramin is a digital forensics platform for processing Windows and Linux evidence, normalizing artifact records, and reviewing results in a browser. It combines native artifact parsers, per-host DuckDB databases, and ClickHouse search in a case-based workflow.

Theramin grew out of [dfir-scripts](https://github.com/dfir-scripts)' siftgrab and was rebuilt with its own parsers.

## Supported evidence

- **Windows:** Disk images and KAPE or CyLR collections. Approximately 50 native parsers cover the registry, event logs, `$MFT`, the USN journal, Prefetch, Amcache, SRUM, browsers, WMI, BITS, scheduled tasks, and other artifacts.
- **Linux:** [UAC](https://github.com/tclahr/uac) collections from running systems, or disk images mounted read-only and collected with the bundled UAC installation. Parsed artifacts include accounts, logins, cron and systemd persistence, SSH keys, shell history, `/var/log` files including auditd logs, and filesystem timelines. Live collections can also include running processes and network sockets.
- **Network and infrastructure logs:** Firewall, VPN, proxy, and syslog data. Parsing is based on log structure and fields rather than a separate parser for each vendor.
- **Additional evidence:** IIS logs, memory images, and THOR results can be added to an existing case.

## Processing and data model

Each parser reads its source artifact in its native format. Post-processing then normalizes the output into a common record structure containing:

- A UTC timestamp, host, user, artifact type, and message.
- Applicable [Elastic Common Schema (ECS)](https://www.elastic.co/guide/en/ecs/current/index.html) fields for users, processes, files, registry data, and network activity.
- Artifact-specific fields retained alongside the normalized fields.

Normalized records for each host are stored in `<case>/<HOST>/<HOST>.duckdb` and loaded into ClickHouse for search across cases.

This common structure supports consistent searches and queries across different evidence sources. For example, a search for `cmd.exe` can return both Sysmon process events and Prefetch records. The optional Ask AI feature uses the same records through read-only queries and cites the records used in its responses.

### Evidence handling

Disk images are mounted read-only, registry hives are replayed from copies, and evidence files are retained as ZIP copies with a SHA-256 manifest. After parsing, search, summaries, pivots, saved queries, and Ask AI operate on parsed records rather than the original evidence files.

> [!NOTE]
> **About the name:** *Theramin* is intentionally spelled differently from [*theremin*](https://en.wikipedia.org/wiki/Theremin), the early electronic instrument that is played without being touched: the player's hands move in the air near two antennas, one setting the pitch and the other the volume.
>
> The parallel is the point. A thereminist shapes the music without ever laying a hand on the instrument, and Theramin's analysis works the same way with the evidence: everything after parsing runs against the parsed records, never against the original files. You analyse the evidence without touching it.

![Theramin workflow: evidence, processing, post-processing, and review](docs/images/theramin-overview.png)

## Features

| Feature | Description |
|---|---|
| **Case summary** | Review each host's accounts, logons, execution, persistence, file activity, deleted and recovered items, alerts, and other findings in examination order. The summary opens with **Ranked first**, which highlights the highest-scoring activity clusters and leads, and **Start here**, which prioritizes items for review by severity. A self-contained summary file can also be opened without the case server. |
| **Leads and activity clusters** | Alerts occurring close together on a host are grouped into scored **leads**. Leads across hosts are linked into **activity clusters** through lateral movement or shared accounts, addresses, services, or programs. A **Case timeline** and **Lateral movement** page provide case-wide views. Scoring does not require AI; when a model is configured, a leads run also generates explanations with record citations. |
| **Record search** | Search records across cases using ClickHouse, with result counts, a histogram, and pivots covering five minutes before and after a record. |
| **Per-host DuckDB databases** | Query normalized records in `<case>/<HOST>/<HOST>.duckdb` using saved queries, pivots, Ask AI, or your own SQL. |
| **Keyword lists and IOCs** | Search multiple terms using bundled keyword lists, custom lists, and case-specific indicators of compromise (IOCs). |
| **Ask AI — optional** | An LLM (served by Ollama, LM Studio, or vLLM, or Claude through its API) answers case questions through read-only queries with record citations. An LLM server is not included: configure your own server or use the Claude API. |
| **Client report** | Export flagged findings and analyst notes as Markdown, or print them to PDF. |

Theramin provides an interactive menu (`sudo theramin`) and a command-line interface (`sudo theramin process ...`) for scripted workflows. The web interface supports dark and light themes and can be accessed from another computer, so the processing machine does not require a desktop environment.

## Quick start

### Requirements

- Ubuntu on x86_64 hardware or a virtual machine.
- 8 GB RAM; 16 GB for multi-host cases or domain controller evidence.
- Root privileges.
- Internet access during installation.
- Disk space for case data: approximately 0.6 GB per million records.

### 1. Install and verify

Replace `<repository-url>` with this repository's clone URL:

```bash
git clone <repository-url> theramin
cd theramin
sudo ./install-forensic-tools.sh
sudo theramin doctor
```

The `doctor` command identifies missing components and configuration issues and provides guidance on resolving them.

> [!TIP]
> **Resource settings are configured automatically.** The installer calculates parallel worker counts and DuckDB and ClickHouse memory limits, writes them to `/etc/theramin.conf`, and displays a summary.
>
> To change the case directory (`TH_CASES_ROOT`), source directory (`TH_SOURCE_ROOT`), case server address or port, or resource limits, select menu option **5**, then **e**.
>
> If you copy the VM to different hardware, use menu option **c** to recalculate resource settings and select from detected disks and shared folders. This does not require internet access. See [Settings](docs/REFERENCE.md#settings) for the full configuration reference.

### 2. Create a case

Run `sudo theramin` and select option **1**. Specify a case folder, a name, and a short summary.

### 3. Add evidence

Select option **2** to process a system. Supported inputs include:

- Windows disk images, including E01, VMDK, VHD(X), and raw images.
- Mounted images and KAPE or CyLR collections.
- ZIP archives containing these sources.
- Linux disk images and UAC collections supplied as a `.tar.gz` archive, ZIP archive, or folder.

The processing run executes the parsers, prints a status line for each step, and finishes with a report. A workstation collection typically takes a few minutes; full images and domain controller evidence may take longer.

Use option **3** to process a folder of sources into the same case. Use option **4** to add IIS logs, a memory image, THOR results, or firewall, VPN, proxy, and syslog logs. Network logs go into the case's **Network** host; a system's own logs can go into that system's host instead.

### 4. Start the case server

Create a user account:

```bash
sudo theramin users add NAME
```

Alternatively, select menu option **5**, then **u**.

Select option **5**, then **1**, to start the case server and enable it to start at boot. It displays the server address, typically:

```text
https://<this machine>:8780/
```

Open the address in a browser that can reach the server, accept the Theramin-generated certificate, sign in, and select a case. The [user and administration guide](docs/GUIDE.md) explains how to configure lasting trust for the certificate.

### Command-line processing

To process evidence without the menu:

```bash
sudo theramin process --source IMAGE --case /cases/MYCASE
```

See `theramin --help` for command-line options.

## Multi-machine deployments

By default, one machine handles processing, storage, search, and the case server.

For larger workloads, additional processing machines can write to a shared cases directory on the main machine. The main case server makes those cases available to authenticated users. To add a processor, run `theramin add-processor` (menu option **5**, then **p**) on the main machine, then, on the processor, clone Theramin from the share's `theramin-resources` folder and run the install line it prints; its records then appear in the main machine's search. Processors take each later version from the main machine with `theramin update`.

See [Several machines](docs/GUIDE.md#26-several-machines) for setup instructions.

## Documentation

| Document | Contents |
|---|---|
| **[User and administration guide](docs/GUIDE.md)** | Architecture, server planning and installation, a complete first-case walkthrough, evidence ingestion, browser-based analysis, and case management, including moving, renaming, archiving, and removing cases. |
| **[Reference](docs/REFERENCE.md)** | Detailed options, settings, files, and pages: [installation](docs/REFERENCE.md#install), [settings](docs/REFERENCE.md#settings), [menu](docs/REFERENCE.md#the-menu), [command line](docs/REFERENCE.md#the-command-line), [case folder](docs/REFERENCE.md#a-case-folder), [search](docs/REFERENCE.md#search-clickhouse), [case server](docs/REFERENCE.md#the-case-server-every-case-all-the-time), [Ask AI](docs/REFERENCE.md#ask-ai-llm-settings), [security](docs/REFERENCE.md#security), and [troubleshooting](docs/REFERENCE.md#troubleshooting). |
| **[Release notes](CHANGELOG.md)** | Changes included in each release. |

## Development

### Tests

The test suite isn't published. Its fixtures, and many of the values its tests expect, come from disk images that
the project has no permission to redistribute. New tests contributed to this repository must use data that can be
published.

## Licence

Theramin is free software licensed under the [GNU General Public License, version 3 or later](LICENSE). Tools and reference data that it installs, uses, or includes have their own licences:

| Component | Licence and attribution |
|---|---|
| yarp | GPLv3 |
| dissect.regf | AGPL-3.0 |
| dissect.esedb | Apache-2.0 |
| libesedb and libscca | LGPL-3.0 |
| Terminal key names in `audit_tty_keys.py` | Generated from audit-userspace's `auparse/tty_named_keys.h`. Copyright 2008 Red Hat Inc.; LGPL-2.1-or-later. |
| LOLBAS and GTFOBins catalogues in `reference/` | GPL-3.0 |
| SigmaHQ rules in `reference/` | Detection Rule License 1.1. Each rule's author is credited on the page displaying that rule. |
| rkhunter rootkit lists in `reference/` | GPL-2.0-or-later; Michael Boelen and the rkhunter project. |
| Syscall names in `audit_syscalls.py` | Generated from audit-userspace's tables; LGPL-2.1-or-later. |

# Theramin reference

Detailed reference for Theramin's options, settings, files and pages. For installation, see the [Quick start](../README.md#quick-start). For tasks from server planning to case archiving, see the [user and administration guide](GUIDE.md).

- [Install](#install)
  - [Roles: one machine, or a main server with processors](#roles-one-machine-or-a-main-server-with-processors)
  - [Reinstalling fresh](#reinstalling-fresh)
  - [Wiping](#wiping)
  - [Windows (WSL 2)](#windows-wsl-2)
  - [Updating](#updating)
- [Settings](#settings)
- [The menu](#the-menu)
  - [Checking the installation: theramin doctor](#checking-the-installation-theramin-doctor)
  - [Disk space: theramin space](#disk-space-theramin-space)
  - [Configuring this machine: theramin configure](#configuring-this-machine-theramin-configure)
  - [Cleaning up deleted cases](#cleaning-up-deleted-cases)
  - [What a source can be (options 2 and 3)](#what-a-source-can-be-options-2-and-3)
  - [Memory images](#memory-images)
  - [THOR scan results](#thor-scan-results)
  - [Image files (options 2 and 3)](#image-files-options-2-and-3)
- [The command line](#the-command-line)
- [A case folder](#a-case-folder)
  - [A record's shape](#a-records-shape)
  - [A case as one file: export and import](#a-case-as-one-file-export-and-import)
  - [Compressed JSONL](#compressed-jsonl)
  - [The case summary's kept host data](#the-case-summarys-kept-host-data)
  - [Start here](#start-here)
  - [The client report](#the-client-report)
  - [The records behind a row](#the-records-behind-a-row)
  - [Pages of the case summary](#pages-of-the-case-summary)
  - [Source files: the Artifact zips](#source-files-the-artifact-zips)
- [Search (ClickHouse)](#search-clickhouse)
  - [Keyword lists](#keyword-lists)
- [Viewing a case: the case server](#viewing-a-case-the-case-server)
  - [Each case's pages](#each-cases-pages)
- [The case server: every case, all the time](#the-case-server-every-case-all-the-time)
- [Ask AI: LLM settings](#ask-ai-llm-settings)
  - [Saved queries](#saved-queries)
  - [Choosing the LLM](#choosing-the-llm)
- [Scaling](#scaling)
- [Where everything lives](#where-everything-lives)
- [Security](#security)
- [Troubleshooting](#troubleshooting)

## Install

**Requirements:** Ubuntu (x86_64), root, internet access during installation, and several GB of disk space for tools, plus space for cases.

| Resource | Guidance |
|---|---|
| **8 GB RAM** | Enough for one or two ordinary hosts, with up to a few million records each |
| **16 GB or more** | Recommended for multi-host cases or a host with more than about 10 million records, such as a domain controller with full event logs |
| **Disk** | DuckDB files use roughly 0.6 GB per million records; [Compressed JSONL](#compressed-jsonl) adds a few percent |

- **Memory:** The automatic defaults allow ClickHouse half the RAM and DuckDB 40%; the installer writes machine-sized values that can differ (see [Resources](#settings)). More memory can speed up post-processing. The installer reports what to expect below 8 GB RAM or 2 CPUs. On an 8 GB machine, a case of about 35 million records, half from one domain controller, required DuckDB to spill to disk while building the case summary.
- **Additional free space:** Leave room on `/`: loading ClickHouse writes a temporary Parquet file of the host's records to `/tmp`. Re-processing builds a new DuckDB file beside the old one, so allow space for a second copy of the largest host's file. ClickHouse (`/var/lib/clickhouse`) also needs room: replacing a host's rows rewrites the case's largest data part, up to about 1.5 GB. Removing a whole case requires no additional space.

> [!NOTE]
> Post-processing checks ClickHouse's free space first. If the load will not fit, it stops with "ClickHouse has N GB free ..., this load needs about M". Free space, then run option 6 again. It reuses `Normalized/` and the DuckDB files, loads ClickHouse and rebuilds the summary.

Replace `<this repository>` in the example with the repository's clone URL.

```bash
git clone <this repository> theramin
cd theramin
sudo ./install-forensic-tools.sh
```

Run the installer from a checkout. It installs the Python package from its own folder and stops unless `theramin` and `pyproject.toml` are beside it. Re-run it to update.

**What it installs:**

- Theramin's Python package into `/opt/venv`, including the `th_*.py` commands pinned to tested versions by `constraints.txt`, and `theramin` into `/usr/local/bin`.
- ClickHouse 26.8 LTS from ClickHouse's apt repository as the `clickhouse-server` service. It is held at that version and initially reachable only from this machine (see [Search](#search-clickhouse)).
- The case server service, **not started** (see [The case server](#the-case-server-every-case-all-the-time)), with Ubuntu's Caddy in front for HTTPS and analyst user names and passwords (`TH_CASES_LOGIN`: see [Settings](#settings)).
- External tools Theramin still runs: evtx_dump, Hayabusa and its rules, impacket's secretsdump, FireEye BitsParser, yarp for registry transaction-log replay in its own `/opt/yarp_venv`, and MemProcFS. Option 4 can start a memory scan or import forensic JSON from a MemProcFS run performed separately.
- [UAC](https://github.com/tclahr/uac) 3.4.0 in `/opt/uac`, a link to `/opt/uac-3.4.0`. The release is checked against its published SHA-256. Theramin runs its offline profile on Linux images (see [Linux disk images](#linux-disk-images)). The version is pinned; a new version is checked against the Linux steps before the installer adopts it.
- Manual image-mounting tools, which Theramin does not call because it mounts images itself: `ermount` and `er2` ([EverReady-Disk-Mount](https://github.com/dfir-scripts/EverReady-Disk-Mount), cloned to `/usr/local/src/EverReady-Disk-Mount`), and `mtt` (Hal Pomeranz's "mount that thing", from [dfis](https://github.com/halpomeranz/dfis)), in `/usr/local/bin`. These include `xmount` for mtt's `-W`, `-V` and `-A`, and `hfsprogs` / `exfatprogs`. er2's `-f exfat` and `-f hfsplus` refuse on Ubuntu because they require `mount.exfat` / `mount.hfsplus` helpers that no Ubuntu package provides. Omit `-f`; er2 detects the file system and the kernel mounts it.

> [!NOTE]
> Re-running the installer updates installed components and removes nothing.

### Roles: one machine, or a main server with processors

The default installation sets up everything on one machine. A role is not required for a case to be visible: the case server serves every case in its cases folder, regardless of which machine processed it. The role and `--join` determine where search rows go and whether the machine runs a case server.

`--role processor` (set by `--join`) adds a machine that processes into the main machine's cases folder and ClickHouse. For setup, see [Several machines](GUIDE.md#26-several-machines) in the guide.

- **`--role` `all` (default):** Installs everything and provides every menu option.
- **`processor`:** Installs mounting, parser and post-processing tools, and uses the main machine's ClickHouse. Configure it with `--join` below or the first-install prompt; the installer refuses a processor without another machine's ClickHouse. Its menu provides 1-4, x (export and verify only), c, s, d and u (update to the main server's version). Options 5, 6, 8, l, and x's import and archive direct you to the main server and show its address. Each processing run still post-processes what it added.

**Role selection and changes:**

- **First installation:** At a terminal, on a machine where Theramin has never been installed, with no `--role`, `--join` or ClickHouse option, the installer asks for 1, main server or standalone (role `all`), or 2, processor. For a processor, mount the main server's share first, at the folder that holds the cases folder. The installer asks for this machine's path to the cases folder, with the join file left by `add-processor` in `theramin-resources` beside it, and the join code, then continues as `--join DIR --code CODE`.
- The role is saved as `THERAMIN_ROLE` in `/etc/theramin.conf`. Without `--role`, installation uses the saved role, or `all` if none is saved.
- Changing roles installs the new role's requirements and removes nothing. The installer identifies components left by the old role, such as a running case server on a processor: `sudo systemctl disable --now theramin-cases`. Using `--reinstall` with a role removes installer-managed components and installs only that role's components.
- `theramin doctor` checks only the role's components; processors have no case server. The `server` role (a case server that didn't process, natively or in Docker) was removed on 2026-12-05: a machine whose settings still say `THERAMIN_ROLE=server` is taken as `all`, with a warning, and the next install installs it as `all`.

#### ClickHouse across machines

- **ClickHouse machine, usually the case server:** `sudo theramin add-processor` offers this the first time, for this machine's network; `--clients 192.168.1.20,192.168.1.21` sets other addresses without asking. Alternatively, run `sudo ./install-forensic-tools.sh --clickhouse-clients 192.168.1.20,192.168.1.21`, supplying addresses or networks. ClickHouse listens on the network for a `theramin` user restricted to those addresses. Its password is generated once in `/etc/theramin-clickhouse.secret`, readable by root and the case server. With ufw enabled, the installer adds a rule per address and replaces old rules on the next run. The passwordless `default` user remains local-only. `--clickhouse-local` restores local-only access. There is no TLS; on an untrusted network, use a VPN (WireGuard) between machines, also covering the SMB share.
- **Joining a processor:** On the ClickHouse machine, `sudo theramin add-processor` (option 5, then **p**) leaves a join file in the resources folder (`<TH_RESOURCES_ROOT>/join/`) and prints the new machine's command: `sudo ./install-forensic-tools.sh --join <its path to the cases folder> --code XXXX-XXXX-XXXX`, with `--resources <its path to it>` when `TH_RESOURCES_ROOT` is not beside the cases folder. Installation reads the ClickHouse address and password from the share and checks access before installing anything. It installs as `--role processor --clickhouse-url URL --shared-state local`, sets the cases folder and local work folder (`/var/tmp/theramin-work`), then removes the join file. The code is single-use and valid for 60 minutes (`--minutes N`). The file's password is encrypted with the code using scrypt; the file alone does not disclose it. The offered address is the machine's own address inside `THERAMIN_CLICKHOUSE_CLIENTS`; use `--address A` for another. If ClickHouse still answers only this machine, it first offers to admit this machine's network (the installer's `--clickhouse-clients`, run by Theramin, with ClickHouse restarted); `--clients LIST` sets the list without asking and is how a machine is added later. Different commits on the two machines produce a warning, not a refusal.
- **Versions:** `theramin machines` lists machines sharing the cases folder, with version, role and last-seen time. Records come from `<TH_RESOURCES_ROOT>/machines/<host>-<machine-id>.txt`, written by the installer and Theramin when run as root. A different version on another machine seen in the last 30 days produces a warning in the menu header, at the start of `theramin process|collections`, and in `theramin
  doctor` (Versions).
- **One release from the main server:** Each installation on the main server runs `theramin publish`, which pushes the commit it runs (not the checkout's newest) to a bare git repository in the resources folder, `<TH_RESOURCES_ROOT>/repo.git` (branch master). A processor clones from there (`git -c safe.directory='*' clone <its path to the share>/theramin-resources/repo.git theramin`; `add-processor` prints this line once the repository exists) and takes each later version with `sudo theramin update` (menu **u**). The update fetches the published commit into the checkout the processor was installed from and fast-forwards to it. A checkout with uncommitted changes is refused; one holding commits the main server lacks is reset only after confirmation. It then runs the installer there: `--code-only`, or a full installation when `install-forensic-tools.sh`, `pyproject.toml` or `constraints.txt` changed since the installed commit. Files git writes as root in a user's checkout are returned to its owner. Nothing updates automatically. The installed Theramin records its checkout (`theramin_checkout`) along with its version; a Theramin installed before this feature needs one installation from its checkout first.
- **Manual processor setup:** Run `sudo ./install-forensic-tools.sh --role processor --clickhouse-url
  http://192.168.1.10:8123`. It prompts for the password, available with `sudo cat /etc/theramin-clickhouse.secret` on the ClickHouse machine, or reads `THERAMIN_CLICKHOUSE_PASSWORD`. It saves the password locally in `/etc/theramin-clickhouse.secret`. ClickHouse is not installed locally. `/etc/theramin.conf` receives `THERAMIN_CLICKHOUSE_URL`, `_USER` and `_PASSWORD_FILE`, read by every command and the case server. `--clickhouse-url local` restores local ClickHouse.
- **Rebuilding ClickHouse:** After moving it, emptying it or losing a disk, `th_clickhouse.py reload-all
  /cases` reloads every case's DuckDB files. A 13-host case with 27M records took about 3 minutes. ClickHouse holds no data absent from the case folders and uses about 100 MB per million records. These rebuildable search rows are distinct from application state described below.
- `theramin doctor` reports ClickHouse's location and response, or what to check on which machine if it does not respond.

#### Sharing cases between machines

- **Shared case state:** A case's IOC list, saved client reports, Ask logs and LLM permission, and saved keyword lists are kept in `/var/lib/theramin-cases` on one machine. With several machines, use a folder accessible to all: `THERAMIN_SHARED_STATE` (`--shared-state DIR`; a processor gets `<TH_RESOURCES_ROOT>/state`). IOC lists saved on one case server then appear on the others and reach every processor's next case summary. Existing local state is copied there once without replacing anything already there; the local copy remains. Each server retains its own users, login token and LLM settings, and writes its own Ask log file.
- **Share permissions:** The share must be writable by the case server user (`theramin-cases`). On CIFS, mount options determine permissions, not the folder. Add `gid=theramin-cases,dir_mode=0775,file_mode=0775` to its fstab line, retaining `uid=` for your own user, then remount. The installer and `theramin doctor` test an actual write.
- **Concurrent list edits:** Saving or deleting a case IOC list or saved keyword list is refused if it changed since the page opened, including changes from another server. Your text remains in the box, with the saved version below it. **Add its terms to mine** merges the terms for review and another save. Saving under an existing name also counts as an unseen change; open that list first.
- **Concurrent processors:** Post-processing holds the case lock, `<case>/.theramin-postprocess.lock`, so machines adding hosts to one case take turns. Parsers, the longer stage, can run concurrently. Waiting runs identify the lock holder. A lock untouched by its machine for 5 minutes, such as after shutdown or a killed run, is taken over. While a host's parsers run, its folder contains `.theramin-processing`; whole-case option 6 on any machine skips that host and reports it.
- **Processor case locations:** Cases must be directly in the shared cases folder, `TH_CASES_ROOT/<case name>`, where every machine finds them by name. Other locations are refused. `theramin doctor` lists recorded cases outside it; move them in, then run option 6.

### Updating Theramin's code only

`sudo ./install-forensic-tools.sh --code-only` updates an installed machine from the checkout without a full installation. It updates:

- theramin-core in `/opt/venv` with `--no-deps`, leaving dependencies unchanged;
- the two yarp scripts in `/opt/yarp_venv/bin` for processor and all roles;
- `/usr/local/bin/theramin`, stamped with the commit.

It then restarts `theramin-cases` if running. It does not update apt, ClickHouse, other tools, settings or the service unit. No network is used: pip builds with `/opt/venv`'s setuptools (`--no-build-isolation`) and reads no package index (`--no-index`). The full install puts that setuptools in `/opt/venv` (from 2026-11-22: a machine installed earlier needs one full install first, and `--code-only` says so).

If theramin-core needs a dependency missing from the venv (`pip check`), the installer reports it and exits 1; run without `--code-only`. Code-only installation is refused with `--reinstall`, `--wipe*`, ClickHouse or shared-state options, `--wsl-mirrored`, a `--role` different from the saved role, or on a machine without Theramin installed.

### Reinstalling fresh

`sudo ./install-forensic-tools.sh --reinstall` removes installer-managed components and files left by older installations, then reinstalls everything. Use it for a broken venv, for example after a Python upgrade, or to restore the installer-managed setup.

- **Removed:** `/opt/venv`, `/opt/yarp_venv`, `/opt/uac`, installer tools in `/usr/local/src` (BitsParser, evtx_dump, Hayabusa, MemProcFS) and `/usr/local/bin` (theramin, hayabusa, evtx_dump, secretsdump and fd links), and the case server unit file.
- **Also removed:** Tools from earlier dfir-scripts siftgrab installations in `/usr/local/src`, `/usr/local/bin` and `/opt/zimmermantools`. Each is listed before removal. Other files in `/usr/local/bin` and `/usr/local/src` remain untouched.
- **Kept:** All case folders, `/etc/theramin.conf`, `/var/lib/theramin-cases` (login token, LLM settings and keys, per-case Ask logs, LLM permission and IOC lists), the case registry `/var/lib/theramin/cases.tsv`, ClickHouse data, MemProcFS's `Symbols` folder, and apt packages.
- **Safeguards and service state:** Reinstallation is refused while Theramin or `th_postprocess.py` is running. It lists each path and size, then requires you to type `reinstall`. The case server is stopped; if previously running, it is enabled and started again afterwards.

### Wiping

`--wipe` and `--wipe-all` remove the same files as `--reinstall` without installing anything afterwards. To reinstall Theramin, run `sudo ./install-forensic-tools.sh` without options.

- `sudo ./install-forensic-tools.sh --wipe` also deletes ClickHouse's theramin database, including every case's search rows, and everything in `/var/lib/theramin-cases`.
- `sudo ./install-forensic-tools.sh --wipe-all` also deletes `/etc/theramin.conf`.

Both list everything first and require you to type `wipe`. Use only one option at a time.

> [!NOTE]
> Case folders, the case registry and apt packages, including ClickHouse itself, are never removed.

### Windows (WSL 2)

Theramin runs in Ubuntu 24.04 under WSL 2 with systemd enabled (`[boot]` `systemd=true` in `/etc/wsl.conf`). Before and after installation, `sudo ./scripts/wsl_check.sh` checks loop devices, nbd, FUSE, NTFS mounting, ewfmount, case locations, memory and networking. Keep cases and large images in WSL's own file system, not `/mnt/c`.

> [!TIP]
> Reading and writing through `/mnt/c` is slow. Keep cases and images on WSL's own disk.

With default NAT networking, the Windows browser uses the WSL address shown in Theramin's menu. This address changes whenever WSL restarts and is unreachable from other machines.

`sudo ./install-forensic-tools.sh --wsl-mirrored` sets `networkingMode=mirrored` in the Windows user's `.wslconfig`. It creates the file or changes only that line, preserving the old file as `.wslconfig.theramin.bak`. This requires Windows 11 22H2 or later and takes effect after `wsl --shutdown`. The case server is then available at `http://localhost:8780/` and Windows' own address. For access from other machines, allow the port with the PowerShell command printed by the installer.

### Updating

```bash
cd theramin                            # your checkout
git pull
sudo ./install-forensic-tools.sh
theramin --version                     # the commit now installed
```

`git pull` refuses if the checkout has local changes; `git status` shows them. The installer restarts the case server if running. Only the installer installs the Python package, using a copy of the checkout and `constraints.txt` to include new dependencies.

For each case, run menu option **6**. It reuses unchanged `Normalized/` and DuckDB files, reloads ClickHouse and rewrites `case_summary.html` with the new code. Normalization changes require re-normalizing the case, which takes longer. A new or changed parser requires processing the system again with option 2. This replaces the entire host folder rather than appending to it, so run every parser.

## Settings

**`/etc/theramin.conf`** contains the settings. Menu 5 → `e` edits the file and applies changes.

```bash
TH_CASES_ROOT=/cases       # where new cases go by default; a case folder can be anywhere
TH_CASES_PORT=8780         # the case server's port
TH_CASES_BIND=0.0.0.0      # every interface; 127.0.0.1: this machine only (SSH tunnel)
TH_CASES_LOGIN=            # empty or caddy: user names and passwords over HTTPS (Caddy); token: the login link
TH_CASES_NAMES=            # more names for the case server's certificate, comma-separated (a DNS alias)
TH_RESOURCES_ROOT=         # what the machines share that isn't a case (empty: theramin-resources beside TH_CASES_ROOT)
TH_SOURCE_ROOT=/mnt/evidence       # where the source prompts start (empty: see below)
TH_EXTRACT_DIR=           # where zipped images are unpacked (empty: /var/tmp/theramin, see below)
TH_WORK_DIR=              # cases on a network share: hosts are processed on this local disk, then copied in
TH_WORKERS=4               # resources: written for the machine by the installer (see below)
TH_DUCKDB_MEMORY=40%
TH_CLICKHOUSE_RAM_RATIO=0.5
```

#### Cases and sources

**`TH_RESOURCES_ROOT`** holds what the machines sharing a cases folder share that is not a case, so the cases folder holds only cases: `repo.git` (the main server's Theramin, for its processors), `join/` (one-time join files), `machines/` (each machine's version) and `state/` (a processor's shared case state). Empty, the default, uses `theramin-resources` beside the cases folder (`/mnt/share/cases` -> `/mnt/share/theramin-resources`), which each machine finds from its own path to the cases folder: mount the share above the cases folder, not the cases folder alone. Set it when the folder is elsewhere; a processor then joins with `--resources DIR`. Before 2026-12-06 these were `.theramin-*` folders inside the cases folder. The first installation or root run of a newer Theramin moves them and reports it; `theramin doctor` warns while any remain.

**`TH_CASES_ROOT`** holds cases but cannot itself be a case: `/cases` is refused, while `/cases/new_case` is valid. Other folders can also be cases, except host folders containing `Triage-Timestamp-<HOST>.txt` or folders inside them; the prompt identifies their owning case. The processor restriction above still applies. Theramin records every case folder it uses in `/var/lib/theramin/cases.tsv`; the case server also serves these recorded locations (see [The case server](#the-case-server-every-case-all-the-time)).

**`TH_SOURCE_ROOT`** identifies the images and collections folder. Source prompts for options 2, 3 and 4 start there, allowing Tab completion from the first letters of an image name. When empty, the default, option 2 starts at `/mnt/image_mount/`; the others start with nothing. Below the menu title, "Image sources:" shows the folder in red if it is missing or its share (`/mnt/<name>`) is not mounted. Command-line `--source` does not use this setting.

**`TH_EXTRACT_DIR`** is where zipped disk images or Deflate64 collection zips, such as KAPE's, are unpacked before mounting. The unpacked copy is deleted after image processing. Empty, the default, uses `/var/tmp/theramin` on the local disk, avoiding share-based unpacking. It does not use `/tmp`, which is memory-backed tmpfs on many systems and cleared at boot. An image requires its unpacked size plus 1 GB free. If it fits only in the cases folder, Theramin reports this and unpacks there instead. Set another folder to use a larger local disk. The `THERAMIN_EXTRACT_DIR` environment variable overrides this setting. Doctor reports the folder, free space and whether it is a network share, and lists leftover `.theramin-extract-*` folders there and in the cases folder.

**`TH_WORK_DIR`** provides local workspace when cases are on a network share. Each host is processed in `<TH_WORK_DIR>/<case>/<HOST>`: parser output, uncompressed JSONL, `Normalized/` and the DuckDB build are written and host post-processing runs there. The finished host folder is copied into the case, preserving file times. Case post-processing then reuses `Normalized/` and the DuckDB file, loads ClickHouse and builds the summary. The share receives one finished copy, typically 0.2-0.4 GB per host, rather than every small write and flush. Measurements on a 1 Gb/s SMB share were: 1 GiB written in 0.9 s locally versus 9.4 s on the share; a small file in 0.02 versus 1 ms; a flushed write in 1 versus 12 ms. Empty, the default, processes directly into the case.

- The workspace is used only if it is on a different disk from the case and has at least 5 GB free. Below 5 GB, Theramin reports the shortage and processes directly into the case. A host needs a few GB during processing, more for a domain controller. Menu `c` offers local disks.
- If an existing case host folder contains option 4's evidence, files are copied over it, as when parsers write directly into it.
- The step report uses the case's run log, `<HOST>/theramin-run.log`; its first lines identify the work folder.
- **Failed copy:** If the share becomes unavailable, the host remains in the work folder. Post-processing reports FAILED, the command line exits 2, and the run log gives two commands to finish: `cp -r --preserve=timestamps` into the case, then `th_postprocess.py <case> --hosts <HOST>`.
- **Interrupted run:** A run stopped before copying leaves its host folder in the workspace. Processing the same source again replaces it; doctor lists leftover folders.

#### Resources

Automatic defaults apply when settings are empty: Theramin sizes resources from the machine on every run, including after a VM resize. These differ from the machine-sized values written by the installer. `th_postprocess.py` prints the resources in use (`resources: 4 CPUs, 7.7 GB RAM, normalize workers 4, DuckDB
memory 3.1 GB, ClickHouse up to 50% of RAM`).

**`TH_WORKERS`**

- Empty: one normalization process per CPU, up to 4.
- Explicit value: a number, such as `2` on a machine shared with other work.

**`TH_DUCKDB_MEMORY`**

- Empty: the RAM left after ClickHouse, less 10% of total RAM, giving 40% with the default ClickHouse share. Without ClickHouse on this machine, DuckDB uses its own 80% default.
- Explicit value: an absolute limit, such as `6GB` or `512MB`, or a percentage such as `40%`. Absolute limits remain fixed after a RAM resize; percentages follow the machine's RAM.

**`TH_CLICKHOUSE_RAM_RATIO`**

- Empty: 0.5, or half the RAM.
- Explicit value: 0.1 to 0.9. DuckDB's automatic share follows it: 0.9 minus the ratio, with a minimum of 20%.

A new installation writes all three settings into `/etc/theramin.conf` based on the machine's CPUs and RAM. Existing values are retained; missing keys receive machine-sized values. The installer's final output lists every setting, its effect on this machine, and whether it was set or retained. Its sizing rules are:

- **TH_WORKERS:** One per CPU, up to 4 (the highest measured), or 2 with less than 4 GB RAM. This is a fixed count; after changing VM CPUs, run `sudo theramin configure` (menu `c`).
- **TH_CLICKHOUSE_RAM_RATIO:** About 6 GB for ClickHouse, expressed as a share from 0.3 to 0.5: 0.5 up to 12 GB, 0.4 at 16 GB, and 0.3 from 20 GB. ClickHouse needs a few GB to load a large host; DuckDB uses the remainder for the summary.
- **TH_DUCKDB_MEMORY:** The remainder after ClickHouse, less 10% of total RAM, expressed as a percentage: 40% with a 0.5 ratio, or 60% with 0.3.

> [!NOTE]
> The installer-written memory values are shares and follow RAM changes when a VM is resized; an explicitly configured absolute DuckDB limit does not. DuckDB's limit applies to post-processing and the case server. Menu option 5 → `e`, or the next installer run, writes a changed `TH_CLICKHOUSE_RAM_RATIO` into ClickHouse's `config.d/theramin.xml` and restarts ClickHouse. Invalid values are reported and automatic sizing is used. The installer writes the configuration file once and retains it afterwards.

## The menu

Start the menu with `sudo theramin`. Under the title, "Forensic Triage and Case Server", it shows the case server's address when running (`Case Server: http://192.168.1.20:8780/`) or its stopped status, the image sources folder, the cases folder and the settings file. It also counts deleted cases whose ClickHouse rows or case server state remain; option 8 removes these remnants.

> [!NOTE]
> Option numbers remain stable between versions. New options receive letters, as **d** did, so existing instructions and workflows keep the same numbers.

**Cases**

- **1 — New case:** Creates a case folder and asks for its name and summary.

**Add evidence to a case**

- **2 — One system:** Processes one source through every parser, post-processing and the case summary.
- **3 — Several systems:** Processes every source under a folder, in sequence, into one case.
- **4 — Other evidence:** Adds IIS logs, memory images, MemProcFS JSON or THOR results to a host.

**Work with cases**

- **5 — Case server:** Starts, stops or restarts the case server and manages its users and shared AI model (**a**; see [Choosing the LLM](#choosing-the-llm)). **p** adds a processor (`theramin add-processor`; see [ClickHouse across machines](#clickhouse-across-machines)). Shows the server's address and cases.
- **6 — Re-run post-processing:** Normalizes again where needed, rebuilds DuckDB, reloads ClickHouse and rewrites the summary.

**Housekeeping and other tools**

- **7:** Unused, to preserve the other option numbers.
- **8 — Remove cases:** Cleans up deleted cases; deletes, purges or unloads a case; removes one host; lists cases the server cannot read.
- **x — Export or import a case or one host:** Runs `theramin case export`, `import` or `verify`; see [A case as one file](#a-case-as-one-file-export-and-import).
- **l — Leads (Ask AI):** Runs `theramin playbook CASE`. An AI model (LLM) explains the leads found and scored during processing. Configure the case server's shared model first with option 5 → a; see [Choosing the LLM](#choosing-the-llm). The menu asks for the case and lowest score to explain. Ctrl-C stops the run, not Theramin; selecting the option again resumes it. See [Leads](#leads-what-each-hosts-alerts-add-up-to).
- **c — Configure this machine:** Runs `theramin configure`; see [Configuring this machine](#configuring-this-machine-theramin-configure).
- **s — Disk space:** Runs `theramin space`; see [Disk space](#disk-space-theramin-space).
- **d — Check the installation:** Runs `theramin doctor`; see [Checking the installation](#checking-the-installation-theramin-doctor).
- **u — Update Theramin:** A processor's menu only. Runs `theramin update`, moving to the main server's published version; see [ClickHouse across machines](#clickhouse-across-machines).

**1, New case.** Creates a folder under `TH_CASES_ROOT` by default, or elsewhere, and asks for an optional case name and summary describing the incident and scope. These are stored in `<case>/case_info.json` and displayed at the top of the summary's Overview. Selecting an existing case folder edits these fields and offers to rebuild its summary. The selected folder becomes the default for options 2 and 3.

**Editing the Case card in the browser.** A summary served by the case server has **Edit case information** on the Overview's Case card. It edits the name, number, examiner, client, incident date, summary, points of contact and notes.

The case server never writes to case folders. Saves go to the case's state folder (`/var/lib/theramin-cases/state/<case>/case_info_edits.json`, or the shared state's equivalent), with each field's value, edit time and login name behind Caddy. Changes appear immediately for everyone opening the page. The next post-processing run, through option 6 or adding a host, writes them to `case_info.json` for the menu, exports, bundles and offline summary. Until then, `th_case_info.py --get` and option 1 already show the edits, and every write to `case_info.json` merges them first. An edit made after the file's last change wins; a later option 1 change overrides an older browser edit. Status, retention, legal hold and archive fields cannot be edited in the browser.

**A case's folder name is its identity, and must be unique.** ClickHouse stores rows under the folder name; the case server uses it for state, including the IOC list, Ask log and saved reports. Two folders with the same name would share search results and state. Processing either would replace the other's rows for hosts present in both.

Every case-folder prompt—options 1–4 and 6, `theramin process|collections --case`, and memory jobs—rejects a name already used by another case in `/var/lib/theramin/cases.tsv` or `TH_CASES_ROOT`. Recorded deleted cases still reserve their names until purged with option 8 → 3. Use names unique across years and servers, such as `2026-044-acme`. The case name entered in option 1 is only the summary title. `theramin doctor` lists existing clashes created before this check.

**Lifecycle fields** are stored in `case_info.json` and set with `th_case_info.py`, not option 1:

- `status`: active, closed or archived; empty means active.
- `owner`.
- `parties`: who received access, and since when.
- `keep_until`: a date.
- `legal_hold`: yes or no.
- `archive`: the archived copy's location, written by `theramin case archive`.

For example:

```bash
sudo th_case_info.py /cases/2026-044-acme --set status=closed keep_until=2027-12-31 \
    "parties=Acme legal counsel (J. Doe), since 2026-11-18"
```

Populated fields appear on the summary's Overview. Option 5 lists non-active status, legal hold and retention date beneath the case. It shows "not in search yet" for a case with hosts but no ClickHouse rows, for example one processed on a machine loading its own ClickHouse or not yet post-processed; option 6 loads it on this machine. Option 8 refuses to delete or purge a case on legal hold. Use `--set legal_hold=no` to lift the hold.

**2, One system.** Accepts one source. The prompt starts at `TH_SOURCE_ROOT`, or `/mnt/image_mount/` if unset:

- A mounted image or collection folder.
- **An image file or disk device**, mounted by Theramin; see [Image files](#image-files-options-2-and-3).
- **A zip** containing a collection or image.
- **A folder holding one** of these, such as an evidence folder containing one E01, VMDK or zip.

Any path that is not itself a Windows volume goes through the source detector (`theramin detect`). It opens the single source found, lists multiple sources with instructions to use option 3, or explains why none was found, such as a VMDK extent without its descriptor. Theramin then asks for the case folder (for example, `/cases/MYCASE`), runs every parser, post-processes and writes the case summary.

**3, Several systems.** Processes every source under a folder in sequence into the same case: disk images of any format, zipped collections, zipped images and extracted collection folders. See [What a source can be](#what-a-source-can-be-options-2-and-3). Each host folder takes the computer name from its SYSTEM hive. If another source has already created that host name, matched without regard to case, subsequent sources use `<HOST>-2`, then `<HOST>-3`. This distinguishes, for example, two images of one computer.

On a repeat run after interruption or after adding images, option 3 **skips sources already in the case**. A source qualifies when its last run in a host folder's `Triage-Timestamp-<HOST>.txt` completed for that source and `<HOST>.duckdb` exists. Identity consists of the containing folder's name, the source's name and, for a file, its size, recorded as `Source id:`. It does not use the full path, so another machine can recognise the same image at a different mount location.

A run also skips sources currently being processed on this machine or another sharing the case. Before mounting a source, it claims it through a file in `<case>/.theramin-claims/`, removed when that source finishes. Multiple machines can therefore process the same source folder without taking the same image. The run ends with a list.

`theramin collections --again` reprocesses finished sources. Reusing a host folder for its own source—after an incomplete run or with `--again`—empties the entire host folder first, like option 2's `--overwrite`. Nothing from the earlier run remains, including evidence added through option 4.

**4, Other evidence.** Adds evidence other than disk images to a host folder. Enter the disk host's name to join its records; matching ignores case, so `host1` joins `HOST1`. Choose a type:

| 4 → | Type |
|---|---|
| **1** | IIS and HTTP.sys logs: a folder of log files and a date range |
| **2** | Memory image: MemProcFS runs in the background, then imports it; see [Memory images](#memory-images) |
| **3** | Existing MemProcFS forensic JSON: the `forensic/json` folder |
| **4** | THOR / THOR Lite scan results; see [THOR scan results](#thor-scan-results) |
| **5** | Firewall, VPN, proxy and syslog logs of any make, into the Network host, or a system's own logs into that host; see [Network and device logs](#network-and-device-logs-th_log_profilepy-and-th_log_loadpy) |
| **j** | List memory jobs or stop one |

Memory pages are written to `<case>/CaseMemory.html`.

**5, Case server.** The `theramin-cases` service, on port 8780, serves the case summary, search, pivots, saved queries and Ask page for every case in `TH_CASES_ROOT` and every case folder Theramin has used elsewhere. When running, option 5 shows its addresses above the status. Below, it lists every created or processed case with hosts, rows, creation date and folder, including deleted cases still recorded.

| 5 → | Action |
|---|---|
| **1** | Start the server, enable it at boot and print its addresses |
| **2** | Stop the server and disable it at boot |
| **3** | Restart the server |
| **u** | Add users, set new passwords or remove users (`sudo theramin users`); shown only behind Caddy |
| **e** | Edit `/etc/theramin.conf` and apply the change |

See [The case server](#the-case-server-every-case-all-the-time).

**6, Re-run post-processing.** Normalizes a case or one host folder again where needed, rebuilds its DuckDB file, reloads ClickHouse and rewrites the case summary.

**8, Remove cases.**

- **1 — Clean up deleted cases:** Removes remaining ClickHouse rows or case server state for folders deleted with `rm -rf` or by hand. Enter `yes` to remove all, or specify names. See [Cleaning up deleted cases](#cleaning-up-deleted-cases).
- **2 — Delete a case:** Removes its folder, ClickHouse rows and case server state. Option 5 continues to list it as deleted.
- **3 — Purge a case:** Deletes the case as above, plus its memory job folders and entries in `/var/lib/theramin/cases.tsv`, leaving no case record in Theramin.
- **4 — List unreadable cases:** Lists cases the case server cannot read, with fixes.
- **5 — Unload a case:** Removes ClickHouse rows and case server state—Ask log, LLM permission, IOC list and saved reports—but keeps the folder. Option 6 reloads the case data.
- **6 — Remove a host:** Removes its folder, ClickHouse rows and part of the case summary, then rebuilds the summary. Other hosts remain. See [Removing one host](#removing-one-host).

Choices 2, 3 and 5 accept a case folder or name, require typing the name for confirmation and need ClickHouse. They refuse while post-processing, a process or a memory job uses the case.

### Configuring this machine: theramin configure

`sudo theramin configure` (menu **c**) sizes Theramin for the current machine and sets its folders without running the installer or requiring internet access. Use it for a prepared Theramin VM moved to different hardware, or after changing a VM's CPU count or memory.

1. **This machine:** Shows CPUs, memory, VM status, where ClickHouse runs and, when different, the hardware Theramin was last sized for.
2. **Memory and CPU:** Shows `TH_WORKERS`, `TH_CLICKHOUSE_RAM_RATIO` and `TH_DUCKDB_MEMORY`, their current and suggested values, their allocations in GB and the reasons for the suggestions; see the [rules](#resources). Enter accepts the suggestions, `k` keeps current values and `e` prompts for each value.
3. **Folders:** Sets **image sources** (`TH_SOURCE_ROOT`), **cases** (`TH_CASES_ROOT`), **zipped-image extraction** (`TH_EXTRACT_DIR`) and the **work folder** (`TH_WORK_DIR`). The work folder must be on a local disk and is for cases stored on a share. Lists mounted disks and shared folders—individual VMware shares, network shares and USB disks—with free space. Suggests a local disk with at least 50 GB free for cases, otherwise the disk with the most free space; suggests the local disk with the most free space for extraction. Enter a number or path, press Enter to keep a value, or enter `-` for none. Unmounted disks are listed with mount commands, but Theramin mounts nothing here. It creates a missing cases folder and rejects one that is not writable.
4. **Confirmation:** Confirms all changes once and saves the old configuration as `/etc/theramin.conf.bak`. A changed ClickHouse memory share is written to `config.d/theramin.xml`, then ClickHouse restarts. A running case server also restarts. Cases in an earlier cases folder remain there and stay listed by the server.

Theramin records the CPU count and memory it was sized for in `/var/lib/theramin/hardware`; the installer does the same when writing these settings. A different CPU count or memory differing by more than 10% produces a red **Resources** line in the menu and a doctor warning.

```bash
sudo theramin configure                       # the questions, as menu c
sudo theramin configure --yes                 # this machine's suggestions, no questions
sudo theramin configure --yes --cases-root /data/cases --source-root /mnt/hgfs/Images --extract-dir -
theramin configure --check                    # exit 1 when not sized for this machine (no root needed)
```

`--yes` accepts suggested memory and CPU values but changes only folders explicitly supplied, including `--work-dir DIR`. A value of `-` clears the source, extraction or work folder. For a VM image, run `sudo theramin configure --yes` once at first start, manually or from a script, or leave configuration to the first menu user. The red line indicates when it is needed.

### Disk space: theramin space

`sudo theramin space` (menu **s**) reports disk usage without changing anything.

**Disks.** Lists every disk Theramin writes to: the cases folder, case folders elsewhere, ClickHouse, zipped-image extraction, memory jobs, case server state and `/tmp`. Shows size, used space, free space and contents. Below 20 GB free or at 90% used, the display is yellow; below 5 GB free, red.

**Cases.** Lists case folders largest first, broken down by:

- **Evidence:** Zips copied from each disk, in `Artifact/`.
- **Parsed:** Parser output.
- **Normalized** and **DuckDB:** Built from parsed output by post-processing; option 6 rebuilds both.
- **Other:** Summary pages, case information and reports.
- **ClickHouse:** The case's data parts when the table is partitioned by case. For a table not yet split, this is an estimate based on the table size divided by rows; see [Search](#search-clickhouse).

Sizes represent disk space used, as counted against free space, not file length. On a compressing share such as ZFS, this can be less than file length.

**Could be freed.** Lists each item with the option or command to remove it: deleted cases' ClickHouse rows and server state (option 8); a case-wide DuckDB file superseded by every host's own file; extracted zipped images from ended runs; finished memory job folders (`theramin memory clean`); and deletes ClickHouse is still applying.

### Checking the installation: theramin doctor

`sudo theramin doctor` (menu **d**) checks Theramin's dependencies without changing the installation. As root, it creates and removes one hidden test file in the cases folder because a share's permission bits may not reflect actual write access. It exits 1 if any check fails. Each check occupies one line:

| Result | Meaning |
|---|---|
| **ok** | No issue |
| **note** | Information only |
| **warn** | Something will be missing or slow |
| **FAIL** | A run or the case server will not work |

Warnings and failures explain the effect and fix. Checks cover:

- **Versions:** Theramin and theramin-core, importable in `/opt/venv`.
- **Settings:** Settings file; cases folder write access, free space and placement on a Windows drive under WSL; `TH_SOURCE_ROOT`; resource settings, naming invalid values.
- **Parsers:** Every `th_` command the script runs, yarp's venv, evtx_dump, Hayabusa and its rules and their age, BitsParser, secretsdump.py, fd, jq, gawk and fdupes.
- **Images, zips and memory:** losetup, partx, blkid, ntfs-3g, ewfmount, affuse, qemu-nbd and the nbd module, bdemount, lvs and dmsetup for LVM in Linux images, UAC, fuse-zip, 7z, `/dev/fuse`, MemProcFS and systemd-run. Missing dependencies identify the source types affected.
- **ClickHouse:** Whether it answers; free disk space against its largest data part, which a host reload rewrites; pending deletes; package hold; and whether `TH_CLICKHOUSE_RAM_RATIO` is applied.
- **Case server:** Running and answering status, boot configuration, settings file, reachability through the network, ufw and WSL NAT, and unreadable cases.
- **This machine:** CPUs, RAM and free space in `/tmp`.
- **Left behind:** Another Theramin suspended with Ctrl+Z; recorded mounts from ended runs; anything mounted at `/mnt/image_mount`; extracted zipped images; failed memory jobs; deleted cases' ClickHouse rows and state.

Without root, it runs all checks except case server read access and the ClickHouse configuration file.

### Cleaning up deleted cases

> [!WARNING]
> Deleting only a case folder (`rm -rf`) leaves its ClickHouse search rows, their disk usage and its case server state. Option 8 → 1 finds and removes these remnants.

A case counts as deleted only when none of its folders exists. Theramin records every case folder used by options 1, 2, 3, 4 and 6 in `/var/lib/theramin/cases.tsv` and also checks `TH_CASES_ROOT/<name>`. Cases stored elsewhere are therefore not mistaken for deleted cases. A recorded folder on an unmounted share (`/mnt/<share>/...`) is marked "not checked" and never removed.

From a shell, `th_clickhouse.py cases --where /cases` lists them. `th_clickhouse.py remove <name> [--folders HOST ...]` removes a case's rows or only selected host folders' rows, using `ALTER TABLE DELETE`, which gives the space back at once. The ClickHouse case name is the folder name: same-named case folders under different roots share rows.

### What a source can be (options 2 and 3)

Both options identify contents by their first bytes, not their names.

**Windows folder.** A folder with `Windows\System32\config`, or `$MFT` beside `Windows`, can be an extracted KAPE/CyLR collection, mounted image or copied volume. It is read in place without mounting.

**Disk image.** Supported sources are E01/Ex01; AFF; VHD/VHDX, including KAPE/CyLR containers; VMDK; VDI; QCOW2; and raw images. Raw can be an MBR/GPT disk, an NTFS volume or a separately imaged Linux volume: ext2/3/4, XFS, btrfs or an LVM physical volume. Split `.001` images are included.

VMDK support covers a descriptor with extents—ESXi's `-flat.vmdk`, split `-s001`/`-f001` disks—or a monolithic file, such as an OVF export's streamOptimized disk. Supply the export folder or its `.ovf`, which names its disks. A snapshot chain is read through its newest snapshot.

Images are mounted read-only as described under *Image files* below and require root. Linux images are collected with UAC; see [Linux disk images](#linux-disk-images).

**Mounted Linux root.** A Linux system root with `etc/passwd` and `usr/`, mounted by hand, is collected in place with UAC's offline profile and then read as a UAC collection. See [Linux disk images](#linux-disk-images).

**Zipped Windows collection.** A zip with `C/Windows/...` or `Windows/...` at its top, such as zipped CyLR or KAPE output, is mounted read-only with `fuse-zip -r`, without extraction. **KAPE zips** use Deflate64 throughout: fuse-zip can list but not read them. These are extracted with 7z, using the zipped-image extraction folder, space check and cleanup. Without fuse-zip, every zipped collection is extracted this way; Ubuntu 26.04 has no fuse-zip package.

**UAC collection.** A Linux or other Unix collection is recognised by `uac.log` beside `[root]/`, `bodyfile/` or `live_response/`, or by a UAC tar, tar.gz or zip with `uac.log` as its first member. Folders are read in place. Archives use the zipped-image extraction folder, space check and cleanup, excluding device files and links pointing outside the extracted folder. The Linux steps then run; see [Linux systems: UAC collections](#linux-systems-uac-collections).

**Zipped disk image.** The image and required files—VMDK extents and parents, or split segments—are extracted before mounting. Extraction uses `TH_EXTRACT_DIR` or the `THERAMIN_EXTRACT_DIR` environment variable, otherwise `/var/tmp/theramin`, with the cases folder used if the image does not fit there. The hidden `.theramin-extract-<pid>.*` folder is removed after that image and on exit. Extraction is refused unless the destination disk has the image's size plus 1 GB free.

Option 3 searches four folder levels deep, processes every source found and finishes with a list of unprocessed sources. During discovery, it shows each source and the number of folders and files searched. It opens only likely source files: names resembling images, zips or archives, including split images and EWF segments, or files of at least 16 MB, allowing raw images with any name. Documents, tools and logs are not read; this allows searches of large mixed shares in seconds to a minute.

Files and zips containing no evidence—no Windows volume, disk image or collection, such as zipped tools, samples or reports—are grouped into one final note with a count and a few examples. They do not count as unprocessed sources; `theramin detect FOLDER` lists them all.

A file link is read under the link's name. Place links to the VMDK's extents and parent, or an E01's later segments, beside it: dependencies are resolved beside the supplied path. Folder links are not followed and are listed with their targets; broken links are not followed either. Option 2 accepts one source; if a folder holds several, it lists them and directs the user to option 3.

**7z archives** (`.7z` or the first `.7z.001` part of a split archive) can contain a collection, disk image or UAC collection. Detection uses the names listed by `7z l`, reading only the index, which is quick even for solid archives. A solid archive cannot be mounted, so each archive is extracted to the extraction folder, as with KAPE Deflate64 zips, and deleted after the host finishes. It requires free space equal to its contents; `theramin detect` shows this size. Once extracted, an image is selected by its first bytes. The 7zip package is required and installed by the installer.

**Not read**; these sources are listed with a reason:

- Password-protected zips and 7z archives, which must be extracted first, and zips containing only other zips.
- L01 logical evidence files.
- OVA files, which are tar archives of OVF exports. Extract with `tar xf` and supply the folder.
- Later split-image or E01 segments, read through the first segment; VMDK extents named by a descriptor and snapshot bases; ESXi `-ctk.vmdk` change-tracking files.
- Theramin case folders, whose `Artifact/*.zip` also contain Windows trees, and hidden folders.

Other files are skipped quietly.

> [!TIP]
> Inspect a path without processing it with `theramin detect PATH`. Add `--json` for every detail.

### Linux systems: UAC collections

[UAC](https://github.com/tclahr/uac), Unix-like Artifacts Collector, collects a running Linux system or a mounted image using `--mount-point`. Its output includes `uac.log`, `[root]/` with system files at their original paths and modified times, `bodyfile/bodyfile.txt` with every file's stat, and `live_response/` with command output.

Supply the tar.gz, zip or extracted folder to option 2 or 3, or to `theramin process` or `theramin collections`. The host name comes from `uac.log`; option 2 accepts a `--host` override. The following steps replace Windows processing.

An offline collection (`uac -p offline --mount-point M`) has no `live_response/`, and its bodyfile prefixes every path with `M`. Processing reads `M` from `uac.log` and records the image's own paths. `linux:collection` reports `offline` and omits uac.log's CPU and memory, which describe the machine running UAC. Without `systemctl` output, a unit is `enabled` only when named by a `*.wants` or `*.requires` link; other units have no state.

**System, accounts and sudo — `th_linux_system_parser.py`**

- `linux:collection`: UAC version, host, OS, time zone, start and end from uac.log.
- `linux:system`: OS release, kernel, host name and time zone.
- `linux:account`: One per passwd entry, with uid, shell, groups, admin groups and password state and hash type from shadow. The hash itself is never written.
- `linux:account_event`: Password last-changed and account-expiry dates for accounts that can log in. Precision is one day because shadow stores no time.
- `linux:sudo_rule`.

**Logins — `th_utmp_parser.py`**

Reads wtmp, btmp and utmp as `utmp:login`, `:logout`, `:boot`, `:shutdown`, `:runlevel`, `:failed_login` and `:logged_in`, with user, terminal, host and address. Reads lastlog as `lastlog:last_login`. Supports 64-bit glibc's 384-byte records, checked against `utmpdump`.

**Cron, systemd, startup files and SSH keys — `th_linux_persistence_parser.py`**

Produces:

- `linux_persistence:cron_job` from /etc/crontab, /etc/cron.d and users' crontabs.
- `anacron_job`, `cron_script` and `at_job`.
- `systemd_unit` for every unit, including Exec lines, user, location—the administrator's /etc or a package's /usr/lib—and enabled state.
- `rc_local`, `ld_preload`, `environment`, `profile`, `user_profile`, `motd_script`, `udev_rule`, `autostart`, `kernel_module` and `init_script`.
- `ssh_authorized_key` with type, SHA256 fingerprint in `ssh-keygen -l` format, comment and options such as `command=`.

**Live processes and network — `th_linux_live_parser.py`**

Runs only on live collections. Offline collections have no `live_response/` and report "nothing found".

`linux:process` records each pid with:

- User from `/proc/<pid>/status`'s uid, avoiding ps's truncation of long names; parent; start time from ps's `lstart`, interpreted in uac.log's time zone and used as the record time.
- Name, program from `/proc/<pid>/exe` with "(deleted)" kept separate, command line, working folder, and program MD5 and SHA-1.
- Selected environment variables: LD_PRELOAD, LD_LIBRARY_PATH, SSH_CONNECTION, SSH_CLIENT, SUDO_USER, SUDO_COMMAND, HISTFILE, PWD, USER and LOGNAME.
- Kernel-thread markers and pids missing from `ps`, from UAC's hidden_pids_for_ps_command.txt.
- Notes for temporary-folder or memory-backed (memfd) programs, file-running processes named like kernel threads, LD_PRELOAD outside system libraries and deleted programs.

`linux:connection` records each socket from `ss -tanp` and `ss -uanp`, falling back to `netstat -anp`: protocol, state, local and remote addresses and ports, interface, holding processes and listening status. Its time is the collection start.

Validation on a live Ubuntu 24.04 collection compared every socket against `/proc/net/tcp`, `tcp6`, `udp`, `udp6` and netstat; every parent pid against `/proc/<pid>/status`; and start times against `/proc/<pid>/stat`, using one boot time to the second.

**Live packages, storage, containers and network settings — `th_linux_live_parser.py` (live_config.py)**

- **Packages:** `linux:package` reads dpkg -l, or `/var/lib/dpkg/status` for an image, the database used by dpkg -l. These produced the same rows on a real Ubuntu 24.04 system. Also reads rpm -qa with each package's install time and snap list. A dpkg package's time is the bodyfile time when dpkg last wrote `/var/lib/dpkg/info/<name>.list`: installation or an upgrade that changed files. On a real Ubuntu 24.04 system, 1,701 of 1,812 packages were within 2 minutes of the dpkg.log line. Snap time comes from its `.snap` file.
- **Package checks:** `linux:package_check` reads dpkg -V and rpm -V -a. Records each missing installed file or difference from package metadata, including whether it is a configuration file. Differences use rpm(8)'s size, mode, digest, link, user, group and time flags.
- **Storage:** `linux:mount` from findmnt -J and `linux:block_device` from lsblk -J and lsblk -f -J.
- **Containers:** `linux:container` from docker and podman inspect: name, image, command, creation time, state, privileged status, mounts, published ports, network and process mode, and added capabilities. Also `linux:container_change` from docker diff and `linux:container_image` from image ls. Checked against Docker 29.10.1 output.
- **Network settings:** `linux:interface` from ip addr show; `linux:route`; `linux:neighbor`; `linux:firewall_rule` from iptables -L -v -n and -t nat, including each chain's policy and rules; `linux:firewall_ruleset` from nft list ruleset as text; and `linux:dns` from each interface's servers in nmcli device show and /etc/resolv.conf when collected. The latter is often a link to systemd-resolved's runtime stub.

**Shell history — `th_shell_history_parser.py`**

Writes one `shell_history:<shell>` record per command from each home folder and `/` itself. `/.bash_history`, written by a shell with no home, has no recorded user. Reads bash, using `#<epoch>` lines when HISTTIMEFORMAT was set; zsh extended-history times; fish; sh/ksh/ash; and python, mysql, psql, sqlite3, redis-cli, node and less. Commands without their own time remain untimed.

**Logs (/var/log) — `th_log_load.py --host`**

Loads every text log into `<HOST>/Logs/` using [Network and device logs](#network-and-device-logs-th_log_profilepy-and-th_log_loadpy). Times without a zone use the collection's time zone. Each syslog file's year comes from its modified time with `--year-from-mtime`; a month after the file's own month belongs to the previous year. Binary logs, including the systemd journal, wtmp, btmp and sysstat, are listed and skipped by this step.

**systemd journal — `th_journal_parser.py`**

Writes `journal:entry` records from `/var/log/journal` and `/run/log/journal` using the processing machine's `journalctl`. Compact journals written by systemd 252+ require systemd 252 or newer; Ubuntu 24.04 has 255, and `theramin doctor` warns about older versions.

Journal records cover only times not already covered by text logs, since rsyslog also writes nearly every journal entry there. An entry is omitted when its time falls within a relevant text log's first-to-last-line span:

- auth and authpriv: auth.log or secure.
- cron: cron and syslog.
- mail: mail.log or maillog and syslog.
- kernel: kern.log and syslog or messages.
- auditd: audit.log.
- Other entries: syslog or messages.

Within 5 seconds of a span's edge, an entry is omitted only if the same line exists in the file. Remaining entries include the first boot before rsyslog started, times before the oldest rotated log and all entries on systems without rsyslog, such as Fedora, Debian 12 and Arch. A few journal-only entries, such as kernel lines rsyslog never received, are omitted with the rest of their span.

The step writes at most 5 million newest entries, controlled by `--max-records`, matching the Logs step's per-source cap. Its status line reports how far back they reach. Each record has the Logs step's syslog fields—host, program, pid and message—so Logs & SSH can read SSH logons and sudo commands. Journal-specific fields under `journal.*` include unit, program path, command line, uid and user name from passwd, boot, transport, priority and facility.

On a real Ubuntu 24.04 collection of 152,456 entries over four weeks, 93% of syslog and auth.log lines matched a journal entry to the second and byte for byte. The rest were the same entries rewritten by rsyslog, for example control characters as `#011` or "message repeated N times". The journal added 853 first-boot entries from before rsyslog started.

**File system timeline — `th_bodyfile_parser.py`**

Writes `linux:file` per bodyfile line: path, link target, inode, mode, owner and size. Modified time is the record time; access, change and birth times go in `data`. A value of 0 means no time, such as birth time on squashfs.

Record times are UTC. Records without their own time, such as unit files or cron jobs, use the file's modified time, labelled "File Modified". Linux hosts have their own summary pages; see [Linux and network-log pages](#linux-and-network-log-pages). auditd's `audit.log` is loaded with the logs, including each record's time and fields, and has its own Audit log (auditd) page.

#### Linux disk images

Option 2 or 3 accepts a Linux disk image—E01, VMDK, raw and the other Windows image formats—or a Linux system folder mounted by hand. Theramin collects it with UAC, then runs the Linux steps above.

1. **Read-only system tree.** As root, mounts the system at `/mnt/image_mount`. The root file system is the volume or btrfs subvolume, such as `@`, containing `etc/passwd` and `usr/`. Other volumes follow the image's `/etc/fstab`, for example `/boot`, `/var`, `/var/log` and `/home`, if the target folder exists in the image. Matching uses UUID, LABEL, PARTUUID, an LVM path or a first-disk partition number. Swap, network, memory and bind entries are skipped, as are mount points escaping the image through `..` or a folder link. Each volume and destination is listed. For two Linux systems on one disk, option 2 asks which to use; option 3 takes the first.
2. **No journal or log replay.** Mounts ext3/ext4 with `noload`, XFS with `norecovery,nouuid` and btrfs with `nologreplay`, together with `ro,nodev,nosuid,noexec`. An image acquired from a running system can therefore mount without writes.
3. **LVM.** Maps each linear logical volume read-only from volume-group metadata as `/dev/mapper/theramin<PID>-<vg>-<lv>`. LVM runs `--readonly`, limited to image devices. The processing machine's volume groups are never scanned or changed, and matching group names still work, such as an image's `ubuntu-vg` on an Ubuntu host. Thin, RAID, striped and snapshot volumes, and volumes whose physical volume is absent from the image, are named and skipped.
4. **UAC collection.** Runs `uac -p offline -m /mnt/image_mount -s linux`. The host name, also used for the host folder, comes from `etc/hostname`, Red Hat 6's `etc/sysconfig/network` or SUSE's `etc/HOSTNAME`. For option 2, collection begins only after the case folder, "overwrite?" prompt and ClickHouse choice are settled, so no further questions follow. Option 3 already has its case. UAC writes a tar.gz to the extraction folder, then extracts it there. This uses zipped-image handling and `TH_EXTRACT_DIR`, with a free-space check of twice `/var/log`'s size plus 1 GB. Measured UAC times were 131 s on a 20 GB CentOS 7 image and 332 s on a 60 GB image. One progress line shows elapsed time and the current artifact, such as `[042/151] system/suid.yaml`, followed by "Creating the output file...". The image is released once extraction finishes. The collection is removed after host processing; only host output is retained, as with other images.

### Memory images

Option 4 → 2, or `sudo theramin memory start --image IMG --case DIR --host NAME [--registry]`, starts a **memory job**. MemProcFS forensic mode runs as a separate background service, `theramin-memory-<job>`, leaving the menu available and allowing concurrent disk-image processing. On completion, the job imports forensic JSON into `<case>/<HOST>/Memory/` and post-processes that host. Use the disk image's host name to combine memory and disk records.

- **Monitor:** The menu title counts running jobs. Option 4 → `j` or `theramin memory status` lists each state: scanning N%, importing, post-processing, done, or failed with a reason. Logs are in `/var/lib/theramin/memory-jobs/<job>/log`, also available through `journalctl -u theramin-memory-<job>`.
- **Stop and clean:** Use option 4 → `j` → `s` or `sudo theramin memory stop <job>` to stop one. `sudo theramin memory clean` removes finished job folders without removing imported case records.
- **Retained evidence:** MemProcFS JSON is zipped as `<HOST>/Artifact/MemProcFS-json.zip`, about 6 MB for a 9 GB dump.
- **Resources:** MemProcFS has lower CPU and disk priority and a memory cap of half the machine's RAM. On 4 CPUs with 7.7 GB RAM, a 9 GB Windows 10 x64 dump took 54 s, 1.05 GB memory and about 3 CPUs. Import took 15 s and under 1 GB. Two concurrent jobs took 74–79 s each. Larger dumps take longer, primarily in CPU time.
- **Post-processing lock:** Only one `th_postprocess.py` run proceeds at a time on a machine. It waits for image processing, another memory job or option 6 to finish post-processing, printing "waiting: another post-processing run is going". Parsing can overlap. `--no-lock` bypasses this wait.
- **Symbols:** Online, MemProcFS fetches Microsoft debug symbols for the image's kernel; offline, it falls back to partial symbols. The summary's symbols page lists files needed by each host.
- **Existing output:** Option 4 → 3 directly imports the `forensic/json` folder from a dump already processed elsewhere by MemProcFS.

### THOR scan results

Option 4 → 4 imports a [THOR](https://www.nextron-systems.com/thor-lite/) or THOR Lite JSON scan. Each finding becomes a record with rules, score, file hashes and matched strings. The summary's Alerts page groups findings by rule alongside Hayabusa alerts, with engine "THOR".

- **JSON v2 required:** Run with `--jsonfile NAME --jsonv2`. Without `--jsonv2`, THOR 10.7 writes v1, which is refused. Without a Forensic Lab licence (`--lab`), the following approximates a scan of a collection folder or mounted image. `-a Filescan` prevents scanning the processing machine's processes:

  ```bash
  ./thor-lite-linux-64 -a Filescan --intense --norescontrol --cross-platform --jsonfile scan.json --jsonv2 -p <folder>
  ```
- **Host assignment:** THOR identifies the machine running the scan, not the scanned system. A scan of a collections folder containing CyLR/KAPE folders or zips is split by the first folder below the scanned folder. Each collection becomes a host named after its folder, with `DESKTOP-1.zip` becoming `DESKTOP-1`. It joins an existing case host of that name, ignoring letter case. Scanning one system with `C/` or `Windows/` directly in the scanned folder prompts for a host name. Hosts and finding counts are shown before any writes.
- **Excluded findings:** Findings about the scanning machine's processes and connections are omitted and counted on screen.
- **Paths and times:** `<collection>/C/Windows/...` becomes `C:\Windows\...`; archive-contained files retain the archive path. The finding time is the file's modified time, the log's for LogScan or the dump's for DumpScan. THOR's line-writing time is retained as `scan_time`.
- **Level:** Scores of 80 and above are high, 60 medium and 40 low. THOR's original level is retained as `thor_level`.
- **Output:** `<HOST>/Detections/THOR/thor_<HOST>_<scan ID>.jsonl`; importing the same scan replaces it. Each host also receives a `thor:scan` record with version, arguments, signature database and features disabled in Lite. `thor:skipped` records identify archives THOR stopped traversing.

> [!IMPORTANT]
> THOR Lite is licensed for non-commercial use. Nextron's THOR is required for paid work or third-party networks.

### Network and device logs: th_log_profile.py and th_log_load.py

`th_log_profile.py` inspects folders of firewall, VPN gateway, proxy and syslog files from devices that were not imaged, of any make. It reports each log type's contents before loading anything into a case. `th_log_load.py` loads them into the **Network** pseudo host, `<case>/Network/`: one host folder with its own DuckDB file, search and summary section, regardless of device count. Option 4 → 5 runs both tools, asks whose logs they are, the time zone, year and date range, then post-processes the host.

**Where the logs go**

- **Network host, the default:** For devices not imaged, including firewalls, VPN gateways, proxies and syslog collectors. Each record identifies the device through `observer.hostname`, the syslog sender, so all can share one folder.
- **A case host:** Use `--host NAME` or option 4 → 5's "Host:" for a system's own logs, such as an imaged web server's access log or a Linux server's `/var/log`. They join its records, search and timeline. Host-folder matching ignores case; an unknown name creates a new host. Profiles, `sources.json` and records go under `<HOST>/Logs/`, separate from parser output.
- **Collector names are not identity:** Syslog collector lines remain in Network even if the sender's name matches a case host. The report labels these "Sent by a host of this case"; a syslog name does not prove the sender is the imaged system.

```bash
th_log_profile.py /evidence/firewall-logs --case /cases/MYCASE     # report, and save profiles in the case
th_log_profile.py fw.log fw.log.1.gz --json                        # the report as JSON, nothing saved
```

**Shapes, not vendors.** Supported formats are:

- W3C extended with `#Fields:`, including IIS and Windows Firewall's `pfirewall.log`.
- Zeek with `#fields`.
- Web access logs: Apache, nginx and many proxies using NCSA common or combined format. Requests are split into method, URL and version. mod_ssl's `ssl_request_log` is a separate source with TLS version and cipher.
- Apache 2.4 error logs, with module, level, pid, client address and AH code.
- JSON lines, flattening nested keys as `a.b`.
- Delimited files: CSV, TSV, `|`, `;`, or spaces with a header row, as in AWS VPC flow logs.
- key=value, including auditd's `audit.log`. Time and serial number come from `msg=audit(...)`; parsing includes pairs within a login or command's own `msg='...'`. Hex values such as a sudo command's `cmd=` are decoded as text. TTY and USER_TTY keystrokes become `keys` in `aureport --tty` form, with `data` retained as written. AVC and USER_AVC verdicts and permissions become `avc_result` and `avc_permissions`; SELinux mode notices become `avc_notice`.
- CEF and LEEF 1.0 and 2.0.
- Free text. A time at the start of a line is the record time, including Apache's `[dd/Mon/yyyy:hh:mm:ss
  +zone]` form.

Any format can appear behind a syslog header: RFC 3164, RFC 5424 with structured data, or an RFC 3339 time as written by rsyslog. Plain, `.gz`, `.bz2` and `.zst` files are supported; binary files are skipped.

**One report per source.** Syslog collector lines are split by program, using the syslog tag, or by vendor and product for CEF and LEEF. Rotated and compressed files of one source, such as `fw.log` and `fw.log.1.gz`, are grouped. Free-text files form one source only when they are rotations of one file.

**Field mapping.** Fields are mapped to ECS names such as `source.ip`, `destination.port`, `source.bytes`, `vpn.assigned_ip`, `event.action` and `user.name`. The report records the basis for each mapping:

- `name`: A known name from reference/log_fields.toml whose values agree.
- `header`: A syslog-header field.
- `name words`: For example, `BytesFromClient` → `source.bytes`.
- `values`: The values' shape.
- `position`: Headerless CSV, such as Palo Alto, using address order and port pairs consisting of an ephemeral and a well-known port.
- `profile`: A saved mapping.

A field whose name and values disagree retains its original name, with a note.

**Other report details.** Shows the sample's largest byte counts; the share of denied, dropped or reset traffic; time source and time-zone requirements; syslog senders; and common free-text message shapes with numbers and addresses masked, alongside addresses and user names found in them. Syslog's `Mon dd hh:mm:ss` lacks year and zone; Windows Firewall uses local time. The report identifies questions supported by the log: connections, large transfers, beaconing, scanning, denied traffic, logons, VPN sessions, NAT and web requests.

**Profiles.** Each source's interpretation is saved as TOML. With `--case`, profiles go to `<case>/Network/Logs/profiles/` in the case's **Network** pseudo host, for devices that were not imaged. `--save DIR` selects another destination; `--no-save` saves nothing. Correct mappings under `[fields]` with a standard field or `""` to retain the original name. Set `time_zone` when timestamps omit it. Later runs on that source reuse the profile and mark unlisted fields as new. Existing profiles are never overwritten.

**Sampling.** Reads the first 2000 lines of each file, controlled by `--sample`. Plain files over 1 MB also contribute 500 lines from the middle and 500 from the end. `--top` controls how many sources are shown in full: 15 by default, or 0 for all.

**Syslog header clock.** If a record has its own timestamp, the report shows the difference from the header, the collector's receive time. If that timestamp includes an offset, it also identifies the collector's zone: a Squid line with `-0400` four hours behind its header indicates the collector wrote UTC. Syslog has no year; set `year` in the profile rather than relying on a copied file's date.

**Validation scope.** Shapes were checked against real rsyslog, dpkg and CSV/JSON files; Apache 2.4 XAMPP access and error logs; a CentOS 7 web server's `/var/log`, including Apache 2.4 access, error and mod_ssl request logs and auditd; and a lab's 2013 syslog collection. The latter included iptables behind a kernel tag with its log prefix, Squid access logs behind syslog, dhcpd, BIND, sshd and Snare-forwarded Windows events with rsyslog's `#011` tabs. Vendor names in reference/log_fields.toml—Fortinet, Check Point, Palo Alto, SonicWall, Sophos, Juniper, Meraki, Zeek and AWS—come from vendor documentation and the CEF, LEEF, W3C and syslog specifications. They have not yet been checked against those vendors' real logs.

#### Loading: th_log_load.py

```bash
th_log_load.py /evidence/fw-logs --case /cases/MYCASE --time-zone UTC --year 2013   # then:
th_postprocess.py /cases/MYCASE --hosts Network --clickhouse
```

**One pass per file.** Each line is read using the profile's sample interpretation and assigned to its source. Line types absent from the sample go to `<file>-other` as messages rather than being dropped. Each source's profile names its fields; new profiles are saved first.

**UTC times, without guessing.** Network has no registry to supply a zone, so conversion happens during loading. Timestamps without a zone require the profile's `time_zone` or `--time-zone`. Syslog's `Mon dd hh:mm:ss` requires the profile's `year` or `--year`; year-end rollover continues into the next year.

`--time-zone` describes the syslog collector's zone. If a record's own unzoned time differs from its header by hours, as with Snare-forwarded Windows events in the PC's zone, only that source's profile can specify its zone. A source missing required time information is not loaded. Its status line identifies the setting needed, and the command exits 3.

**Records.** The `artifact_type` is:

- `netlog:connection`: Source and destination.
- `netlog:web_request`: URL or method.
- `netlog:vpn`: An assigned address.
- `netlog:connection_summary`: An hour of plain connections.
- Otherwise, `netlog:message`.

Records use `computer_name` Network and parser `netlog`. The log's original fields are in `data`, standard fields in `data.ecs`, and the message in `data.summary`. Normalize copies `source`, `destination`, `user`, `url`, `rule` and `event` into the record so `source.ip` and other mapped fields become DuckDB columns. Example messages are `[fw1] FW DENY_INPUT UDP 10.3.59.53:137 -> 10.3.59.255:137 78 bytes` and `[proxy] GET http://... 200 from 10.3.59.53 4133241 bytes`. An ICMP error's quoted packet remains in `nested`.

**Output and reloads.** Records go to `<case>/Network/Logs/<profile>/<file>-<id>.jsonl`. With `--host`, the path is `<case>/<HOST>/Logs/...` and `computer_name` is that host's. Reloading the same files replaces their records; other files from the source are added alongside them. `Logs/sources.json` records each load's file sizes, SHA-256 hashes, modified times, record counts by kind, skipped content, time zone and year.

**Large logs and hourly summaries.** `--connections auto`, the default, summarizes plain connections when a source's files total at least 1 GB. A `netlog:connection_summary` represents each device, source, destination, port, protocol and hour combination, with count, bytes, first and last time, plus individual connection times and sizes for up to 3,600 connections per hour for beaconing scoring.

`--connections all` retains one record per line regardless of size; `--connections summary` summarizes at any size. Denied connections—actions or rules saying deny, drop, block or reject—connections naming users, VPN records, web requests and messages are always retained in full. Network logs pages count summaries by their connection totals, preserving totals, pairs, scanning and beaconing results. A summary record links to the hour rather than each line. `Logs/sources.json` records the mode used.

**Limits.** `--since`/`--until` select a UTC window. `--max-records` stops a source at 5 million records by default. Loading stops if a host folder called `Network` is an imaged system, such as NETWORK, rather than the pseudo host.

**Case summary.** Network logs pages are available for Network and any host loaded with `--host`; see [Linux and network-log pages](#linux-and-network-log-pages).

### Image files (options 2 and 3)

Give option 2 an image file rather than a folder to have Theramin mount it read-only as root, as option 3 mounts each VHD/VHDX.

- **Formats:** E01/Ex01/S01 through `ewfmount`; AFF and split raw `.001` + `.002` through `affuse`; VHD, VHDX, VMDK, VDI and QCOW2 through `qemu-nbd -r`; anything else as raw, including dd, img, raw and 001. Disk devices such as `/dev/sdb` are also accepted.
- **NTFS volumes:** Every NTFS volume is mounted at `/mnt/image_mount/<drive letter>`, so additional volumes' `$MFT` and `$UsnJrnl` are parsed too. Outputs include `File_System/mft_parser_<HOST>_D.jsonl` and `usnjrnl_parser_<HOST>_D.jsonl`, with `data.volume` in records, as with a KAPE collection's `D` folder. Letters come from Windows SYSTEM's MountedDevices. An unlettered NTFS volume of at least 1 GB is assigned an unused letter and processed; smaller ones, such as System Reserved and recovery, are skipped. EFI, MSR and other non-NTFS partitions are skipped. Mounted and skipped partitions are listed with sizes.
- **BitLocker:** Prompts for the recovery key or `p:<password>`. Enter skips that volume.
- **KAPE/CyLR VHD(X):** The volume containing `C`, and `D` and others, is mounted at `/mnt/image_mount` as before.
- **Multiple Windows installs:** Option 2 asks which to use; option 3 selects the first.
- **Mount ownership:** Theramin tracks the mounts it creates and releases them according to the cleanup rules below. It does not mount over pre-existing manual mounts; the following subsection explains how those are handled.
- **Linux:** A system with no Windows volume but ext2/3/4, XFS, btrfs or LVM volumes is mounted as its own tree at `/mnt/image_mount` and collected with UAC; see [Linux disk images](#linux-disk-images). A disk containing both Windows and Linux is processed as Windows, with a note.
- **Unsupported layouts:** Windows dynamic disks and Storage Spaces are not handled. Shadow copies must be mounted with `vshadowmount`. `ermount` and `mtt` can mount these manually; give option 2 the mounted folder.

**ClickHouse first.** Before parsing, options 2, 3, 4 and 6 check whether ClickHouse answers. If not, start it with `systemctl start clickhouse-server` and press Enter, or enter `n` to continue with DuckDB only. Option 6 can load the case later.

**Several images in one case.** Images processed into the **same case folder** share search and the case summary, with a separate DuckDB file for each image. Existing hosts remain available while a new host is added. During a DuckDB rebuild that retains the old file, the new file is built beside it and swapped in only when complete, so the case server can use the existing file in the meantime. This does not preserve access to a host replaced with `--overwrite`, which deletes that host's entire folder before processing.

#### Something already mounted at `/mnt/image_mount`

Theramin needs this mount location free before mounting an image:

- Mounts left by an ended Theramin run—killed, crashed or closed with its terminal—are released automatically. Runs record their mounts in `/tmp/theramin-<PID>.mounted`.
- Mounts belonging to a running Theramin process are retained. Theramin reports the PID and stops.
- Other mounts, made manually or left without a record, are listed with their devices. The menu asks **Unmount these now? (y/N)**. Answering y unmounts them and detaches associated loop or nbd devices. If the mount is the image to process, answer n and give option 2 its mounted folder instead. The command line does not prompt; it prints what must be unmounted.

#### When Theramin unmounts

- **Timing:** Option 2 unmounts its image when the run ends; option 3 unmounts after each source. Returning to the menu from an abandoned option releases mounts made by that option. Exiting Theramin, including Ctrl+C or terminal closure, releases the rest.
- **Timeouts:** Every unmount and detach is time-limited so an unresponsive FUSE layer, such as ewfmount, or nbd server cannot hang Theramin.
- **Busy mounts:** A mount still used by a shell that has `cd`'d into it, or a program reading it, is detached lazily. It disappears from the folder tree immediately and is freed when users release it.
- **Retries:** Devices that do not release immediately, such as an nbd device waiting for qemu-nbd to exit, are retried for up to a minute. Remaining devices are reported on one line with the holding processes. Their records are retained for the next image to retry; `theramin doctor` lists them.
- **Records:** At startup, Theramin quietly removes ended runs' records when none of their mounts remain.
- **Stuck devices:** An open loop device detaches when its last user closes it. For nbd, use `sudo qemu-nbd -d /dev/nbdN`. A device stuck in the kernel, with a process in state D on it, clears only after reboot.

## The command line

Options 2 and 3 can run without the menu for scripts, cron jobs and repeat runs. They are non-interactive: all required answers must come from the command line. Missing answers are errors.

```bash
sudo theramin process --source /mnt/images/host1.E01 --case /cases/MYCASE
sudo theramin process --source /mnt/image_mount/ --case /cases/MYCASE --parsers mft,evtx,prefetch
sudo theramin collections --source /mnt/kape --case /cases/MYCASE --no-clickhouse
theramin detect /mnt/evidence
sudo theramin --help
theramin --version
sudo theramin doctor
sudo theramin users add alice
sudo theramin space
sudo theramin configure --yes
```

**Commands**

- `process`: option 2. Processes one source: a mounted image or collection folder, an image file or disk device, or a zip.
- `collections`: option 3. Processes every source under a folder; see [What a source can be](#what-a-source-can-be-options-2-and-3).
- `detect PATH`: lists what either command would read without processing it. Root is not required.
- `configure`: menu `c`. Sizes Theramin for this machine and sets its folders; see [Configuring this machine](#configuring-this-machine-theramin-configure).
- `users [list \| add NAME \| password NAME \| remove NAME]`: menu 5 → `u`. Manages access to the case server; see [The case server](#the-case-server-every-case-all-the-time). Use `--password-stdin` for scripts.
- `caddy`: rewrites Caddy's site for the case server and reloads it. Each case server start also does this.

**Options**

- `--parsers LIST`: runs only the named parsers, in the full run's order, each step once. The default is all parsers; the menu always runs all. Registry-reading parsers receive registry log replay first, as in a full run, and the replayed hives are zipped at the end. An unknown parser name is an error, not a silently omitted parser.

  This option does not add output to an existing host. An existing host folder stops the run unless `--overwrite` replaces the entire folder first, leaving only the named parsers' output. To obtain a new or changed parser's output for a processed host, process it again in full (`--overwrite`, no `--parsers`), or run `--parsers` into another case.
- `--host NAME`: names the host folder. The default is the SYSTEM hive's computer name.
- `--overwrite`: replaces an existing host folder. Without it, an existing folder stops the run.
- `--no-clickhouse`: uses DuckDB only; option 6 can load ClickHouse later. Without this option, an unresponsive ClickHouse stops the run before anything is written.
- `--bitlocker-key KEY`: supplies a BitLocker recovery key or `p:<password>`. BitLocker volumes are skipped without it.
- `--partition N`: selects the Windows installation when a disk holds two. The default is the first.
- `--ignore-other-runs`: permits a run while another Theramin or post-processing run is active.
- `--evtx-archives`: also parses archived event logs; see [Archived event logs](#archived-event-logs).
- `--again`: for `collections`, processes sources already in the case. Otherwise, they are skipped and listed. Each source's host folder is emptied first.
- `--verbose`: also prints the steps' output on the console.

**Exit status:**

| Code | Meaning |
|---|---|
| **0** | Completed. |
| **1** | Stopped because of a bad option, no source, an existing host folder, unavailable ClickHouse or another run. |
| **2** | Parsing completed, but post-processing reported a problem. See the case's `postprocess_summary.json`. |
| **3** | For `collections`, a source was not processed. See below. |
| **4** | A parser step failed: a Python traceback, crash, argument error or missing command. The other steps ran. |

Exit 3 covers sources that failed to mount, had no Windows volume, or could not be read by the detector: an encrypted zip, an L01, or a zip containing neither a collection nor an image. Other sources are processed, and the run ends with a list of unprocessed sources. Source components—VMDK extents, `.002` and `.E02` segments, and a snapshot's base—do not count as unprocessed sources.

When several statuses apply, 3 takes precedence over 2, and both take precedence over 4.

**`theramin --version`** identifies the copy's commit. The installer stamps it into `/usr/local/bin/theramin` (for example, "2026-11-06 e311bf8", with "+ changes" for a checkout with uncommitted edits). A checkout asks git. A copy made manually with `cp` reports that it is unstamped and prints its SHA-256; compare it with `sha256sum theramin` in the checkout. The output also includes the theramin-core package version. The menu title shows the stamp too.

### Archived event logs

When an event log is configured to *archive the log when full*, Windows saves each full log beside the live log as `Archive-<log>-<date and time>.evtx`. The UTC time is when the log was archived, corresponding to its newest event. A busy domain controller can retain months of archives. In one example, 18 Security archives held 5.7 of its 7.3 million event records and accounted for most of Hayabusa's 11-minute run.

By default, `process`, `collections` and the menu exclude these archives from both evtx_dump and Hayabusa. Live logs are still read, and archives remain in the host's evidence zip (`files_<HOST>.zip`). Excluded archives are recorded in `WindowsEventLogs/evtx_archives_<HOST>.json`:

- The run report includes an **Archives:** line with their count and size.
- The case summary's **Start here** identifies them. **Reference → Event log overview** lists each file's host, log, archive time and size, with a download from the evidence zip. It also provides a command to reprocess each host with its archives:

```bash
sudo theramin process --source SOURCE --case CASE --host HOST --overwrite --evtx-archives
```

The summary-generated command uses the source path read by the run; update it if the source has moved. It includes `--partition` if the run used it. For a BitLocker volume, add `--bitlocker-key KEY`, replacing `KEY` with the recovery key or `p:<password>`. `--overwrite` replaces the host folder, so every parser runs again. To include archives in the initial run, add `--evtx-archives` then.

### What a run shows

The command line and menu options 2 and 3 print one line per step, followed by a report:

```text
HOST1: 54 steps (each step's output: /cases/MYCASE/HOST1/theramin-run.log)
  [ 1/54] Registry log replay (yarp) ........     11.5 s   7 files written
  [ 2/54] LNK files, jump lists .............      0.2 s   228 records · see run log
  ...
  [38/54] $MFT ..............................     40.4 s   528,104 records
  [50/54] Event logs (evtx_dump) ............      2.4 s   76,796 records in 168 files
          Post-processing (ClickHouse) ...... 1 min 05 s   981,303 records in DuckDB, 981,303 in ClickHouse

HOST1 -- done in 4 min 48 s (parsers 3 min 43 s)
  Steps:     54 run: 52 ok, 2 with notes, 0 failed
  Notes:     LNK files, jump lists · Browsers (details in the run log)
  Slowest:   Deleted registry keys, values 1 min 54 s · $MFT 40.4 s · Evidence files -> files_*.zip 14.2 s
  Loaded:    981,303 records in DuckDB, 981,303 in ClickHouse
  Summary:   /cases/MYCASE/case_summary.html
  Browser:   http://192.168.1.20:8780/cases/MYCASE/
  Run log:   /cases/MYCASE/HOST1/theramin-run.log
```

- On a terminal, elapsed seconds update for the running step, including long steps such as `$MFT`, deleted registry keys and Hayabusa.
- Counts use the parser's reported output ("N records", "nothing found"). Otherwise, they use the line counts of JSONL files written by the step, up to 200 MB per file; larger files are reported by size. If neither is available, the count is the number of files written.
- **FAILED** (exit status 4) indicates a Python traceback, crash, argument error, missing command or full disk. The step's line shows the reason, including the exception line for a traceback. A dim **· see run log** note indicates warning or error lines, or the parser's own "(N warnings)", such as a damaged file or an index never built. The report names these steps; the run log contains their output.
- All step output goes to `<HOST>/theramin-run.log`, with a `==== [n/N] step` header for each step. The report is also saved as `<HOST>/run_report.txt`. Option 3 ends with one line per host.
- `--verbose` also prints step output on the console. For the menu, use `sudo THERAMIN_VERBOSE=1 theramin`.

To run post-processing alone (option 6):

```bash
th_postprocess.py /cases/MYCASE [--hosts HOST] [--clickhouse]
```

## A case folder

```text
/cases/MYCASE/
  case_summary.html         the case summary (open it from the query server)
  case_info.json            the case information option 1 asks for (shown on the summary's Overview)
  CaseMemory.html           memory images' pages (option 4)
  postprocess_summary.json  the last post-processing run
  HOST1/                    one folder per image
    Triage-Timestamp-HOST1.txt   the run: source, start, finish, each parser's time
    theramin-run.log        everything the steps printed, step by step
    run_report.txt          the run's report: steps ok / with notes / failed, the slowest, what was loaded
    Application_Execution/ Persistence/ File_System/ Network_Info/ USB/ ...
                            each parser's JSONL (*.jsonl.zst once post-processed; and some CSVs)
    WindowsEventLogs/evtx_dump_HOST1/   every event log as JSONL (archived ones only with --evtx-archives)
    WindowsEventLogs/evtx_archives_HOST1.json   the archived event logs left out, when there were any
    Sigma_Alerts/Hayabusa-HOST1.jsonl.zst   Hayabusa's alerts
    Artifact/files_HOST1.zip      the source files and $MFT, as on the volume (credentials_HOST1.zip: NTDS, DPAPI keys...)
    Artifact/registry_HOST1.zip   the registry as on the disk with its logs, and replayed
                                  (registry_credentials_HOST1.zip: SAM, SECURITY)
    Artifact/*-manifest.jsonl   each zipped file's path, size, time, SHA-256
    Normalized/             the records in one shape (ECS, *.jsonl.zst), read into DuckDB
    HOST1.duckdb            every record of this host
  HOST2/ ...
  Network/                  the Network pseudo host: logs of devices that weren't imaged (firewalls, VPN, syslog)
    Logs/profiles/*.toml    how each source's logs are read (th_log_profile.py --case)
    Logs/sources.json       what th_log_load.py loaded: files, SHA-256, records, time zone
    Logs/<profile>/*.jsonl  the records, post-processed into Network.duckdb as any host's
  HOST1/Logs/ ...           a host's own logs loaded with --host: the same layout inside its folder
```

### A record's shape

**Normalized records.** Post-processing converts parser records to a standard format for searches, saved queries, pivots and Ask AI questions across artifacts. Each host's DuckDB file stores them in one `records` table with these columns. ECS objects are populated from the fields available in each artifact, not uniformly in every record.

- `timestamp_utc`: the record's time in UTC. Zone-less times are converted using the system's own time zone; `timestamp_method` identifies the method. `timestamp` retains the parser's value.
- `computer_name`, `user`, `artifact_type`, `kind`, `parser`, `source_tool`, `source_path`: the host, user as named by the artifact, record type and provenance.
- `message`: a one-line record summary.
- `alert_level`: the level of a Hayabusa or THOR alert.
- `ecs_user`, `ecs_group`, `ecs_process`, `ecs_file`, `ecs_registry`, `ecs_url`, `ecs_source`, `ecs_destination`, `ecs_event`, `ecs_winlog`, `ecs_rule`, `ecs_threat`: [Elastic Common Schema](https://www.elastic.co/guide/en/ecs/current/index.html) objects (JSON), populated from the corresponding artifact fields.
- `data`: every original artifact field, unchanged (`MAP(VARCHAR, JSON)`: `json_extract_string(data['field'], '$')`).

For example, `lower(ecs_process->>'name') = 'cmd.exe'` finds cmd.exe in Sysmon process events, Prefetch and file creation events. `ecs_user->>'name'` reads the user of a logon, process or registry key consistently. ClickHouse search contains the same records. Normalized JSONL is stored in `<HOST>/Normalized/`; the parsers' own output is not changed.

**Parser output.** Each line of a parser's JSONL is one record containing `artifact_type` (`bam:entry`, `usb:usbstor_device`, ...), `computer_name`, `user`, `source_tool`, `source_path` (the source file), `data` (the artifact's fields), and three time-related fields:

- `kind`: `config` for something configured or present, such as a service, Run key or USB device key; `event` for something that happened, such as a program run, logon or file opening.
- `timestamp`: for a `config` record, the registry key's last-write time; every registry record also retains it in `data.key_last_write_time`. For a file, it is the evidence file's modified time. For an `event` record, it is the event's own time if recorded, otherwise the key's last-write time—not another time relabelled. It is `null` when no trustworthy time exists. Times in setupapi.dev.log are local with no zone and remain in `data`.
- `timestamp_desc`: the meaning of `timestamp`, in Plaso's wording ("Key Last Written", "Last Run", "Account Created"), or `null` when the timestamp is `null`.

Artifacts with several meaningful times produce one `config` record and one small `<type>_event` record per time. Examples include a SAM account's creation, last logon and password change; a USB device's install, last arrival and last removal; and a scheduled task's registration and last run. `$MFT`, USN, event log and Search index entries remain one record per entry, with the main time in `timestamp` and other times in `data`.

**Times out of range.** Normalization treats a time before 1980-01-01 or more than a day after the host was processed (using the newest parser output) as outside the Windows clock's range. Examples include a zero represented as 1970, a zero DOS date, a value decoded with the wrong rule (a volume GUID "created" in 3844), carved bytes (a BITS job in 9385), or a damaged key's last-write time (2175).

These records are **undated**: excluded from the timeline, histogram and newest/oldest ends of record search, and placed last in time order. They remain searchable and retain the value in `timestamp` (DuckDB) and `theramin.timestamp_out_of_range`, with `out_of_range` in `timestamp_flags`. Find them with a saved query where `timestamp_flags` contains `out_of_range`. Unusual times within the range remain unchanged: an `$MFT` creation time of 1985-10-26 is the disk's value, and timestomping can produce such times.

### A case as one file: export and import

```bash
sudo theramin case export CASE --to DIR [--no-state]
sudo theramin case export CASE --host HOST --to DIR     # one host folder only
sudo theramin case import BUNDLE [--to ROOT] [--name CASE] [--no-clickhouse] [--no-postprocess]   # --name: a host bundle only
sudo theramin case remove-host CASE HOST [--yes]   # one host out of a case (menu 8 -> 6)
theramin case verify BUNDLE          # read it whole, check every file, change nothing
theramin case info BUNDLE            # its header: name, versions, files and size, case_info.json
```

Menu `x` asks the same questions.

**Export** writes `<case>-<UTC time>.theramin-case.tar.zst`, a zstd-compressed PAX tar containing:

- `bundle.json` first: the case name and folder, export time and machine, versions (Theramin's stamp, theramin-core and the LOLBAS catalogue), `case_info.json`, and file and byte counts.
- `case/...`: every case-folder file, with nanosecond timestamps preserved, plus empty folders. Post-processing at the destination uses these times to reuse `Normalized/` and DuckDB files.
- `state/...`: case server state for the case—IOC list, Ask log, LLM permission and saved reports—unless `--no-state` is used.
- `manifest.json` last: each file's path, size, time and SHA-256. Files are hashed while read, so each is read once.

Two sidecars accompany the bundle: `<bundle>.manifest.json` contains the same manifest without needing to open the bundle, and `<bundle>.sha256` supports `sha256sum -c`.

ClickHouse rows, the case's `cases.tsv` entry and memory job folders are excluded because they are recreated at the destination. Lock files and incomplete `*.new` files are also excluded. Links in the case folder are listed as skipped, not followed. Export holds the case's post-processing lock while reading and refuses a case with a host still being processed.

**Archive** (`sudo theramin case archive CASE --keep-here | --to DIR [--yes]`, menu `x` → 4) has two modes:

- `--keep-here` removes the case's ClickHouse rows and retains everything else.
- `--to` exports the case, verifies the bundle at its destination, then removes the case folder, rows, server state and `cases.tsv` lines. It records the archive in `/var/lib/theramin/archives.tsv` (`THERAMIN_CASE_ARCHIVES`: name, bundle, SHA-256, time and original folder). `--to` refuses a case on legal hold.

Both modes set `case_info.json`'s `status` to archived and `archive` to the location and time. The archived name remains reserved like any other case name until the bundle is imported again, removing the archive record and setting the status to active, or option 8 → 3 purges the record. See [Archiving a case](GUIDE.md#23-archiving-a-case) in the guide.

**Import** reads the bundle once into a hidden folder beside the destination. It checks the bundle's `.sha256` if present, then checks every file against the manifest: no changed, missing or extra files; names only within `case/` and `state/`; regular files and folders only. The folder is renamed into place only after verification, so a damaged, truncated or edited bundle leaves nothing.

A case bundle imports to `ROOT/<name>` (default root: `TH_CASES_ROOT`). Its name follows option 1's rule and must remain the exported name. `--name` is refused for a case bundle. If import reports a conflicting existing or recorded case name, resolve that conflict through option 8 before retrying. The case server must not already hold conflicting state under that name.

The imported case is recorded, and `case_transfers.json` receives an entry with the time, machine, bundle and SHA-256, export location and original name. Post-processing runs once, with `--clickhouse` when ClickHouse responds. Use `--no-clickhouse` to skip ClickHouse or `--no-postprocess` to skip post-processing. Refusal or a failed check returns exit 1.

**One host** (`--host HOST`; menu `x` → 1 asks for it) exports `<case>-<host>-<UTC time>.theramin-case.tar.zst`. It contains only the host folder (`case/<HOST>/...`), with the same manifest, timestamps and checks. It excludes `case_info.json`, the case summary and server state, which belong to the case.

`case import` identifies a host bundle from its header and adds the host to the case specified by `--name`, under `ROOT`. The default is a case with the original case's name. An existing destination keeps its other hosts; otherwise, a new case is created and recorded. Import refuses a destination that already has the host in any spelling of its name. The host folder retains its name because its DuckDB file and `Normalized/` names include it.

The case's `case_transfers.json` receives an entry naming the host. Only that host is post-processed (`--hosts`), loaded into search and added to the rebuilt case summary. The bundle is read in full before the host is loaded into ClickHouse and the summary rebuilt; this can take minutes for a large host or case. Host bundles use bundle format 2. Older Theramin versions refuse them with an instruction to update.

#### Removing one host

`sudo theramin case remove-host CASE HOST [--yes]` (menu 8 → 6, which lists cases and then the selected case's hosts) removes one host while retaining the others:

- **Host folder:** deletes its parsed records, `Normalized/`, DuckDB file and copied evidence while holding the case's post-processing lock, preventing any machine from post-processing the case meanwhile.
- **Record-search rows:** removes the host's ClickHouse rows. If ClickHouse is unavailable, they are removed at the next option 6 run on the case.
- **Case summary:** post-processes the case again, reusing other hosts and rebuilding the summary without the removed host. The case server restarts to clear its in-memory pages.

The case's `case_transfers.json` records the host, time, machine, operator, file count and size. Removing the host does not remove flags, notes or Ask AI answers that refer to it. Flags and report drafts remain in browser-local storage; saved reports and Ask AI history remain in the case server's state. Without `--yes`, confirmation requires typing the host's name.

Removal is refused for a case's only host (delete the case through option 8 → 2), a case on legal hold, a host with parsers running locally or on another machine, or a host in use by post-processing or another process. Removing rows rewrites the case's portion of ClickHouse and rebuilds the summary; allow minutes for a large case. Removal cannot be undone. Export the host first (`case export --host`, menu `x` → 1) to retain a copy that `case import` can restore.

### Compressed JSONL

Post-processing (options 2, 3 and 6) compresses JSONL as follows:

- **Files:** `Normalized/` is written as `<name>.jsonl.zst`. After the host's DuckDB file and ClickHouse rows are built, each parser-written `.jsonl` becomes a `<name>.jsonl.zst` beside it. `Artifact/` manifests are unchanged.
- **Space:** observed JSONL savings were 20-40x. On a test workstation, the host folder fell from 2.9 GB to 732 MB, mostly the DuckDB file: 815 MB of parser JSONL became 24 MB, and 1.5 GB of `Normalized/` became 70 MB. A domain controller's parser output fell from 1.1 GB to 27 MB, and `Normalized/` from 1.9 GB to 70 MB.
- **Timing:** in testing, normalization, DuckDB builds, and the case server's JSONL pages and searches took the same time as plain files within a few seconds either way. Compression took 2-3 s per host.
- **Verification:** each compressed file is read back and compared by size and SHA-256 before the original is deleted. The original timestamp is preserved.
- **Reading files:** these are ordinary zstd files in seekable format: 4 MB frames with a seek table at the end. Use `zstdcat`, `zstdgrep`, `zstd -d`, or `jq` through `zstdcat`. The case server's Case files page opens, pages through and searches them as text, and downloads the `.zst` file itself.

  ```bash
  zstdcat File_System/mft_parser_HOST1.jsonl.zst | jq -c 'select(.data.is_deleted)'
  ```
- **Re-running a parser or option 4 on a host:** writes a plain `.jsonl` beside the old `.zst`. The newer plain file is read, and the next post-processing replaces the `.zst` with it.
- **Keeping files plain:** use `th_postprocess.py ... --no-compress`. This also writes `Normalized/` as plain files again.

### The case summary's kept host data

Every post-processing run rebuilds the case summary for all hosts. Each host's contribution is cached beside its DuckDB file in `.<HOST>.duckdb.summary-cache.json.zst`, a hidden file of a few MB, and reused if its inputs have not changed.

- **Cache inputs:** the DuckDB file's path, size and time; the Theramin version; keyword and IOC lists; Hayabusa/Sigma rules folders; and the leads' known patterns and event reference. Post-processing writes a new DuckDB file when the host changes. A change to any input rebuilds that host's contribution. An update, edited IOC list or `hayabusa update-rules` rebuilds every host once.
- **Always reread:** data outside DuckDB, including secretsdump output, RDP cache images, the processing record, source-file links and symbols available on this machine.
- **Observed timing:** on a 13-host case on an SMB share, rebuilding after one host changed fell from about 9 minutes (all hosts reread, approximately 40 s each) to under a minute. With no host changed, it took 6 s.
- **Rebuild all:** run `th_postprocess.py CASE --rebuild-summary` or delete the hidden cache files.

### Start here

The case summary opens on **Overview**. Its first card, **Ranked first**, shows the three highest-scoring **activity clusters** and the three highest-scoring **leads**, with their hosts, times, scoring reasons and a button to the full list. Activity clusters link leads across hosts; see [Activity clusters across the case](#activity-clusters-across-the-case). A cluster reached from other hosts or addresses names the first four and counts the rest; the Activity clusters page lists all of them. Scores prioritize review, not verdicts. The card is omitted when there are neither clusters nor leads.

The next card, **Start here**, lists items flagged by other pages, most serious first. Each item has one line and a button to its source page.

- **Look first:** case IOCs found; critical and high Hayabusa / Sigma / THOR alerts with their top rules; cleared event logs; Defender detections from event logs and MPDetection logs; NTDS.dit copies; commands deleting shadow copies; Group Policy Preferences passwords; a DNS Server plugin DLL; certificates with another account's UPN; security or update sites in the hosts file; a possible password spray; TGTs without pre-authentication; or a domain trust created on a domain controller.
- **Worth a look:** a domain controller's RC4 service tickets, repeated failed authentication, unknown names tried, RC4 TGTs, and trusts removed or changed; deleted registry entries and transaction-log changes in notable places; settings with a note, such as Defender disabled, RDP enabled or exclusions; Defender configuration changes; service installs with a note, excluding Defender's own drivers; autostart entries and scheduled tasks with a note; programs run from user-writable folders; SAM / SECURITY / SYSTEM hive copies; and memory FindEvil findings.
- **Context:** public IP addresses in event logs; stock keyword-list matches; failed logons (10 or more); unclean shutdowns; event logs extending past the last clean shutdown; and inbound RDP peers.

> [!IMPORTANT]
> Start here uses only what the other pages already show and is limited by their coverage. It guides review, not a verdict. An empty list does not mean nothing happened.

For cases with several hosts, each line names its host and opens the page filtered to that host.

### The client report

**Create Report**, at the top right beside the light/dark toggle, prepares a client report from the examiner's selections. Use the browser's **Print / Save as PDF** for A4 output with page numbers, black on white; only the report prints.

The report can include:

- **Findings:** flagged rows in time order, undated last, with the same notes as My flags. A checkbox excludes a flag from the report without unflagging it.
- **Start here's items:** suggestions only, never included automatically. **Add as a finding** creates a flag, also visible in My flags and the CSV.
- **Entered text:** report title, prepared for and by, date, executive summary, conclusions and recommendations. Where available, defaults come from case information: case name, client or organization, and examiner.
- **Scope:** each examined system, Windows version, domain, time zone, evidence source and processing time, plus the case's summary as background. Case-information points of contact and notes are excluded.
- **Method** (optional): what Theramin read, the theramin-core version, and a statement that all times are UTC.

**Copies**, under the Print button:

- **Download Markdown:** downloads the report as a `.md` file, including when the summary is opened as a file.
- **Download PDF** (case server only): prints the same layout as Print using headless Chromium (`chrome-headless-shell`, installed in `/opt/chrome-headless-shell`).
- **Save to case** (served): saves Markdown and PDF copies, listed below the buttons with download links. The `theramin-cases` service never writes to case folders; it stores reports with the other server state in `/var/lib/theramin-cases/state/<case>/Reports/`. Option 8's delete, purge, unload and clean-up remove them with the case. A manually run one-case `th_case_query.py` writes to `<case>/Reports/`. When opened as a file, only Download Markdown and Print are available.

> [!NOTE]
> The server does not print submitted HTML directly. It rebuilds the report from its elements—headings, paragraphs, lists, tables and `pre`—so the content cannot run, load or redirect. Without `chrome-headless-shell`, as reported by the doctor, Download PDF is disabled and Save to case saves only Markdown. Browser Print still produces a PDF.

Report text is stored locally in that browser with the flags, under the case's name. **Export flags** on My flags writes flags, notes, hidden rows and report text to one file. **Import flags** merges that file into another browser or computer, including another analyst's, without overwriting existing content:

- Missing flags are added.
- Notes fill only empty notes.
- Rows hidden in the file are hidden in the destination.
- Report text fills only fields without text.

Importing a file from another case requires confirmation. A flag created on a summary served behind the case server's login carries the logged-in name (`by`, shown as Flagged by in My flags and the CSV). `GET /whoami` supplies that name to the page.

### The records behind a row

Most case-summary table rows have a **`{}`** button beside the flag:

- **Record dialog:** opens the JSONL record or records used to build the row.
- **Merged rows:** a scheduled task shows its XML and TaskCache records. Aggregate rows, such as SRUM and logons, show the 10 newest records.
- **Served by the case server:** shows complete records.
- **Opened as a file:** shows record IDs with links to the server.
- **No button:** settings and count pages, such as audit policy, event log types and processing times, have no single underlying record. Credentials are deliberately excluded.

### Pages of the case summary

The following notes describe page-specific behavior and interpretation.

#### The menu

The menu follows the examination order: ranked findings, case-wide views, each host's artifacts, then files and references. A host-specific group appears only when a host of that kind is shown. **Across the case** appears for every kind, but **Lateral movement**, **RDP connections (map)** and **IP addresses (event logs)** read Windows event logs and appear only when a Windows host is shown. A Linux-only case has only **Case timeline** in that group.

- **(top):** Overview.
- **Triage:** Activity clusters, Leads, Alerts, Notable events (service installs, log clears, Defender), Keyword & IOC hits, My flags.
- **Across the case:** Case timeline, Lateral movement, RDP connections (map), IP addresses (event logs).
- **System profile:** System, Network settings, Hosts file, Security settings, Audit policy, Software, Group Policy & DNS server, Certificates (AD CS).
- **Access & logons:** Users & groups, Logons, Logon sessions, Domain controller authentication, Credentials, Remote Desktop, SSH, Web server logs, Web server files.
- **Program execution:** Prefetch, Amcache files, BAM / DAM, Shimcache (presence, not execution), PCA, PowerShell history, LOLBAS binaries, Programs in user-writable folders, Other execution evidence.
- **Persistence:** Autostart, Services, Scheduled tasks, WMI, BITS jobs.
- **Files & user activity:** Recent files & MRUs, LNK files, Jump lists, ShellBags, Browser history, Windows Timeline, UserAssist, Taskbar (FeatureUsage), USB & storage devices, SRUM.
- **Deleted & recovered:** Recycle Bin, Volume shadow copies, Deleted registry entries, Registry transaction logs.
- **Linux, Network logs:** See the page entries below.
- **Case files & tools:** Browse filesystem, Evidence files, Case files (the case server's pages), Case hosts, Processing time.
- **Reference:** Event log overview, Registry reference, Symbols reference, DFIR reference (dfir-scripts).

A memory image's page (`CaseMemory.html`) has the Memory pages, followed by My flags, the references and Case hosts.

#### Linux and network-log pages

Each host's kind comes from the parsers that produced its records: **Windows**, **Linux** (a UAC collection) or **Network** (the Network host, or a host with only network logs). The menu shows groups for the kinds of hosts currently shown, so Linux hosts have no empty Windows pages. When several host kinds are present, each kind is compared using its own fields.

A Linux host's **Overview** shows its host name, OS and kernel, time zone, UAC collection time, accounts that can log in, accounts in admin groups, uid 0 accounts besides root, SSH logons, last login, failed logins, sudo commands, enabled systemd units outside packages and snapd, cron jobs, SSH keys, ld.so.preload, shell history, executables in temporary folders and unusual SUID files.

The Network host's **Overview** shows log sources, records, devices, time span, connection records, denies, largest transfer, web requests, tools' user agents, possible scanning, VPN sessions and users.

**Linux** (from the steps in [Linux systems: UAC collections](#linux-systems-uac-collections)):

**System & accounts**

Shows the system and UAC collection details: version, times, run as and command line. Each account includes uid, groups, admin groups, shell, password state and hash type, last change and expiry; uid 0 is marked. **Only accounts that can log in** is on by default. The page also shows sudo rules.

**Logins & SSH**

Correlates failed logons with a subsequent logon from the same address. An address qualifies when it failed 5 times or more and logged on at or after its first failure. Failure counts use the largest count from sshd's auth log lines, btmp and auditd's failed password checks, because one attempt can appear in several sources. Logons from sshd, wtmp and auditd count once, regardless of how many sources record them.

For each qualifying address, the page shows the users tried, failure times, subsequent logon, method, number of logons that followed, minutes since the first failure and logons before failures began. A logon as a user whose authentication had failed is red (guessed). A key-based logon after failed passwords also qualifies. These correlations are raised on **Start here**.

The page also shows SSH logons and failed SSH logons from the system's own auth logs, grouped by user and address, with “invalid user” marked; sudo commands (who, as whom, where and what); logins from wtmp, utmp and lastlog; failed logins from btmp; boots and shutdowns. It is capped at the 3,000 newest entries.

**Processes & network (live)**

Shows a live collection's processes: pid, parent, user, start, program (marked “(deleted)” where applicable), command line, folder, environment, MD5 and notes. **Hide kernel threads** is on; **Only processes with notes** is available. Red notes identify a program in a temporary folder or memory, or a kernel thread's name used by a process that runs a file. Amber notes identify LD_PRELOAD outside system libraries or a process not listed by ps.

Listening sockets (**Hide loopback**) and connections include their processes. Live process and socket data are empty for a disk image. The page also shows network settings: interfaces and addresses, DNS servers, routes, neighbours (ARP/NDP), iptables rules and policies, and nft's ruleset.

**Packages, storage & containers**

Shows installed files that differ from their packages, using dpkg -V and rpm -V. A program or library with a changed digest, other than a configuration file, is red and raised on **Start here**; a missing file is amber. **Hide configuration files** is available.

Containers are marked and raised on **Start here** when privileged, sharing the host's processes, mounting the host's root or mounting the container engine's socket. The page shows each container's changed files and images.

Every installed package includes its install or upgrade time, with **Only in the 14 days before the collection** available. The package count appears as context on **Start here**. Mounts have **Hide the kernel's own** on by default; removable block devices are marked.

**Persistence**

Shows cron, anacron, at and cron.* scripts; systemd units with state, location, commands and user (**Hide packages' and snapd's units** on); allowed SSH keys with fingerprint, forced command and options; and start-up files with their first lines. Start-up files include rc.local, ld.so.preload, profiles, motd scripts, udev rules, autostart, modules and init.d.

**Shell history**

Shows every command per user and shell in file order, with its time when the shell recorded one. The page keeps the first 20,000 commands.

**Audit log (auditd)**

Reads the host's `audit.log` and shows:

- Keystrokes from pam_tty_audit's TTY records and the shell's USER_TTY command lines, as `aureport --tty` shows them. Long runs of one key are shortened on the page, for example `<backspace> ×45`. A single line typed into sudo, su, passwd, ssh, login, mysql or another program that requests a password is treated as a password unless it is “yes” or “no”. As on the Credentials page, it is hidden until **Show secret values** is enabled. While hidden, it is excluded from the page filter, case search and flagged rows; the summary file itself still contains it.
- Commands run through sudo (USER_CMD).
- Logins and logouts (**Only failed** off).
- Failed authentication by account and address.
- Account and group changes (**Hide role changes at login** on).
- Security changes: SELinux enforcing and permissive modes, policy loads, audit rule changes, promiscuous mode and abnormal ends.
- SELinux denials by domain, program, permission and target type. Program and uid come from the SYSCALL record of the same event.

**By** is the login's uid (auid), or otherwise the process's own uid. System accounts (uid 1-999) are red. The page is capped at the 3,000 newest entries.

**Files worth a look**

Uses the bodyfile to show:

- rkhunter's known rootkit files and folders, following its default-mode checks. Each rootkit's file paths containing a regular file, and folder paths containing a folder, are red. Possible rootkit paths are amber, with rkhunter's description of each. The lists come from rkhunter 1.4.6, read by bash from its script and compared with its own checks: the same 761 and 209 paths. Hits are raised on **Start here**. Its kernel symbol checks require /proc/kallsyms, which a collection does not contain.
- Executables in /tmp, /var/tmp, /dev/shm and /run/user.
- SUID and SGID files, with **Hide the usual places** on.
- Files changed in system folders and homes in the 14 days before collection.

Each list is capped at 2,000 entries.

**GTFOBins**

Checks data read by the other pages against the GTFOBins catalogue. See [GTFOBins (Linux)](#gtfobins-linux).

**Sigma rules**

Runs SigmaHQ's Linux detection rules against data present in the collection. See [Sigma rules (Linux)](#sigma-rules-linux).

**Covering tracks**

Checks for missing or changed data:

- History files that are links (red when linked to `/dev/null`), empty, or not written since 3 or more of their user's logons. This applies only to a shell's history in its user's home: root's is `/root/.bash_history`, and a program history such as `.mysql_history` is written only when that program runs.
- Live processes with `HISTFILE=/dev/null` or an empty HISTFILE.
- Logons missing from wtmp: a terminal logon recorded by auditd without a wtmp login within 2 minutes for the same user, or any user if the account has since been deleted; a lastlog login later than that user's latest wtmp login; or an empty or missing wtmp. Logons without a terminal, such as scp, never write wtmp.
- System logs (syslog or messages, auth.log or secure, audit.log, kern.log, wtmp) that are empty, or missing while rotated copies exist.
- A log whose last line is later than its file's modified time, indicating the time was set back. A whole-number-of-hours difference may reflect the log's time zone and is amber.
- A system log kind ending 24 hours or more before the latest line of any log, or before a live collection's start.
- A silence of 6 hours or more that does not end with a boot. Boot evidence is wtmp, auditd's SYSTEM_BOOT or the kernel's start, with logging resuming within 30 minutes.
- Hits on the Sigma page for ATT&CK T1070 (Indicator Removal).

These checks are raised on **Start here**. On a real CentOS 7 server where none of these conditions occurred, nothing was raised: both silences, a three-day shutdown and an unclean stop, ended with a boot.

**Network logs** (for every host with records loaded by `th_log_load.py`: the Network host or a host's own logs):

**Log sources**

Shows each source (profile), with records, kinds, devices, first and last time, and records without a time.

**Connections**

Groups source, destination, port and protocol, showing records, bytes, denied, first and last for the 500 most frequent groups. Possible scanning means a source reached 10 or more ports or 25 or more hosts.

**Beaconing**

Lists source → destination pairs, including port and, for web requests, URL host, that connect at regular intervals. Each pair is scored per UTC day using RITA's beacon score, described below. Scores of 0.7 or more are listed.

**Denied traffic**

Uses the same grouping as Connections for records whose action or rule says deny, drop, block or reject.

**Largest transfers**

Shows the 200 largest records by bytes, each linked to its record.

**Web requests**

Shows status codes; tools' and scripts' user agents (curl, wget, python, sqlmap ...) and their clients; and domains by requests, clients and bytes.

**Users & VPN**

Shows VPN sessions with public and assigned addresses, and every user name seen with its source address.

**Start here** also raises uid 0 accounts besides root, accounts needing no password and ld.so.preload as **look first**. Executables in temporary folders, unusual SUID files, 20 or more failed SSH logons, possible scanning, beaconing scored 0.9 or more and tools' user agents are **worth a look**.

**Beaconing** uses [RITA](https://github.com/activecm/rita) v5's scoring method (Active Countermeasures). For each source → destination pair with 4 or more distinct times in a UTC day, four equally weighted components score from 0 to 1:

- **Intervals:** sort the seconds between connections and drop leading zeros. Bowley skewness, (Q1 + Q3 − 2·Q2)/(Q3 − Q1), is counted only when Q3 − Q1 is 10 or more and the median differs from both quartiles; it scores 1 − |skew|. The median absolute deviation (MAD) scores (median − MAD)/median. The component is their mean.
- **Sizes:** apply the same calculation to each record's bytes, as supplied by the log: sent, received or total.
- **Spread:** divide the day's window into 24 parts and count connections in each. Use 1 − the coefficient of variation of those 24 counts, or, when 11 parts or more are in use, the bimodal fit (parts grouped by height), whichever is higher.
- **Duration:** when 6 parts or more are in use, take the larger of the fraction of the window spanned by the pair and its longest run of parts in use divided by 12.

The window runs from the day's first to last connection or web request in the logs. Partial-day coverage therefore produces 24 shorter parts. *Every* is the median interval; a source sending bursts shows the burst's spacing. For example, NetBIOS name broadcasts go out three at a time, a second apart. A high score indicates regularity, not malicious activity: updates, time synchronisation, NetBIOS and web analytics can also score highly.

#### Time window

**Time window**, in the header beside the flags, filters every summary table to a UTC period. Either end can be left open. A row remains when its time overlaps the window: its times are all values that are UTC times, such as an event time, first and last seen, or a key's last write. The span from the earliest to latest must touch the window.

Rows without a time, such as settings, accounts and installed programs, remain unless **Keep rows without a time** is cleared. Each table's count reports rows outside the window. A line at the top of every page shows the window with **Change** and **Clear**. Menu, Overview and Start here counts remain case-wide. The window is stored per case for the browser tab until cleared or the tab closes.

#### Locked search

**Lock search**, beside Time window, applies the case search words to every table on every page opened from the menu until **Unlock**. It accepts every word, `"phrases"`, `-exclude`, `OR` and brackets, as in record search. Without the lock, pages opened from the menu start unfiltered.

Enter the words, then press the button; it displays the words while locked. A new search replaces the locked words. A table's own filter still affects only that table. As when opening a section from search results, table checkboxes start off so all matches appear. A line at the top of every page identifies the locked search. Like the time window, the lock is stored per case for the browser tab. When both are set, a row must match both.

#### Leads

**Leads**, beside Alerts in the menu, lists each host's leads, scored from its records during post-processing without a model. See [Leads](#leads-what-each-hosts-alerts-add-up-to) for their definition and scoring. Each entry shows the score, time, alerts (more than five are folded), scoring reasons and links to its window on the case server's **Alerts & EVTX** and **Every record** pages. The window runs from 15 minutes before the first alert to 30 minutes after the last.

Leads are ordered by highest score; **Only score 3 or more** narrows the list. When served by the case server, the page links to the Playbook page, which contains Ask AI's accounts of the leads. Scoring adds a few seconds per host to post-processing and is stored with each host's summary section. `theramin playbook` explains the leads as the summary scored them; a host with an outdated summary is scored again first.

#### LOLBAS binaries

**Program execution → LOLBAS binaries** uses output already written by a full run; it requires no new parser. It lists programs named by the [LOLBAS catalogue](https://lolbas-project.github.io) that appear in execution evidence: certutil, mshta, rundll32, regsvr32, bitsadmin and some 240 others that can download, run, hide or bypass. Each row represents one host and program:

- **Can be used to:** catalogue categories (Download, Execute, AWL Bypass, ADS, ...). MITRE ATT&CK IDs appear under the name, which links to the program's LOLBAS page.
- **Ran:** first and last run from Prefetch, BAM, PCA, UserAssist, Security 4688, Sysmon 1 and SRUM. A program found only in Amcache or Shimcache is labelled “present only”; those timestamps are not runs.
- **Paths and evidence:** every observed path, merged across sources. Prefetch's `\VOLUME{...}\` and BAM's `\Device\HarddiskVolumeN\` are interpreted as `C:\`. Each path includes record counts by source and Amcache SHA-1s, and is marked **listed** (a catalogue location), a usual place in brackets, or **outside its usual folders**.
- **Users** and **command lines:** Security 4688 and Sysmon 1 only, up to 50 per program, newest first. Each includes its parent process and run count.

A listing is not a finding: a normal host shows 20 to 60 of these programs, nearly all from ordinary Windows use. Review command lines and paths outside usual folders. The catalogue gives one install layout per program. Theramin also considers a path usual when it is in the program's own install folder (Office Click-to-Run's `root\` and update staging folders), its per-user app folder (Teams' `stage\`), a listed folder's 32/64-bit twin (`System32` and `SysWOW64`, `Framework` and `Framework64`), a Store app's package folder, or Windows' component store (`WinSxS`). A same-named program from another product, such as a development tool's `csc.exe`, is also marked outside.

**Start here** raises Windows' own binaries that ran outside their usual folders as **worth a look**, and other programs, such as an installer's `Update.exe`, as context. A program seen only on disk is not raised. The saved query `lolbas_binaries` provides the same rows by path and source, with a time range.

The catalogue ships with Theramin in `reference/lolbas/`, with its source, fetch time and SHA-256 in `SOURCE.json`, so the page works offline. `scripts/update_lolbas.sh` fetches a newer copy or reads a separately downloaded `lolbas.json` using `scripts/update_lolbas.sh lolbas.json`. Reinstall, then use option 6 to rebuild a case's summary with it. The catalogue is GPL-3.0, as Theramin is.

#### GTFOBins (Linux)

**Linux → GTFOBins** checks a Linux host against the [GTFOBins catalogue](https://gtfobins.github.io): Unix programs that can provide a shell, run commands, or read and write files when run SUID, through sudo or with file capabilities.

The page has three lists. Each includes **GTFOBins' entry** from the shipped catalogue: its comment, each displayed function's description and examples for the row's context, and anything inherited from another named program. These details are stored in the summary for air-gapped use. Each entry also has an **(online)** link to its GTFOBins page and the catalogue's MITRE ATT&CK IDs.

- **SUID and SGID programs:** bodyfile entries usable in the catalogue's SUID context. A root-owned SUID file runs with root's rights (red); another owner's SUID file or SGID alone (the file's group's rights) is a lesser step (amber). For example, `ssh-agent` is SGID on Red Hat systems. Programs SUID by design, such as passwd, su, sudo, mount and pkexec, have no entry in that context and do not appear. **Changed**, the inode's change time, is when a `chmod u+s` was made.
- **sudo rules:** rules allowing a catalogue program with a sudo-context entry. An editor, pager, find or package manager allowed as root provides a root shell, regardless of the rule's intent. Cmnd_Alias names are followed and NOPASSWD is marked. An `ALL` rule appears on System & accounts.
- **Command lines:** commands resembling catalogue examples of a shell, reverse or bind shell, command, library load or privilege escalation. Sources are every distinct shell history command, sudo commands from auth logs, auditd's USER_CMD and a live collection's processes, as retained by their pages. A command matches when it runs the program, including behind sudo, env, nohup and similar wrappers, and contains every word of an example except its placeholders (host, port, `/path/to/...`). A shell alone, such as `sudo /bin/sh`, does not count. Theramin's own patterns, labelled as such on the page, cover common forms the catalogue expresses differently or omits: `/dev/tcp` redirections, Python's `pty.spawn`, `nc -e`, a named pipe between a network tool and shell, `find -exec sh`, and an interpreter one-liner running a shell.

**Start here** raises root SUID programs the catalogue can turn into a shell, sudo rules that provide a root shell and any matching command line. File capabilities (`getcap`) are not in the collection, so the capabilities context is not used.

The catalogue ships with Theramin in `reference/gtfobins/`, with its source, fetch time, SHA-256 and GTFOBins project commit in `SOURCE.json`, so the page works offline. `scripts/update_gtfobins.sh` fetches a newer copy or reads a separately downloaded `api.json` using `scripts/update_gtfobins.sh api.json`. Reinstall, then use option 6 to rebuild a case's summary with it. The catalogue is GPL-3.0, as Theramin is.

#### Sigma rules (Linux)

**Linux → Sigma rules** runs [SigmaHQ](https://github.com/SigmaHQ/sigma)'s Linux detection rules against a Linux host's records: `rules/linux/` and Linux emerging-threats rules, 244 in release r2026-07-01. It uses Theramin's own matcher; no other engine is installed.

Each matching rule shows its level, author, ATT&CK techniques, rule text, match locations and count, times, actor, matched data with its records, and the rule's own false positives. **the rule** contains SigmaHQ's original YAML from the shipped copy, stored in the summary for air-gapped use, with an **(online)** link beside it. A rule runs only against data containing every field it reads. The page lists rules that ran nowhere and explains why: for example, a rule requiring the process that wrote a file cannot run on a bodyfile that lacks that information.

**process_creation rules**

Run on a live collection's processes (program, command line, parent, user, folder); sudo commands from auth logs and auditd's USER_CMD (with sudo as parent); and shell history. History supplies every distinct line, each command in a pipeline or list (`a \| b`, `a && b`), the program behind sudo, env, nohup, timeout and similar wrappers, and command lines passed to `su -c` or `sh -c`, as separate events. The program is taken as typed, with bare names represented as `/name`, so a rule's `endswith: '/curl'` matches `curl`.

**auditd rules**

Run on audit.log records individually. Auditd's hex-encoded values are decoded: EXECVE arguments, PATH names, PROCTITLE and USER_CMD commands. A SYSCALL record's syscall name is resolved from its number and architecture using auditd 3.1.2's tables for x86_64, i386 and aarch64, as named by the rules.

**keywords (no service, sshd, auth, syslog, cron, sudo, vsftpd, clamav, guacamole) rules**

Run on system log lines from the Logs step and journal, using the service's program or file. With no service specified, every shell history line is included too. Web requests, whether parsed or present in a web server's syslog lines, are excluded: their text is client input, which Sigma's web server rules read.

**file_event rules**

Run on every file listed in the bodyfile. A match applies whenever the file was made, so both birth and change times are shown.

**network_connection rules**

Run on a live collection's outgoing sockets with their programs.

Matching follows the Sigma specification: whole, case-insensitive values with `*` and `?` wildcards; `contains`, `startswith`, `endswith`, `all`, `re` (case-sensitive unless `|i`) and `cidr`; keywords anywhere in a line; and conditions using `and`, `or`, `not`, parentheses and `1 of` / `all of`. Rules using other features are listed as unsupported; none do in r2026-07-01.

The matcher was compared with pySigma's SQLite backend for every rule using 159,440 events from a real CentOS 7 server and a constructed event for each part of each rule. Both produced the same matches. DuckDB first selects candidate rows by, for example, an auditd rule's record type, keyword or file name. This selection was checked against reading every row and produced the same results. A host's rules take seconds to run: 5 s for that server.

**Start here** raises up to five matched high or critical rules and counts medium rules. A hit reflects the rule as SigmaHQ wrote it; some matches are routine on servers. For example, Linux Keylogging with Pam.d matches every keystroke record written by pam_tty_audit. Review each rule's false positives.

The rules ship with Theramin in `reference/sigma/`: the rules, `SOURCE.json` with the release and archive SHA-256, the release's `LICENSE.md`, and the Detection Rule License text. `scripts/update_sigma.sh` fetches the latest release, a tag such as `r2026-07-01`, or a separately downloaded release `.tar.gz`. It refuses releases whose licence no longer names the Detection Rule License 1.1. Reinstall, then use option 6 to rebuild a case's summary with it. The rules use the [Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License); the page names each author and links to the rule, and the summary contains the licence text.

#### Hosts file

**System profile → Hosts file** shows `Windows\System32\drivers\etc\hosts`, read by parser `hostsfile` into `Network_Info/hosts_file_<HOST>.jsonl`. It includes every mapped name; notable mappings (names pointed at this machine or elsewhere, Microsoft, update and security sites); the file's text and hash; any adjacent `hosts.*`; and SYSTEM's `Tcpip\Parameters\DataBasePath`, the folder Windows actually reads. A non-default folder is flagged.

#### Domain controller authentication

**Access & logons → Domain controller authentication** reads Security event logs already loaded by a full run, with no new parser. It appears for hosts that logged Kerberos ticket events 4768, 4769 or 4771, which only domain controllers write. For each DC, it shows:

- **Counts:** TGT requests (4768), service tickets (4769), pre-authentication failures (4771), NTLM validations (4776), and failed authentications for user and machine accounts.
- **Failed authentication:** 4771, failed 4768 and failed 4776, grouped by account, protocol, source (client address, or workstation name for NTLM) and failure. Decoded codes include 0x18 (bad password), 0x6 (unknown user), 0x12 (disabled, expired or locked out), 0xC000006A (bad password), 0xC0000064 (unknown user) and 0xC0000234 (locked out). Each row includes the account's highest failure count within 10 minutes across all sources and protocols, which can exceed the row's count. A count of 5 or more is flagged as brute force. Machine accounts are listed but hidden by default and not flagged: their bad passwords occur in bursts after password changes.
- **Possible password spray:** one source failing for 5 or more accounts within 60 minutes. Unknown names are excluded because they indicate enumeration.
- **RC4 service tickets (Kerberoasting pattern):** 4769 tickets with RC4 encryption (0x17, 0x18), excluding machine-account and krbtgt services, grouped by service, requester and address, with ticket options. Legacy RC4-only systems also produce these. Tickets for a domain with a trust recorded by the DC are listed separately.
- **Trusts created, removed or changed:** 4706 (created), 4707 (removed), 4716 (changed) and forest trust names (4865-4867). Details include domain, direction (inbound: it trusts this domain; outbound: this domain trusts it), type, attributes (forest transitive, quarantined, ...), SID and actor.
- **RC4 tickets across a trust:** RC4 service tickets whose service is a domain named in those events. These are referrals across the trust, not Kerberoasting; RC4 is used when the trust has no AES keys. Trusts older than the logs cannot be recognised this way, so a domain-like service name in the Kerberoasting table is likely a trust referral.
- **TGTs without pre-authentication (AS-REP roasting):** successful 4768 events for user accounts with pre-auth type 0.
- **RC4 TGTs for user accounts:** a legacy client, or a hash used as a key (overpass-the-hash).
- **Unknown account names:** 4768 status 0x6 and 4776 0xC0000064, grouped by source with attempted names.
- **TGTs by user account:** each account's TGTs, source addresses, first and last.

The checks follow the bundled event reference's detections. **Start here** raises a spray, AS-REP roasting and a trust created as **look first**; RC4 service tickets, repeated failures, enumeration, RC4 TGTs and a trust removed or changed are **worth a look**. The same views over any time window are saved queries: `dc_failed_authentication`, `dc_rc4_service_tickets`, `dc_tgt_without_preauth`, `dc_tgt_by_account`.

#### Defender detection logs (MPDetection)

**Defender detection logs** runs in a full run as step `defender_mpdetection`, parser `defender`. `th_mpdetection_parser.py` reads Microsoft Defender's detection logs, `ProgramData\Microsoft\Windows Defender\Support\MPDetection-*.log`, and Microsoft Antimalware's `Support` folder. It writes `Defender/mpdetection_<HOST>.jsonl`: one `defender:mpdetection` record per DETECTION line, containing a threat and one resource where it was found (`file`, `process` with PID and start time, `regkey`, `taskscheduler`, ...), timed in UTC as Defender wrote it.

These logs are separate from event logs and can retain detection names after the Defender event log is cleared or rolls over. Service and signature-version lines are not retained. Each log read also produces one `defender:mpdetection_log` record with its entries, first and last entry, and detections.

At the bottom of **Alerts**, **Microsoft Defender detection log** shows each host's log and detection counts, the detections, and every MPDetection log in its evidence zip. Each log links to the case server's view of it from the zip. This also works for hosts processed before the parser, using `Files.zip`. **Start here** raises detections as **look first**.

#### Volume shadow copies

**Volume shadow copies** reads output already written by a full run, with no new parser. It lists every shadow copy the host has or had: creation time (VolumeSnapshot-Driver 106's CommitTime, in UTC); whether its store file (`System Volume Information\{ID}{3808876b-...}`) remains in `$MFT`, live or deleted; size; boots that listed it; and the Volsnap event that removed it when the logs support that correlation.

The page also shows commands that delete, resize, create or read shadow copies: vssadmin, wmic/Win32_ShadowCopy, diskshadow, wbadmin, ntdsutil IFM and esentutl /vss. Sources are process-creation events, PowerShell events and PSReadLine history; deletion commands are flagged. Below these are VSS, System Restore, Volsnap and Backup events; files opened inside a snapshot; Prefetch for those programs; VSS service start types (flagged when disabled); System Protection volumes; and FilesNotToSnapshot.

The Overview has a **Shadow copies** line. A live store file means the copy remains on the volume and can be mounted from the image with `vshadowmount`. KAPE and CyLR collections do not include it.

#### RDP bitmap cache

**RDP bitmap cache** runs in a full run as step `rdp_bitmap_cache`, selector `rdpcache`. Each profile's `AppData\Local\Microsoft\Terminal Server Client\Cache` contains pieces of screens that user saw on other machines over Remote Desktop: 64x64 tiles of windows, consoles, file listings and text retained by the RDP client.

`th_rdp_bitmap_cache_parser.py` reads `Cache????.bin` (Windows 8 and later) and `bcache2/22/24.bmc` (older clients). Under `Network_Info/RDP_Bitmap_Cache/<user>/`, it writes:

- `<file>_collage_NN.png`: tiles in cache order, 64 per row, up to 2,048 per page.
- `<file>_tiles.zip`: each tile as a separate PNG.
- `rdp_bitmap_cache_<HOST>.jsonl`, in `Network_Info/RDP_Bitmap_Cache/`: one record per cache file.

**Access & logons → Remote Desktop** ends with a **Bitmap cache** section showing cache files (profile, format, size, last written and tile count), followed by each file's pages at actual size. Scroll inside the box; clicking opens the image alone. The Overview has an **RDP bitmap cache** line.

Neighbouring tiles often join, but screen reconstruction is manual. Tiles have no timestamps: the file's last write identifies the last session that added to it. The parser produces the same pixels as ANSSI's BMC-Tools for every 64-pixel-wide tile. Narrower tiles at a screen's right edge are read at their own width, unlike BMC-Tools.

#### Store and AppX apps

**Store and AppX apps** runs in a full run as step `appx_packages`, selector `appx`. It records every app package registered by Windows, including Microsoft Store apps. `th_appx_parser.py` reads `ProgramData\Microsoft\Windows\AppRepository\StateRepository-Machine.srd` (Windows' package record, read from a copy with its `-wal`) and SOFTWARE's `Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore`. It writes `Installed_Software/appx_<HOST>.jsonl`:

- `appx:package`: one record per package, with name, version, type (main, framework, resource, bundle), origin (Windows' PackageOrigin: Inbox, Store, developer signed or unsigned, line of business), install folder, provisioned status, and each registered user with registration time.
- `appx:install`: one record per main or framework package and user, timed at that user's package registration and included on the timeline.
- `appx:provisioned` and `appx:deprovisioned`: from AppxAllUserStore's Applications and Deprovisioned keys, identifying packages assigned to every new user and packages removed from that list.

Each package's source is labelled **Inbox** (part of Windows); **Store, provisioned** (in the image, assigned to every user); **Store, installed by a user** (from the Store, not in the image); **Sideloaded** (developer-signed or unsigned); or **Line of business**. “Provisioned” is added when applicable; Edge and Teams are developer-signed and provisioned.

Triage collections usually omit AppRepository. In that case, the parser reads registry per-user lists instead: `appx:user_registered` contains package, user and key last-written time, but no origin. The database is retained in `files_<HOST>.zip`.

**System profile → Software** includes a **Store and AppX apps** table with users and install times. Frameworks are hidden by default; a toggle hides Inbox and provisioned apps. **Start here** lists user-installed Store apps as context, and sideloaded or unsigned apps absent from the image as **worth a look**.

#### Package deployments

Below that table, **Package deployments (AppXDeploymentServer log)** shows every package operation recorded in `Microsoft-Windows-AppXDeploymentServer/Operational`, with no extra parser. Each row is an operation with its time; Windows' operation name (Add, Register, Stage, Update, Remove, Provision, AddFromAppInstaller, ...); package; operation argument (a package name, `.msix` file name or download content hash); user; calling process; and result, including Windows' error text on failure.

Calling-process context distinguishes svchost services (Windows and the Store), Settings (a user), and PowerShell or App Installer (a sideload). Packages no longer installed are marked when StateRepository was read. Housekeeping operations are hidden by default. Toggles restrict the view to failures, or to removals and packages gone. **Start here** lists packages installed from a script host or through App Installer as **worth a look**, and packages removed or gone without a logged removal as context.

#### RDP connections across the case

**Across the case → RDP connections (map)** combines all hosts' RDP events and RDP client history:

- **Diagram:** three columns show outside addresses and names connecting in (left), case hosts (middle), and destinations reached by those hosts (right). Connections between case hosts are arcs beside the middle column. Line width reflects event count. Red indicates a public source address; orange, failed sign-ins only; accent, connections between case hosts. Click a box to isolate its connections or hover a line for counts.
- **Connections:** source, destination, users, events, sign-ins (4624, 21, 25, 4778, 1149), failed sign-ins (4625), connection attempts (RdpCoreTS 131), client events (RDPClient 1024/1102), RDP client history entries, first and last time, event IDs, and hosts whose logs recorded the connection. Rows can be flagged into the client report.
- **Outside the case:** each outside address or name, client names seen with it, case hosts it connected to, and notes.

An address is identified as a case host when a client name associated with it names that host, or when it is the host's own address and no other name is associated with it. Client names come from 4778/4779 ClientName, or 4624/4625 WorkstationName when it is not the server's own name. Because addresses are reused across networks, names take precedence over conflicting addresses; the box shows **!** with the reason.

A server name in RDP client history or RDPClient events identifies a case host when its first label matches that host's name. IDs used instead of server names, as with Hyper-V VMConnect and cloud desktops, are grouped in one box. Local console sessions and self-connections are excluded, with the omitted count shown.

Removing a host through Case hosts removes only connections recorded exclusively by that host. Selecting one host shows its connections regardless of which host recorded them.

#### Lateral movement across the case

**Across the case → Lateral movement** lists every system-to-system path recorded by the hosts' Security logs. Each row groups source, destination and method, with accounts, count, first and last time (opening the first record), details and recording hosts:

- **network logon:** 4624 with logon type 3 (network) or 8 (network, clear text), grouped by source address and workstation name. Details include authentication package and logon type.
- **explicit credentials:** 4648 on the source system targeting another server, excluding localhost and itself. Includes the account, credentials used and program.
- **admin share:** 5140 for ADMIN$, C$ and other drive shares. IPC$ is excluded because every named pipe uses it.
- **run in a network logon:** a service installed (4697), task created (4698) or process started (4688) by a type 3 logon session from another address, matched by logon ID. This identifies what a remote session ran. PsExec, smbexec, Impacket and remote administration tools appear here, tied to the logon's address and account. Events 4697 and 4688 require Security System Extension and Process Creation auditing.
- **service ticket:** a DC's 4769 for a computer's service, requested by a user account from an address. It records that address reaching the computer, including computers not imaged. Tickets for the DC's own name are excluded because every logon requests them.
- **RDP:** events used by the Remote Desktop page.

Machine accounts and ANONYMOUS LOGON are excluded. Address and name resolution follows the RDP map, with the workstation name recorded alongside a network logon's address as an additional name source. **Only between case hosts** and **Leave out service tickets** narrow the table. WinRM and WMI sessions appear as network logons because their own logs provide no address. The page records paths without judging them, for analyst and Ask AI review.

#### Activity clusters across the case

**Activity clusters**, first in the menu's Triage group, joins leads from different hosts into activity clusters (`incidents` in the data and Ask AI's leads run). Clustering and scoring occur during post-processing without a model. A lead joins another host's lead when either condition holds:

- A Lateral movement path between the hosts falls within both leads' windows, widened by an hour. These windows use the time from which each lead's account is read, not its last alert, which may be days later. A group of like records spanning more than a day counts only at its start: daily account logons do not tie leads, but the first logon may. Service tickets and explicit credentials used by a machine account appear with a cluster but do not create ties.
- Both leads name the same account, IP address, service, task or program written to a user-writable folder within 24 hours. A name appearing in leads on more than a third of the hosts (at least 3) creates no tie; examples include an administrator account or DC address. Programs, services and tasks also create no tie when two leads share more than three of them, as with an installer run on both hosts.

Leads whose every alert matches a known pattern join nothing. A single-host lead forms its own activity cluster when a host or address without a lead in its window reached it through a remote session that ran something, an admin share, explicit credentials or RDP.

**Score** starts with the highest lead score, then adds:

- 2 for each additional host tied by lateral movement and 1 for each tied only by names in its lead, up to 6.
- 2 when a remote session ran something.
- 1 for an admin share or explicit credentials.
- 1 when only shared names create the tie.

**Why this score** explains each contribution. Each row opens its leads, ties and lateral movement within their windows. Scores rank review order; they are not verdicts.

#### Case timeline

**Case timeline**, first in Across the case, displays the case with one row per host and time running left to right. Leads appear as dots at their first alert, larger and redder for higher scores, with a bar marking each window. Each Lateral movement path is an arrow from the source row, with a dot at its start, to the target row at its first time as recorded by one host. Activity clusters are shaded bands across their hosts' rows. Addresses and names that are not case hosts share the top row, **outside the case**.

- **Moving around:** use **Whole case**, **+** and **−** (zoom), **◀** and **▶** (earlier and later), **Go to an incident** (the 40 highest), or drag across the chart to zoom to a period. If set, the header's time window determines the initial view. Only hosts with something in view have rows, ordered by first appearance.
- **Which paths:** remote sessions that ran something, admin shares, explicit credentials and RDP appear initially. Checkboxes add network logons and service tickets, which are numerous.
- **Details:** hover an item for a brief description or click for details below the chart. A lead shows alerts, reasons and window links; a path shows accounts, details and records; an incident shows hosts and reasons.
- **Map of hosts:** the second tab shows who reached whom during the displayed period using the selected methods. As on the RDP map, outside sources are on the left, case hosts in the middle with inter-host arcs, and outside destinations on the right. Each line groups source, destination and method; width reflects count, and colour distinguishes a remote session that ran something, other strong methods, network logons and service tickets. Hover a line for accounts, times and recording hosts; click a box to isolate its paths. Zoom controls and **Go to an incident** also narrow the map.

#### Deleted registry keys and values

**Deleted registry keys and values** runs in a full run as step `registry_deleted`, selector `regdeleted`. `th_registry_deleted_parser.py` uses yarp in `/opt/yarp_venv` to read the image's SYSTEM, SOFTWARE, SAM, SECURITY, Amcache.hve and every NTUSER.DAT and UsrClass.dat. It searches free cells, data beyond the last hive bin, cell slack, and entries beyond a live key's value list that the list still points to.

Each hive is read as stored on disk and again after transaction logs are replayed in memory, allowing recovery of entries deleted after the hive's last disk write. Output is `Registry_Settings/Deleted/registry_deleted_<HOST>.jsonl`.

**Deleted & recovered → Deleted registry entries** lists notable entries first: deleted Run keys, services, LSA secrets, SAM accounts and groups, scheduled tasks, Image File Execution Options, Defender exclusions, cleared MRUs, RDP client history and RDP-redirected printers. Routine Windows deletions, including per-user service instances such as `CDPUserSvc_5439b` and Amcache's `PermissionsCheckTestKey`, are listed but not flagged.

Interpret the page as follows:

- **Key last written:** the deleted key's last write before deletion.
- **Deleted by:** the live parent's last write. Deleting a key or value writes the parent, so deletion occurred at or before this time.
- **A key with a partial path (`…\`):** its parent chain is lost.
- **An older copy:** an earlier version of a still-live key.
- **Reused cells:** free cells can be partly overwritten; verify value data before relying on it.
- **Times and text:** 8-byte values falling in 2000–2100 are also displayed as FILETIMEs. Binary UTF-16 text is displayed as text.
- **Credential material:** deleted SAM and SECURITY values can contain encrypted hashes or secrets as hex, as can the SAM parser's own output.

#### What the transaction logs changed

**Registry log replay**, step `replay_hives`, is the first step of a run that reads the registry. Yarp replays each hive's `.LOG`/`.LOG1`/`.LOG2` files into a copy in `Artifact/Registry/`, which the registry parsers read. When logs contain writes absent from the hive file, the step also records replay changes in `Registry_Settings/Replay/registry_replay_<HOST>.jsonl`:

- One record per key added, deleted or changed: `registry_replay:key`, with `change`, `last_written_before` and `last_written_after`.
- One record per value added, deleted or changed: `registry_replay:value`, with `value_name`, `type_before`/`data_before` and `type_after`/`data_after`. Binary data is hex, truncated at 4 KB.

These changes represent registry state at acquisition that the hive files alone omit, usually from the preceding minutes or hours. Added and changed keys use their post-replay last-write time. Deleted keys use their parent's last write, the latest possible deletion time. The step's line reports record counts, and its log names changed hives.

Comparison is limited to key records in the 4 KB pages rewritten by replay. Windows rewrites a key's record whenever its values or subkeys change, so records outside those pages are identical in both copies.

**Deleted & recovered → Registry transaction logs** lists changed keys and value changes, with notable locations first, then newest first. These are the same locations highlighted on Deleted registry entries, including services, Run keys, USB devices and mounted volumes. Notable changes also appear on **Start here**.

### Source files: the Artifact zips

**Source files** runs in a full run as step `copy_artifacts`, selector `artifacts`. `th_artifact_copy.py` zips the volume's source artifacts into `<HOST>/Artifact/files_<HOST>.zip`, preserving their volume layout for download from the case server or use in another tool. Files pass directly from the volume into the zip; nothing is unpacked on disk. The zip has no password and is about 15% of the original size.

Each file is hashed while zipped. `Artifact/files_<HOST>-manifest.jsonl`, also included inside each zip, records the zip, path, volume path, category, size, modification time (UTC) and SHA-256, or the reason a file was skipped.

**`files_<HOST>.zip`**

Contains source files in their volume layout, as detailed below.

**`credentials_<HOST>.zip`**

Contains credential material withheld by the case server: `NTDS\` (ntds.dit and logs); DPAPI master keys (`Microsoft\Protect`, system and per-user) and credential files (`Microsoft\Credentials`); `.ssh` private keys; Chromium's `Local State` and `Login Data`; and Firefox's `logins.json`/`key3.db`/`key4.db`.

**`registry_<HOST>.zip`**

Contains the on-disk registry with logs in `Original/` and replayed registry in `Replayed/`, as detailed below.

**`registry_credentials_<HOST>.zip`**

Contains SAM and SECURITY, both on-disk with logs and replayed.

Each zip includes its host name so it remains identifiable outside the case. Hosts processed before 2026-11-22 have `Files.zip`, `Credentials.zip`, `Registry.zip` and `Registry-Credentials.zip`, with `Files-manifest.jsonl` and `Registry-manifest.jsonl`. Reprocessing replaces those with the new names.

**What `files_<HOST>.zip` holds:**

- **File system:** `$MFT`, regardless of size, and `$LogFile`. Registry files are in `registry_<HOST>.zip`, except that a `--parsers` run without hive replay keeps them in `files_<HOST>.zip` instead.
- **Logs:** every event log (`winevt\Logs\*.evtx`), setupapi logs, Windows Defender logs and detection history (not Quarantine, which contains the files themselves), AnyDesk and TeamViewer logs, firewall log (`pfirewall.log`), WER reports (`.wer`, not dumps), and User Access Logging.
- **Execution and persistence:** Prefetch, RecentFileCache, PCA, scheduled tasks, SRUM, BITS, EventTranscript, WMI repository (`wbem\Repository`) and Startup folders.
- **Configuration and servers:** `drivers\etc`, IIS `applicationHost.config`, Group Policy caches, SYSVOL's `domain` folder on domain controllers, `System32\dns` (DNS debug log and zone files), AD CS CertLog, Windows Search index and notifications database (`wpndatabase.db`).
- **User activity:** users' Recent folders (LNK and jump lists); `.lnk` files on users' Desktop, Downloads and Documents, in Start Menus, Quick Launch and Office's Recent folder; Recycle Bin `$I` files; ActivitiesCache; PowerShell history; `.ssh` (public keys, known_hosts, authorized_keys, config); and RDP bitmap cache (`Terminal Server Client\Cache`, outgoing RDP screen tiles for BMC-Tools or RdpCacheStitcher).
- **Browsers:** browser history, WebCache, Chromium profile files read by Hindsight (cookies, Web Data, preferences, bookmarks, shortcuts, top sites, favicons, extension manifests, but not caches), and Firefox form history, cookies and extension list.

**Never zipped:** `$UsnJrnl`. A file over 2 GB is normally skipped (`--max-file-mb`) and recorded in the manifest. The size limit does not apply to `$MFT`, retained in `files_<HOST>.zip`, or to a domain controller's `Windows\NTDS` contents—ntds.dit, its logs, checkpoint and reserve files, and any subfolders—which are retained in `credentials_<HOST>.zip` regardless of size.

**`registry_<HOST>.zip`.** The whole registry is zipped in both forms as the run's last step, `zip_registry`, also at the end of a `--parsers` run that reads the registry. SAM and SECURITY go into `registry_credentials_<HOST>.zip`; the manifest is `registry_<HOST>-manifest.jsonl`.

- `Original/`: every hive as stored on disk, in its volume layout, with `.LOG`/`.LOG1`/`.LOG2`, `.blf` and `.regtrans-ms` files. This includes every file in `System32\config` (SYSTEM, SOFTWARE, SAM, SECURITY, DEFAULT, COMPONENTS, DRIVERS, ELAM, BBI...), its `TxR` and `RegBack` folders, Amcache, every NTUSER.DAT and UsrClass.dat, and service-profile NTUSER.DAT files (LocalService, NetworkService, systemprofile).
- `Replayed/`: copies read by the registry parsers, with logs replayed by yarp in `Artifact/Registry/` during the run.

Both zips are read back before the folder is deleted. If verification fails, the folder remains and the step explains why. Records' `source_path` still identifies the replayed copy (`Artifact/Registry/...`); that path is under `Replayed/` in the zip. Hosts processed before 2026-11-22 have replayed hives at the top of `Registry.zip` and originals in `Files.zip`. A `--parsers` run without `artifacts` keeps no copy of `$MFT`.

### What is loaded into DuckDB

Every JSONL written by Theramin is loaded into DuckDB. The secretsdump file, `User_Account_Info/secrets_dump-Hashes-<HOST>.txt`, is not loaded. Its LSA secrets and cached domain logons appear on the case summary's accounts page, but not in DuckDB or search. CSV copies for SRUM, Hindsight, Search index, User Access Logging and BITS contain the same records as their JSONL equivalents.

Three record types are deliberately reduced because they accounted for a fifth of all records while adding little:

- **The registry key timeline:** uses every key's last-write time. Each minute with 1,000 or more key writes across all host hives, typically during Windows setup, an update or installation, is summarised as one `registry:key_burst` record per hive. It contains the key count, first and last time, and busiest paths. Every key outside those minutes retains its own `registry:key_last_write` record. On real hosts, bursts contained over 90% of keys. `th_registry_timeline_parser.py --burst-keys 0` retains every key.
- **Machine-wide COM registrations:** `classes:clsid` records from SOFTWARE\Classes are retained only when the server is outside Windows', Program Files' and Defender's folders, or a ScriptletURL is present. All per-user registrations (`usrclass:clsid`, used by the COM hijacking check) are retained.
- **Hayabusa:** runs with `-m low`. Informational rules only relabel events already in event logs (“Proc Exec”, “Logoff”, “NetShare Access”) and are not run. The events themselves remain in DuckDB and search.

## Search (ClickHouse)

Post-processing loads every case's records into ClickHouse for the query server's **Search** page. Search is case-insensitive across each record's message, path and data, with the same results as a substring search. The page provides counts by artifact type, parser, alert level, user, tool, host and case; a clickable histogram to narrow the time range; 100 rows per page; links to each record and everything ±5 minutes around it; and a CSV download.

- **Search text:** every word must appear. `"exact text"` matches one piece, including spaces; `-word` excludes a word. `OR` (uppercase) or `|` matches either side, brackets group terms, and `-(...)` excludes a group. Adjacent words bind more closely than OR: `a b OR c` means `(a b) OR c`. Lowercase `or` is a word. Quote a bracket or `|` to search for it. Unbalanced brackets are accepted: a missing `)` closes at the end. The Case files search accepts the same text. Click a count to filter on it, or `⊖` to exclude it.
- The guide's [How searching works](GUIDE.md#how-searching-works) compares this search with the summary's search box, table filters, keyword lists and saved queries.
- **Service:** ClickHouse runs as `clickhouse-server` on `127.0.0.1:8123`, with data in `/var/lib/clickhouse`. Size settings for a small VM are in `/etc/clickhouse-server/config.d/theramin.xml`.
- **One table, split by case:** all records share `theramin.records`, with one partition per case. Searches, including cross-case searches, read only the requested cases. Removing or reloading a whole case drops its partition at once without requiring free space. Replacing one host's rows rewrites only that case's data. Hundreds of cases are suitable; ClickHouse advises against thousands of partitions.
- **Tables made before 2026-11-19:** these were not partitioned by case. The first load after an update (post-processing, option 6) copies the table into the partitioned structure inside ClickHouse, once. Searches remain available during the copy. ClickHouse's disk needs free space of about the table's size (`theramin space` shows it). With less space, Theramin warns and continues using the old table. To run the migration separately: `th_clickhouse.py repartition`.
- **Manual host load or reload:** use `th_clickhouse.py load /cases/MYCASE/HOST1/HOST1.duckdb`, or menu option 6. Check it with `th_clickhouse.py check`.
- **Another server:** set `THERAMIN_CLICKHOUSE_URL` (and `_USER`, `_PASSWORD`, `_DATABASE`).

### Keyword lists

The **Keyword lists** page is available in each case's header and on the case list. It searches for many terms at once:

- **Matching:** each line is one term, matched as written, including spaces, anywhere in a record, ignoring case. It uses the record search's test: a term's count equals the count from searching `"term"` there, and each term links to that search.
- **Speed:** all terms are matched in one pass over the records. For 300 terms over 11.5 million records, this takes about 3 s.
- **Entering terms:** type terms, add text files (several at once), or load a list. Added files append to the box; nothing is sent until Run or Save. `#` starts a comment line. Terms shorter than 3 characters are skipped because they would match almost everything. Each run accepts at most 1,000 terms.
- **File listings:** `$MFT`, USN, the registry key timeline and CLSID registrations are excluded unless **Include file listings** is ticked. A program name in these records only establishes that its file is on the volume: `nslookup.exe` is in every WinSxS folder.
- **Results:** each term found shows its records, hosts, record types, and first and last time. Terms not found follow, with a CSV download.
- **Stock lists:** Theramin's read-only lists cover attacker tools, credential access, living off the land, remote access/RMM tools, ransomware and anti-recovery, exfiltration, defense evasion and log clearing, and discovery. Load a list, edit it and save it under your own name. The lists avoid terms that match only inside other text, such as `atera` in "lateral" and `takeown` in `SeTakeOwnershipPrivilege`.
- **Saved lists:** plain text files in `THERAMIN_KEYWORDS_DIR`, otherwise `~/.config/theramin/keywords`. The case service uses `/var/lib/theramin-cases/keywords`. Lists are shared across every case on that server and can be copied in and out as `.txt` files.
- **This case's IOC list:** **Save as this case's IOC list** keeps one list with the case for its hashes, addresses, names and paths. It appears first under "This case" whenever that case's page is open. Its location is:
  - Case server: `/var/lib/theramin-cases/state/<case>/case_iocs.txt`.
  - `th_case_query.py` run manually on one case: `case_iocs.txt` in the case folder.

  Option 8 removes the list with the case's state or folder. The cross-case page has no IOC list of its own.

The case summary's **Keyword & IOC hits** page is in Triage after Notable events, with an Overview line. It runs keyword lists against every host's records when the summary is built: option 6, or the end of options 2 and 3.

- **Lists used:** the case's IOC list from either location, plus Theramin's stock lists. `th_postprocess.py --keyword-list NAME` adds a saved list; `--no-keywords` omits the page.
- **Results:** each term found, its records, record types, first and last time, and its newest 10 records with text around each match.
- **Matching:** the same as the Keyword lists page, so counts agree with record search. File listings are excluded.
- **No ClickHouse required:** matching runs on the host's DuckDB file, taking about 8 s for 300 terms over a million records. Results remain available when the summary is opened as a file.
- **IOC hits on Alerts:** the case's IOC hits also appear at the start of the **Alerts** page, with a highlighted line per host and a "This case's IOCs" table above the Hayabusa and Sigma rules. The Overview's Alerts field starts with "Case IOCs: N of M found in K records".

> [!TIP]
> After changing a case's IOC list, run option 6 to update the page.

## Viewing a case: the case server

Menu option 5 controls the [case server](#the-case-server-every-case-all-the-time), which serves every case: **1** starts it and enables it at boot; **2** stops it and disables it at boot; **3** restarts it; **e** opens settings. The first menu invocation on a machine starts the case server automatically, once. After that, only option 5 starts it. Option 8 → 4 lists cases it cannot read.

A case summary opened as a file points its pivot buttons to the case server's `/cases/<name>/`. A server selected in the summary's pivot menu is saved for that case only.

Summaries are sent gzip-compressed, about nine times smaller: a 236 MB summary of 15 hosts transfers as 26 MB. The server compresses each rebuilt summary once, taking a few seconds on its first open, and caches it in memory. A browser with the current version receives only a "not modified" response.

The case server presents each summary's data using the **current** page styles and script from the Theramin installation, not those used when the summary was written. Fixes and new pages reach every case after an install without rerunning post-processing. Pages that require data absent from an older summary say so; option 6 adds it. If a page cannot be rendered from the summary's data, it explains this and links to the summary **as it was written**, using `?original=1` in the address. The `case_summary.html` file is never changed and still opens independently.

While a page waits for the server—a search, pivot, record, filesystem folder or Ask AI answer—the pointer shows progress and a thin bar runs along the top. Downloads and links opened in a new tab do not show this indicator.

### Each case's pages

Each case's pages are under `/cases/<name>/`, or at `/` when `th_case_query.py` runs on one case:

- **`/`:** the **case summary**, with pivot buttons handled by the server. No ClickHouse required.
- **`/search`:** the **record search** across every record, with a Pivots box. Requires ClickHouse.
- **`/query`:** pivot forms and the case's hosts and DuckDB files. Linked instead of record search when ClickHouse does not answer. No ClickHouse required.
- **`/keywords`:** **Keyword lists** (see [Keyword lists](#keyword-lists)). Requires ClickHouse.
- **`/queries`:** **Saved queries**. No ClickHouse required.
- **`/fs`:** **Browse filesystem**, showing a host's folders and files from its `$MFT`. No ClickHouse required.
- **`/evidence`:** **Evidence files**, copied from disk in each host's `Artifact/` zips. No ClickHouse required.
- **`/jsonl`:** **Case files**, the parsers' output. No ClickHouse required.
- **`/reference/`:** an offline copy of the dfir-scripts reference. No ClickHouse required.

Every page's **header** provides record search (or the query page without ClickHouse), keyword lists, saved queries and **Ask AI**, which answers questions using an AI model and the case's records. The summary menu's **File system** group contains **Browse filesystem**, **Evidence files** and **Case files**. The server's pages list the same links, with the file pages after the search tools. **All cases**, the case server's case list, is the last link before the light/dark toggle. Without a summary, `/` shows the query page.

#### `/search`: the record search

The [search](#search-clickhouse) covers every record in ClickHouse. A row's **record** link opens the full record in a pop-up. The **Pivots** box reads DuckDB for "around a time" (alerts and event logs, or every record, on one host) and "a file" (its `$MFT` entries and USN changes). The summary's clock and file buttons open the same pages.

Click a column heading to sort the whole result in ClickHouse; every page and the CSV follow that order. Newest first is the default. Time switches to oldest first, then back to newest first. Other columns cycle through A to Z, Z to A, then newest first. Empty values come last; ties use newest first. Drag a heading's right edge to resize a column; widths are saved in this browser. Double-click the edge to restore automatic widths.

#### `/fs`: Browse filesystem

Browse a host's folders and files from its parsed `$MFT` in DuckDB, without ClickHouse. Deleted entries are included unless their records were reused.

- **Columns:** name; size (for a folder, the entries below it); created / modified / accessed / MFT changed from `$STANDARD_INFORMATION`; created from `$FILE_NAME`; entry and sequence number; deleted; alternate data streams.
- **Tree:** ▸ beside a folder expands its entries in place, indented below it. Nested ▸ controls expand deeper folders. ▾ closes a folder and everything expanded below it. The page's sort and Hide deleted / $SI-before-$FN filters apply to expanded entries.
- **Navigation:** click a folder name to open it as the page, use breadcrumbs to go up, or type a folder (`C:\Users\x`). **This folder and below** lists every entry beneath it, up to 5,000; a folder shows up to 10,000. **Names containing**, **Hide deleted** and **Sort** narrow the listing. Use **Volume** for other collected volumes (D:, E:).
- **Links:** a file name opens its `$MFT` entries and USN history from the Windows volume. `{}` opens the whole record; a time opens alerts and event-log events within a minute of it. The `/file` page links back to the folder.
- **Missing folder records:** folders whose own records were deleted and reused are still listed from the paths of remaining entries below them. Entries with unresolved parents appear under `[Unknown]`. Entries without readable names are counted at the top and listed separately.
- **Only $SI before $FN:** shows entries whose `$SI` created time precedes their `$FILE_NAME` created time, as can happen when a file's times are set afterwards.

> [!CAUTION]
> $SI before $FN can indicate timestomping, but much more often results from installers, archives and copies (over half the files on a stock system). Use it to narrow a folder you already suspect. The `$MFT` parser writes whole seconds, so a zero fraction of a second cannot be checked.

#### `/queries`: Saved queries

Lists Theramin's saved queries and your own (`~/.config/theramin/queries`), with what each returns. See [Saved queries](#saved-queries).

- **Running a query:** open it for a form containing only its parameters: host, from/to, text, user, channel, event ID and up to 1,000 rows. Select **Run**. Results are the same rows the Ask panel receives.
- **All time:** empty From and To fields include every record. **Run for all time** clears these limits in one click. The list's **Run, all time** runs with every parameter empty; it is unavailable for queries requiring a value, such as `events`' channel.
- **Results:** a table and CSV, with `doc_id` links to records. Drag a heading's right edge to resize a column; widths are saved per query in this browser. Double-click the edge to restore automatic widths. Click a heading to sort that column, treating numbers numerically and placing empty cells last. A second click reverses the order; a third restores the query's order. Sorting affects only rows on the page. If more rows exist than are shown, increase Rows or narrow the query first.
- **No ClickHouse required:** queries run on the case's DuckDB files.

#### `/evidence`: Evidence files

Lists files copied from disk into each host's `Artifact/` zips:

- `files_<HOST>.zip`: files as read from the volume.
- `registry_<HOST>.zip`: the on-disk registry with its logs, and the registry after log replay.
- Credentials zips: credential files.

Each zip lists its contents and manifest. **Find a file** searches by name or path across every zip (`Security.evtx`, `Prefetch/`, `NTUSER.DAT`), then allows opening or downloading it. The former address, `/jsonl?view=evidence` (before 2026-11-22), still opens this page.

#### `/jsonl`: Case files

Lists parser output: `.jsonl` or `.jsonl.zst`, CSV and text files, `Normalized/`, the timeline and the summary. Search as text or open a file page by page, including the text of a `.jsonl.zst` file. `Artifact/` folders appear only on Evidence files. Both pages handle files and zips identically:

- **Opening:** text files (JSONL, CSV, logs, hosts) open page by page; UTF-16 files (scheduled tasks) open as text. Other files show their first 1 KB in hex, except PNGs, which display as images (`/image`: signature-identified PNGs inside the case only).
- **Zips:** a zip (`files_<HOST>.zip`, or any other) opens like a folder. It is read in place, never unpacked. A file inside opens from its first 2 MB, with the manifest's volume path and SHA-256 for evidence zips, and downloads directly from the zip. "Every file in all folders" lists everything below the current folder at any depth in one table, or the whole zip from its top.
- **Downloads:** every file can be downloaded through `/download`, always as an attachment, never displayed as a page. Whole-file downloads can resume; downloads from inside a zip cannot.
- **Searching:** search one file, a folder or the whole case's text files for every word, `"exact text"` or `-exclude`, ignoring case. Files are read directly, so search works before or without ClickHouse. Each page searches for up to 15 seconds, then offers to continue; a host's files can be gigabytes. "every .jsonl file in one list" provides a flat list of JSONL files.
- Only files inside the case folder can be opened.

> [!IMPORTANT]
> **Credential files**—the SAM and SECURITY hives and their logs, NTDS.dit, secretsdump's output, `credentials_<HOST>.zip` and `registry_credentials_<HOST>.zip`—are listed but cannot be opened, searched or downloaded unless the server starts with `--secret-files`.

#### `/reference/`: the DFIR reference

A local copy of the dfir-scripts reference ([windows-forensic-reference.com](https://windows-forensic-reference.com/)), covering event IDs, Sysmon, registry and Linux. It is installed with Theramin and works offline. The summary provides one link under **Reference → DFIR reference (dfir-scripts)**. A summary opened as a file links to the case server's copy: these pages require a server to load data from adjacent JSON files.

#### Ask AI

The summary's **Ask AI** page: see [Ask AI](#ask-ai-llm-settings).

#### One case, without the service

Run from the command line on port 8765, the port linked by summaries written on a machine without Theramin's settings file:

```bash
th_case_query.py /cases/MYCASE                     # this machine only: http://127.0.0.1:8765/
th_case_query.py /cases/MYCASE --bind 0.0.0.0      # other systems: prints a login link
```

To avoid exposing the server to the network, create an SSH tunnel from your computer: `ssh -L 8765:127.0.0.1:8765 <user>@<theramin machine>`, then open `http://127.0.0.1:8765/`. A text browser also works on the Theramin machine (`w3m -cookie "<login link>"`). Pages need no JavaScript except for the case summary itself.

## The case server: every case, all the time

The `theramin-cases` service serves **every case**: each folder under `TH_CASES_ROOT` (default `/cases`) containing a DuckDB file, plus case folders elsewhere that Theramin has used. These are recorded in the case registry, `/var/lib/theramin/cases.tsv`. A second case with the same folder name uses `/cases/<name>~2/`.

- `/` lists cases with their last-processed time and summary link, and provides a **search across every case**. Results link into their cases; the `case` count narrows the search to one case.
- `/cases/<name>/` provides the case summary as its first page, pivots, search, query, case files, Ask and the dfir-scripts reference. The reference is also available at `/reference/`.
- The folder is reread on every visit, so newly processed cases appear without restarting the server.

**Startup:** the first time `sudo theramin` opens its menu on a machine that serves cases, it starts the case server and enables it at boot. It reports this and records completion in `/var/lib/theramin/case-server-auto`. The service stays on across reboots until option 5 → 2 stops it. Theramin never starts it automatically again; option 5 → 1 re-enables it. A processor (`--role processor`) has no case server and is left unchanged. The installer does not start the server, but an install restarts it if it is already running. A case is listed after option 2 or 3 processes a system into it.

**Unreadable cases:** the service runs as `theramin-cases`, with read-only access to cases. Folders this user cannot read, such as a share mounted for one user or a private home folder, are not listed. Option 5 reports them when starting the server; option 8 → 4 lists them. Give other users read access (`chmod -R o+rX` on the case folder and `o+x` on parent folders), mount the share for every user (FUSE: `-o allow_other`), or move the case under `TH_CASES_ROOT`.

**Logging in:** `TH_CASES_LOGIN` empty or `caddy` is the default since 2026-11-28. A full install configures it.

- **HTTPS and proxy authentication:** [Caddy](https://caddyserver.com), from Ubuntu's `caddy` package, listens on `TH_CASES_BIND`:`TH_CASES_PORT` over HTTPS. It requires a user name and password through HTTP basic authentication. Bcrypt hashes are stored in `/etc/caddy/theramin-users`, accessible only to root and `caddy`. Caddy forwards authenticated requests to the case server, which listens on `127.0.0.1` at `TH_CASES_PORT` + 1 (`th_case_query.py --login settings`). The backend accepts only requests carrying its token in `Authorization: Bearer`, added by Caddy; the token is stored in `/var/lib/theramin-cases/token`. A POST must originate from the browser's current page: its `Origin` must match the address used by the browser. Caddy passes that address in `X-Forwarded-Host`, replacing any client-supplied value, so another site's page cannot post using a saved password.
- **Users:** `sudo theramin users add NAME`, `password NAME`, `remove NAME`, `list` (menu 5 → `u`). Scripts can use `--password-stdin` to read a password from standard input. Passwords require at least 10 characters and reach Caddy's `hash-password` through a pipe, never a command line. With no user configured, Caddy returns 503 and a page explaining how to add one.
- **Certificate:** Caddy uses its own certificate authority (`tls internal`) for `localhost`, `127.0.0.1`, the machine's host name, full name and IPv4 addresses, and the comma-separated names in `TH_CASES_NAMES`. Browsers warn until its root certificate, `/var/lib/caddy/.local/share/caddy/pki/authorities/local/root.crt`, is imported as trusted. Caddy's port 80 redirect is disabled: Theramin uses only its own port. Plain `http://` requests to `TH_CASES_PORT` receive a 308 redirect to the same address over `https://`, through Caddy's `http_redirect` listener wrapper.
- **`/etc/caddy/Caddyfile`:** this file belongs to Theramin. `sudo theramin caddy` writes it and reloads Caddy, as does each case-server start through the service's `ExecStartPre`. If the existing file is neither Theramin's nor Ubuntu's sample site, it is left unchanged with an error; move it aside first.
- **Legacy HTTP login link:** set `TH_CASES_LOGIN=token`, then run a full install to use the former plain-HTTP login link instead. After a `--code-only` update, the case server retains link-based login until a full install sets up Caddy; `theramin doctor` reports this.

**Network:** `TH_CASES_BIND=0.0.0.0`, the default, makes the login page available to any machine that can reach the server. `TH_CASES_BIND=127.0.0.1` restricts it to this machine. For remote access in that configuration, use `ssh -L 8780:127.0.0.1:8780 <user>@<theramin machine>`, then open `https://127.0.0.1:8780/` in the remote computer's browser. The installer's final lines describe the machine's configuration.

**Settings:** `TH_CASES_ROOT`, `TH_CASES_PORT`, `TH_CASES_BIND`, `TH_CASES_LOGIN` and `TH_CASES_NAMES` are in `/etc/theramin.conf`; see [Settings](#settings). Change them through menu 5 → `e`, or edit the file as root, then use menu 5 → 3 or `sudo systemctl restart theramin-cases`.

Theramin offers `TH_CASES_ROOT` as the default case folder in options 1, 2, 3, 4 and 6. If it does not yet exist on a new system, options 2 and 3 create it with the case folder and report "Created the cases folder ...". A case folder under `/mnt/hgfs` (VMware shared folders) is refused while the share is unmounted, to avoid writing to local disk that would be hidden once the share is mounted.

- **Changing the folder:** `theramin-cases` has read-only access to cases. Every folder down to the cases must be readable by others (`r-x`), and files must be readable (`r--`); Theramin's output already is. A folder under `/home` is supported. The path cannot contain spaces.
- **Cases processed elsewhere:** these appear in the list immediately. Cross-case search includes them once they are loaded into ClickHouse; run option 6 once per case.
- **Writes:** only under `/var/lib/theramin-cases`: the token, each case's Ask log and LLM permission (`state/<case>/`), and the service's own LLM settings (`llm.toml`, `llm_keys.env`). Nothing is written into case folders.
- **Logs:** `journalctl -u theramin-cases`.

Run the same server from the command line without the service:

```bash
th_case_query.py --cases-root /cases --bind 0.0.0.0 --port 8780 \
    --token-file ~/.config/theramin/token --state-dir ~/.local/state/th_case_query
```

## Ask AI: LLM settings

The case summary's **Ask** page, opened from a query server, uses an optional LLM to answer questions about the case. The model runs read-only queries against the case's DuckDB files and cites the records it uses. Each `rec` link opens a record. Check the cited evidence: small local models can misread records, and an explanation is not a verified forensic finding.

### Saved queries

The model's tools include **saved queries**: SQL written for Theramin's records and checked against real records. They cover failed logons, explicit credentials, logons and process creation, plus:

- `event_counts`: events per log and event ID, with the reference's description.
- `process_counts`: process starts grouped by program, parent and account, rarest first.
- `lolbas_binaries`: programs listed in the LOLBAS catalogue that appear in execution evidence, by path and source, with their command lines. See the case summary's LOLBAS binaries page.
- `ip_addresses`: IPv4 and IPv6 addresses named in event logs, per host.
- `defender_threats`: Defender detections summarized per threat and host, with counts, first and last times, paths and processes. Use `defender_detections` for individual events.
- Four domain controller queries: `dc_failed_authentication`, `dc_rc4_service_tickets`, `dc_tgt_without_preauth` and `dc_tgt_by_account`. See the Domain controller authentication page.

For each address, `ip_addresses` gives:

- **Scope:** public, private, loopback, multicast, link-local, unique local, and so on.
- **IPv4 role on the host**, from registry TCP/IP settings: own address, gateway, DNS or DHCP server, on its subnet, or its broadcast.
- **Hidden IPv4 addresses:** the IPv4 address carried by Teredo, 6to4 and NAT64 IPv6 addresses.

Values that resemble addresses but may be versions or other identifiers are noted and listed last. These include a field or registry value named like a version or revision; a preceding word "version"; a file listing's version beside its machine type (`64-bit`); MsiInstaller, Application Error, Application Hang, Windows Error Reporting and Windows Update versions; a package version after `~`; a version ending a service or performance-counter name; a correlation vector; a folder name in a path (never a UNC host); a subnet mask; and an X.500 / X.509 OID (`2.5.29.14`). If any mention of an address in an event is noted, that event counts as noted for the address. URL parameters are not inferred (`ip=` and `pb=` look the same). Each IPv6 address is counted once regardless of notation (`fe80::1` is `fe80:0:0:0:0:0:0:1`).

#### SRUM queries

SRUDB.dat is read with libesedb. If libesedb cannot open a table, as observed on a database Windows had not shut down cleanly, dissect.esedb reads it instead. The run log names the table, and its records carry `data.read_with`. On every database where both readers could read a table, they returned the same rows.

Six queries read SRUM (System Resource Usage Monitor). Its records represent about an hour's usage per program and user, timestamped when Windows wrote the row: interpret them as "during the hour before", not an exact time. Start with the first query. The case summary's SRUM page explains the records and links each program to its sessions.

- `srum_programs`: one row per host, program and account. It shows the readable path on C: rather than `\device\harddiskvolumeN`, account name, megabytes sent, received, written and read, first and last hour, hours, and longest run of consecutive hours. **Notes** identify potentially relevant characteristics: a user-writable folder; at least 10 MB sent and more sent than received; at least 100 MB sent; at least 12 consecutive hours active outside Windows and Program Files (possibly a VPN, tunnel, beacon or sync client); or no execution record. Per-user installs of well-known apps (OneDrive, Teams, a browser, Dropbox, Dashlane, Slack, Zoom) are identified rather than flagged. Results put programs without execution records first, then those with the most notes, then those with the most sent.
- `srum_program_sessions` (a program, by `text`): one row per run of consecutive hours, with start, end, hours, data sent and received, disk usage, and hours since the previous run. A program running for weeks can occupy two or three rows. On a test host, a VPN tool ran for 750 hours over a month and sent 251.6 MB, followed by two runs that sent nothing.
- `srum_program_hours` (a program, by `text`): each hour, with network and disk usage side by side and the gap since the previous hour. Narrow it with From and To; results are limited to 1,000 rows.
- `srum_network_by_app_day`: bytes sent and received per application, user and UTC day, most sent first, with the networks. Start here when looking for an upload. SRUM's per-interface total (application `1`) is excluded.
- `srum_programs_without_execution_records`: programs recorded by SRUM whose file name appears in no Prefetch, BAM, Amcache, Shimcache, PCA, UserAssist, 4688 or Sysmon 1 record on that host. Possible explanations include a tool that ran and was deleted, or a server with Prefetch disabled. Matching uses file names, including Prefetch's 29-character truncation: listed programs have no trace of that name in those artifacts.
- `execution_evidence`: includes SRUM application resource usage, network data and App Timeline rows, with bytes written, bytes sent or time in use as the detail.

#### IP addresses on the case summary

The `ip_addresses` rows also appear in the case summary under **Across the case → IP addresses (event logs)**, built with the summary, with a line on the Overview. Public addresses appear first. Each row shows scope and role badges, fields, logs and event IDs containing the address. Click a count to open the first record naming it. The toggles are **Only public** and **Hide noted**; the latter is on by default because noted entries are mostly version numbers.

`th_case_mcp.py /cases/MYCASE --list-queries` lists all saved queries. Add a `.sql` file to `~/.config/theramin/queries` to add a query or replace one with the same name.

### Choosing the LLM

`install-forensic-tools.sh` installs neither an LLM server nor a model. For a local model, install Ollama, LM Studio or vLLM on this machine or another machine the case server can reach, and pull a model that supports tool calls. Alternatively, use Claude through the Anthropic API with a key.

Each analyst chooses between two model sources on the Ask page under **Who answers your questions**:

- **The case server's model**: the shared LLM, configured for the whole server by its operator through Theramin's menu. Menu **l** uses it to explain leads.
- **Ollama on my computer**: the analyst's own Ollama ([below](#ollama-on-your-own-computer)).

No shared LLM is selected until one is configured. Without one, analysts can still use their own computer's Ollama for questions and leads started from the Leads panel. Menu **l** requires the shared model.

#### Setting the case server's model (menu 5, then a)

Run `sudo theramin`, choose **5** (Case server), then **a** (AI model). The menu shows the shared LLM's server, model, address, whether its key is set, and where case data goes. It offers:

1. **Set or change**:
   - Choose Ollama, LM Studio, vLLM or Claude (Anthropic API).
   - For the first three, enter an address. A name or IP address is sufficient (`192.168.1.20`); the usual port (11434, 1234, 8000) and `/v1` are added. Enter alone selects this machine. Provide an API key only if the server requires one.
   - For Claude, enter the API key; Enter keeps the existing key.
   - Choose a model from the server's list.
   - For a server on another machine, specify whether you control it (see the warning below).
   - Check the configuration.
2. **Check**: makes one real request and reports whether the model answers and makes tool calls, which the Ask panel requires.
3. **Remove**: removes the shared LLM configuration.

The running case server reads changes at each case's next request; no restart is needed. An existing conversation starts again with the new model. If a case is answering a question, it switches after that answer finishes.

**Local context window.** Ask AI's instructions and tool descriptions need about 4,000 tokens, plus room for case data. Allocate 65,536 tokens; 32,768 is the minimum, and questions requiring many tool calls can fill it. Ollama's default is much smaller. Set `OLLAMA_CONTEXT_LENGTH=65536` in its service environment (`sudo systemctl edit ollama`, then restart it). In LM Studio, use the model's Context Length; in vLLM, use `--max-model-len`. When the window fills, the answer ends with *"Cut off: the model's context window is full"*, the current size and the required size.

**On a 10-12 GB GPU**, such as an RTX 3080 with a 9B model at Q4 using about 6.6 GB, two additional Ollama settings make room for that context: `OLLAMA_FLASH_ATTENTION=1` and `OLLAMA_KV_CACHE_TYPE=q8_0` (an 8-bit context cache using about half the memory). Set `OLLAMA_NUM_PARALLEL=1` for one request at a time, in the same environment. Keep the model's thinking enabled: it answers more questions correctly, but more slowly.

**A thinking model that stops without an answer**—using its entire turn for reasoning, with no text or tool call—is asked once more to answer from its findings. Small local models sometimes do this. The page notes *"The model stopped without an answer: asked it once more."* If it stops again, ask the question again.

**An answer with missing or invalid citations** is returned to the model once after tool use. This applies when it cites an ID that is not a case record, or cites nothing although its tool results contained records. Small local models may omit doc_ids or invent a short ID. The retry asks it to cite each claim, and the page notes *"The answer cites no record ...: asked once to cite the records."* A count or empty query with no underlying record can remain uncited. If the second answer is empty, the first is shown.

> [!WARNING]
> **Case data leaving the machine.** With Claude or a server on another machine, all case data the model reads, including records and query results, is sent to that server. Each case must permit this once through **Allow for this case** on its Ask page; questions are refused until then. A remote server you control can be marked as your own during setup to skip this permission.

**Settings files.** Configuration is stored in `llm.toml`; API keys are stored separately in `llm_keys.env` beside it. Both files are readable only by their owner. No page displays a key.

| Server | Folder |
|---|---|
| The case server | `/var/lib/theramin-cases/` (written by menu 5 → a) |
| th_case_query.py run manually as root | `/root/.config/theramin/` |
| `th_case_query.py` run as you | `~/.config/theramin/` |

`THERAMIN_LLM_CONFIG` and `THERAMIN_LLM_KEYS` select alternative files. The menu runs `th_llm_config.py` (`show`, `models`, `set`, `check`, `clear`) as the case server's user. For manual editing, the format is:

```toml
default = "shared"           # the shared LLM; without this line there is none

[profile.shared]
provider = "openai"          # Ollama, LM Studio, vLLM, llama.cpp: an OpenAI-compatible API with tool calls
url = "http://127.0.0.1:11434/v1"
model = "qwen3:8b"

[profile.claude]
provider = "anthropic"
model = "claude-opus-5-5"
api_key_env = "ANTHROPIC_API_KEY"   # the variable holding the key; never the key itself
```

The menu rewrites `llm.toml`, discarding comments. A non-default profile is used only when explicitly named (`--llm-profile NAME`).

**Command-line options** for `th_case_query.py`:

| Option | Behavior |
|---|---|
| `--llm anthropic\|openai --llm-model ...` | Use one LLM without a profile |
| `--llm-profile NAME` | Use the named profile |
| `--llm-check` | Test a profile and exit |
| `--no-llm` | Disable the Ask panel |

#### Ollama on your own computer

Under **Who answers your questions** on the Ask page, choose **Ollama on my computer** to send questions to Ollama on the computer running your browser rather than the case server's model. This loads that Ollama's models into the **Model** list. **Port** defaults to 11434. **Save** retains the selection without changing anyone else's choice; **The case server's model** switches back to the shared model.

- The selection applies to every case. It is stored per login name when using the case server's login, or per browser address without one, in `llm_users.json` beside `llm.toml`. Only the server's user can read this file.
- Theramin uses the browser's current connecting address, so the selection continues to work when a laptop changes networks. Behind Theramin's Caddy, it uses the address Caddy reports.
- Ollama must accept connections from the case server. Set `OLLAMA_HOST=0.0.0.0:11434` on that computer and allow the port through its firewall. On Windows, use a user environment variable, then quit and restart Ollama. Also set `OLLAMA_CONTEXT_LENGTH=65536` as described above. The model must support tool calls.
- Your computer counts as your own server, so no case permission is requested. Ollama's API uses plain HTTP and carries records the model reads; use it only on a trusted network.
- Leads started from the Leads panel use the initiating analyst's selected model: their computer's Ollama, if selected, otherwise the case server's model. Keep that computer on until the run finishes. Menu **l** (`theramin playbook`) uses the case server's model.

### Leads: what each host's alerts add up to

`sudo theramin playbook CASE` accepts a case folder or name and is also available through menu **l**. The **Leads** panel on the summary's Ask AI page can also start a run. An LLM explains qualifying leads one at a time; finding and scoring them needs no model and happens during processing (options 2, 3 and 6; see the summary's Leads page). Only explanations require a model. The command and menu use the shared model configured in Theramin's menu, option 5 then a (see [Choosing the LLM](#choosing-the-llm)); without it, the playbook stops with a message. Browser runs use the initiating analyst's model as described above.

A lead groups a host's alerts close in time. Eligible records are:

- Every high or critical Hayabusa or THOR match.
- Medium rules with 20 matches or fewer on the host.
- Events rated "Very Low" noise by the **event reference**, the bundled copy of windows-forensic-reference.com served at `/reference/`, when they occur 20 times or fewer on the host. Examples include antivirus disabled, a scheduled task deleted or disabled, a BITS notification command, or a firewall service stopped. Some have no Hayabusa rule above informational.

A gap of more than 30 minutes starts a new lead.

Each lead receives a **record-based score**, with its reasons listed:

- Highest alert level: critical 4, high 3, medium 1; reference events without an alert score 1.
- Public IP address in an alert, event or browser history: add 3.
- Program or script written to a user-writable folder: add 2.
- Service or task run from such a folder, or through cmd or PowerShell: add 2.
- Every alert matches a known pattern: subtract 3.

The model explains leads in descending score order using their **window**, from 15 minutes before the first alert to 30 minutes after the last (see `lead_window` below). It describes events in order with citations, indicators and unresolved questions. Neither the explanation nor the score is a verdict. Small-model verdicts varied between runs and followed alert names, so the record-based score, not the model, determines the order. Expect about 40 seconds per lead on one GPU.

**Options:**

- `--min-score N`: explain leads at or above this score. Default: 3, covering a high or critical alert, or a medium alert with a public address, a program in a user folder or a service through a shell. A value of 1 includes all except leads whose every alert matches a known pattern. Every lead remains listed with its score.
- `--hosts A,B`: restrict the run to these hosts. Default: every host in the case.
- `--llm-profile NAME`: select an LLM settings profile. Default: the case server's shared model.
- `--again`: score and explain everything again. By default, a run resumes where the previous run stopped.
- `--allow-off-machine`: run a profile that sends case data off the machine even though the case has not allowed it.
- `--playbook FILE`: use your own questions instead of leads, as described below.

The command uses the case server's LLM settings at `/var/lib/theramin-cases/llm.toml`. **Results** are written after every lead to the case's state folder, `/var/lib/theramin-cases/state/<case>/` or the shared state's folder. `leads.json` and `leads.md` contain a table of every lead in descending score order: score, host, time, alerts, scoring reasons and explanation status. Each lead's account follows, then the incidents described below.

Each lead has three tools (`lead_window`, `get_records`, `search`) and four rounds of tool calls before it must answer, to keep a 32K context from filling. Ctrl-C stops the run; in menu **l**, this does not exit Theramin. Running it again resumes from the stopping point.

After the leads, the run asks about each **incident** at or above the minimum score. An incident is an activity cluster joining leads across hosts (see [Activity clusters across the case](#activity-clusters-across-the-case)). Using the same tools, the model describes events across hosts in time order from the leads' accounts, lateral movement between hosts within their windows, and shared evidence. An incident is explained again only when its leads change. The Playbook page's **activity clusters** tab displays incidents, and `leads.md` lists them after the leads. Lateral movement joins leads only for hosts with a current summary (maintained by option 6); otherwise, joins use only what the leads name.

**`lead_window`** is an Ask AI tool, also available on the Ask page. It reduces activity on one host within a window of up to 6 hours so a small model can read it. It includes:

- Alerts with event fields, one line per event regardless of how many rules matched.
- Service, task, account, log-clear, process, script-block, RDP and share events.
- Events rated "Very Low" or "Low" noise by the reference.
- Programs run, executable and archive files written, browser history, and items users opened.

Like records are grouped on one line with a record ID. Events use the reference's names, such as `System 7045 (New Service
Installed)` and `Security 4742: A computer account was changed`, to give the model their meaning. Other event log records, registry key writes, and files without an executable, script or archive name are excluded; `search` can find them.

The tool limits output to about 16,000 characters, dropping the most routine lines first and reporting omissions. Lines matching a **known pattern** end with `(known: ...)`. Patterns cover an NSIS installer's temporary uninstaller, a Windows troubleshooting pack, Remote Desktop session devices, domain controller promotion services, FTK Imager's driver, PowerShell execution-policy test files, VMware Tools' upgrader and services, McAfee's agent and software installed by its management server (ePO), Sysmon in C:\Windows, and Windows Defender's own firewall rules. They are defined in the package's `reference/known_patterns.toml`. These lines are dropped first when a window exceeds its size limit. Patterns mark rather than hide records: an attacker can use a known file name.

**On the case server**, cases with leads have a **Playbook** link in both the case server and summary headers. The page lists every lead in descending score order, showing score, host, time, alerts, scoring reasons and explanation status.

- Click a column header to sort by it, click again to reverse, and a third time to restore score order.
- Drag a header's right edge to resize the column. Widths are stored in this browser; double-click to reset.
- Below the table, each lead's account includes its window and linked citations that open records. IDs that are not records are marked.
- Filter by **score N or more**, **only the ones to check** (uncited, unchecked, error), or one host's name.
- Leads below the run's minimum score are listed but not sent to the model.
- During a run, the page shows progress and reloads every minute.

**From the browser**, the summary's **Ask AI** page provides a **Leads** panel below the question box. It offers:

- The minimum score to explain, default 3.
- **Run the leads**, using the model selected on the Ask page, with execution in the case server and no command line or root required.
- **Run (go on)** after a stop.
- **Run again from the start**.
- **Stop**, which takes effect after the current lead's explanation.

The panel shows progress, the last lead explained and a Playbook link. Only one run per case is allowed; the action is unavailable while a command-line run is active for that case. Questions asked on the Ask page during a run share the model.

**Your own questions (`--playbook FILE`).** This asks each host the same narrow questions, using a separate conversation for each host and question. Answers appear in a table on a tab named after the file. Each `[[question]]` has an `id`, a short `title`, an `ask` containing `{host}` for the host name, and optionally a saved query to `start` from. The file's `name` names the result files, `playbook-<name>.json` and `.md`.

Each answer starts with FOUND or NOTHING FOUND. A cell is **cited**, **nothing**, **uncited** (found, but no record cited; check it), **unchecked** (cites an ID that is not a record), or **error**. The original stock triage questions have been removed because their answers repeated the summary's alerts and saved queries.

## Scaling

Growth depends on image size, case size and case count. Figures marked *measured* come from real cases on a 4-6 CPU, 8-32 GB machine; other figures are estimates based on Theramin's operation.

### One system

- **Time** grows with record count, mainly from `$MFT`, the USN journal and event logs. A small workstation takes about 5 minutes for every step (*measured*). A system with 3 million records takes about 3 minutes to normalize and 1 minute for DuckDB (*measured*).
- **Memory:** parsers stream their input. DuckDB and ClickHouse receive RAM shares sized for the machine (see [Settings](#settings)). The minimum is 8 GB; 16 GB is comfortable.
- **Disk:** after JSONL compression, a system's folder consists mainly of its DuckDB file, about 0.8x the size of parsed records before compression, plus evidence zips.
- No size limit for one system has been found. A 5-million-record USN journal can be processed, but takes longer.

### One case

- **Adding a system does not rebuild other systems.** Each system has its own DuckDB file, so adding one takes the same time regardless of case size.
- **Systems are processed one at a time.** Option 3 processes its sources in sequence. Post-processing takes a machine-wide lock, so a second run or memory job waits.
- **The case summary is the limit.** It carries every system's data, about 8-10 MB per system. A 13-system summary is 124 MB (*measured*), which browsers open slowly. Problems are expected at about 25-30 systems (250-300 MB). Search, keyword lists, saved queries and Ask read DuckDB files or ClickHouse and are unaffected by this summary-size limit.

### Many cases

- **ClickHouse disk usage is the first limit.** It uses about 105 bytes per record (*measured*), or about 3 GB for 27 million records. Data is stored in `/var/lib/clickhouse`, usually on the system disk. The table is partitioned by case (see [Search](#search-clickhouse)): removing or reloading a whole case drops its partition at once; reloading a host rewrites only that case's data. Monitor usage with `theramin space`, and move `/var/lib/clickhouse` to a larger disk before it fills.
- **Case discovery:** on every request, the case server lists the cases folder and checks each case for DuckDB files. This is negligible on local disk. On a network share, checks take about 15 ms per case with a warm share cache and seconds without it (*measured*). With 50-100 cases on a share, each page takes 1-3 s longer.
- **Case folders** typically use 2-8 GB per case, so the cases folder's disk holds hundreds.
- **Cross-case search** scales with the number of ClickHouse records: seconds while the table fits in RAM, much slower once it does not.

### Several people

- The case server only reads, allowing concurrent browsing and searching through one process.
- One image is processed at a time per machine because of the post-processing lock and single `/mnt/image_mount`. For concurrent processing, add processors with `theramin add-processor` (see [Roles](#roles-one-machine-or-a-main-server-with-processors)). They write to the main server's cases folder and ClickHouse, and its case server displays their cases.
- Ask answers one question at a time per server.

| | Comfortable | Starts to hurt | Limited by |
|---|---|---|---|
| Records per system | Millions | No limit found | Time only |
| Systems per case | About 12 | About 25-30 (estimate) | Summary size in a browser |
| Cases per machine | Tens | When ClickHouse's disk fills; 50-100 on a network share | ClickHouse disk, then case listing |
| Images processed at once | 1 per machine | - | By design; add processors |

## Where everything lives

- **Theramin:** `/usr/local/bin/theramin`.
- **The `th_*.py` commands and their Python:** `/opt/venv`.
- **Settings:** `/etc/theramin.conf`, including `TH_CASES_ROOT`, the case server's port and address, image sources and resources.
- **Cases:** `TH_CASES_ROOT`, otherwise `/cases`; other folders also work. Every case folder used is recorded in `/var/lib/theramin/cases.tsv`.
- **ClickHouse:** service `clickhouse-server`, address `127.0.0.1:8123`, data in `/var/lib/clickhouse`, configuration at `/etc/clickhouse-server/config.d/theramin.xml`.
- **Case server:** service `theramin-cases` on `127.0.0.1` at `TH_CASES_PORT` + 1. Settings are in `/etc/theramin.conf`; state is in `/var/lib/theramin-cases` or the shared state, `THERAMIN_SHARED_STATE`.
- **Caddy (logins, HTTPS):** service `caddy` on `TH_CASES_PORT`, configuration at `/etc/caddy/Caddyfile`, users in `/etc/caddy/theramin-users`, and its certificate authority in `/var/lib/caddy/.local/share/caddy/pki/authorities/local/`.
- **What the machines share that is not a case:** `TH_RESOURCES_ROOT`, by default `theramin-resources` beside the cases folder.
- **Machines sharing the cases folder:** `<resources>/machines/`; `theramin machines` lists them.
- **The main server's Theramin, for processors:** `<resources>/repo.git`; `theramin publish` writes it and `theramin update` reads it.
- **Join files for new processors:** `<resources>/join/`; each is used once, within an hour.
- **Hayabusa:** `/usr/local/bin/hayabusa`, with rules in `/usr/local/src/Hayabusa`.
- **Other tools:** `/usr/local/src`.

## Security

> [!WARNING]
> Treat the case server's user names and passwords as credentials. Keep the server off untrusted networks.

- **Every user can read every case.** Anyone with a user name and password can read every case behind that server, ask questions using its LLM, and direct their own questions to Ollama on their computer. Only root on the server can change the shared LLM (menu 5, then a). Use one account per analyst; remove departing analysts with `sudo theramin users remove NAME`.
- **HTTPS** is provided by Caddy using a certificate from its own authority. Trust its root certificate in each browser (see [The case server](#the-case-server-every-case-all-the-time)) to stop certificate warnings. With `TH_CASES_LOGIN=token`, traffic is plain HTTP and the login link is the only protection.
- **The case server's own port**, `127.0.0.1` at `TH_CASES_PORT` + 1, responds only with the token Caddy sends. The token is readable only by root, the service and Caddy.
- **Firewall:** if `ufw` is active, allow the port (`ufw allow 8780/tcp`).
- **ClickHouse** listens only on this machine, without a password. Do not expose it to the network manually. To share it with other Theramin machines, use `theramin add-processor` or the installer's `--clickhouse-clients`, which configures a password and admits only listed addresses (see [Roles](#roles-one-machine-or-a-main-server-with-processors)).
- **LLM:** see [Case data leaving the machine](#ask-ai-llm-settings).

## Troubleshooting

Start with `sudo theramin doctor` (menu **d**). It checks tools, settings, ClickHouse, the case server and disk, and reports fixes for detected problems.

- **"ClickHouse is not reachable"**
  Check `systemctl status clickhouse-server` and `journalctl -u clickhouse-server`.

- **Cross-case search misses a case**
  Run option 6 for that case; it was processed while ClickHouse was down.

- **The case server's page does not open**
  Check `systemctl status theramin-cases`, `journalctl -u theramin-cases -n 30`, the firewall and `TH_CASES_BIND`.

- **A case is missing from the case server**
  It needs a processed host with a `.duckdb` file (run option 6), and the service user must be able to read it. Menu 8 → 4 lists unreadable cases and fixes.

- **The menu reports data for deleted cases**
  Option 8 lists and removes it.

- **The browser keeps requesting the password**
  The user name or password is wrong, or the user was removed. Check `sudo theramin users list`; reset a password with `sudo theramin users password NAME`.

- **"No user yet" (503)**
  Run `sudo theramin users add NAME`.

- **"Client sent an HTTP request to an HTTPS server"**
  Caddy's site was written before 2026-12-05. Run `sudo theramin caddy` to rewrite it with the redirect to `https://`.

- **Certificate warning**
  This is expected until Caddy's root certificate is trusted (see [The case server](#the-case-server-every-case-all-the-time)).

- **"Log in first"**
  The case server uses the login link (`TH_CASES_LOGIN=token`, or no full install since the change). Open the link again; menu 5 shows it at the top.

- **The Ask page reports no LLM**
  Set the case server's model through menu 5, then a (**Check** reports problems), or choose Ollama on your computer on the Ask page.

- **Post-processing reported a problem**
  Check `<case>/postprocess_summary.json` for status, stage and error.

- **A step FAILED or has a warning**
  Check `<HOST>/run_report.txt`, then the step's section in `<HOST>/theramin-run.log`.

- **"Could not read ... [Errno 5] Input/output error"**
  The image cannot provide the file or folder. Possible causes are bad or missing sectors, a truncated image, or a file ntfs-3g cannot read. The step omits it and parses the rest; this is a note, not a failure. The browser step then reads each user's profiles separately. Check the image (`ewfverify`, the acquisition log) if many files are affected.

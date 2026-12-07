#! /bin/bash

function display_usage(){
  echo "
  install-forensic-tools.sh
  Installs theramin and the tools it runs (from a theramin checkout), or updates an installed copy.

  USAGE: sudo ./install-forensic-tools.sh [--role all|processor] [--reinstall | --wipe | --wipe-all]
                                          [--wsl-mirrored]
         sudo ./install-forensic-tools.sh --join CASES_FOLDER [--resources DIR] --code CODE
         sudo ./install-forensic-tools.sh --code-only

         The first install on a machine asks what it is: a main server (or standalone), or a processor of a main
         server (then the share's path and the join code, as --join and --code). Later installs keep the answer.

         --join DIR --code CODE   make this machine a processor of the main machine (the one that runs ClickHouse
                            and the case server): DIR is this machine's path to the main machine's cases folder (the
                            share, mounted first), CODE the join code `sudo theramin add-processor` printed there
                            (once, for an hour). Its ClickHouse address and password come from the share; DIR becomes
                            TH_CASES_ROOT and /var/tmp/theramin-work the work folder. Nothing else to type.
         --resources DIR    with --join: this machine's path to the main machine's resources folder (its join file,
                            theramin, versions), when it isn't theramin-resources beside DIR; kept as TH_RESOURCES_ROOT

         -h, --help         this text
         --code-only        update theramin's own code on an installed machine, quickly and offline: theramin-core
                            (not its dependencies), the yarp scripts and /usr/local/bin/theramin from this checkout,
                            then the case server restarted. No apt, ClickHouse, other tools, settings or network: when
                            a change needs those (the CHANGELOG marks it Full install), run without it.
         --role ROLE        what this machine does (kept in /etc/theramin.conf as THERAMIN_ROLE; without --role
                            the saved one, else all):
                              all        everything on one machine: processing, ClickHouse, the case server
                              processor  adds evidence and post-processes (the mount and parser tools) into
                                         the main machine's ClickHouse: --join (or --clickhouse-url) is
                                         needed; no case server, no Chrome
                            A change of role installs what the new one needs and removes nothing.
         --clickhouse-clients LIST   on the machine that runs ClickHouse: let these machines (addresses or
                            networks, comma-separated) use it -- processors load into it.
                            ClickHouse then listens on the network for a theramin user with a password (made once,
                            in /etc/theramin-clickhouse.secret), only from those addresses (and ufw rules for them
                            when ufw is on). Kept in /etc/theramin.conf (THERAMIN_CLICKHOUSE_CLIENTS).
         --clickhouse-local  undo that: ClickHouse for this machine only again
         --shared-state DIR  keep each case's state (IOC list, Ask logs, LLM permission, saved reports) and the saved
                            keyword lists in DIR, which every machine uses (a folder on the cases share), instead of
                            this machine's /var/lib/theramin-cases. A processor gets
                            <TH_RESOURCES_ROOT>/state when none is set. This machine's existing state is copied
                            there once (nothing in DIR is replaced). --shared-state local goes back.
         --clickhouse-url URL   on a processor: use the ClickHouse at URL (http://HOST:8123) instead
                            of installing one (--join does this for a processor). Asks for its password (the ClickHouse machine's
                            /etc/theramin-clickhouse.secret), or reads THERAMIN_CLICKHOUSE_PASSWORD; keeps it in
                            /etc/theramin-clickhouse.secret here. --clickhouse-url local goes back to this machine's.
         --reinstall        remove what this installer installed (/opt/venv, /opt/yarp_venv, its tools in
                            /usr/local/src and /usr/local/bin, the case server's unit) and files older installs
                            left there, then install fresh. Keeps /etc/theramin.conf, the case server's state
                            and ClickHouse's data.
         --wipe             remove the same, and also ClickHouse's theramin database (every case's search rows)
                            and everything in /var/lib/theramin-cases (login token, LLM settings and API keys,
                            each case's Ask log, LLM permission and IOC list). Installs nothing: run the
                            installer again (no option) to put theramin back.
         --wipe-all         --wipe, and also /etc/theramin.conf
         Each lists everything first and asks. None touches case folders or apt packages.
         --wsl-mirrored     WSL 2 only: also set networkingMode=mirrored in the Windows user's .wslconfig (the file
                            is created, or the one key added/changed; a copy of the old file is kept), so the case
                            server is at localhost and Windows' own address. Takes effect after wsl --shutdown.
  A new /etc/theramin.conf gets resource settings for this machine's CPUs and RAM (TH_WORKERS,
  TH_CLICKHOUSE_RAM_RATIO, TH_DUCKDB_MEMORY); an existing one keeps its values. The last lines sum up the settings.
"
  exit "${1:-0}"
}

function pause(){
 read -s -n 1 -p "Command failed!!!! Press any key to continue . . ."
 echo ""
}

# theramin's colours (its set_palette; the dark case summary page's theme.css): cyan headings, bright white warnings
# and setting names, white text; red only for what failed or won't work. 24-bit by default, THERAMIN_COLORS=256 or
# 8; none when stdout isn't a terminal, with NO_COLOR, or TERM=dumb
function set_palette(){
  c_accent="" c_strong="" c_ink="" c_bad="" c_bold="" c_reset="" c_plain=""
  if [ -t 1 ] && [ -z "${NO_COLOR:-}" ] && [ "${TERM:-}" != dumb ]; then
    local e=$'\033[' depth=${THERAMIN_COLORS:-24}
    [ "${TERM:-}" = linux ] && [ -z "${THERAMIN_COLORS:-}" ] && depth=8
    case "$depth" in
      24|truecolor|24bit) c_accent="${e}38;2;0;229;255m" c_strong="${e}38;2;255;255;255m" c_ink="${e}38;2;221;228;239m"
                          c_bad="${e}38;2;248;113;113m" ;;
      256) c_accent="${e}38;5;45m" c_strong="${e}38;5;231m" c_ink="${e}38;5;254m" c_bad="${e}38;5;210m" ;;
      *) c_accent="${e}36m" c_strong="${e}97m" c_ink="${e}37m" c_bad="${e}31m" ;;
    esac
    # every reset returns to white (plain lines and apt's output too); c_plain, the real reset, at exit
    c_bold="${e}1m" c_plain="${e}0m" c_reset="${e}0m${c_ink}"
  fi
}
set_palette
if [ -n "$c_ink" ]; then printf '%s' "$c_ink"; trap 'printf "%s" "$c_plain"' EXIT; fi
# what failed or won't work
function make_red() {
    MESSAGE=${@:-"Error: No message passed"}
    echo -e "${c_bold}${c_bad}${MESSAGE}${c_reset}"
}
# worth knowing, nothing failed
function make_warn() { echo -e "${c_bold}${c_strong}$*${c_reset}"; }
function make_head() { echo -e "${c_bold}${c_accent}$*${c_reset}"; }
# the closing summary: each SETTING=value and label bright white
function summary_colours() {
  sed -E "s/^(  )(TH_[A-Z_]+=[^ ]*|Case server:|This machine:)/\1${c_bold}${c_strong}\2${c_reset}/"
}

# Clone a repository, or update the existing clone
function git_sync(){
  if [ -d "$2/.git" ]; then
    git -C "$2" pull --force || make_red "git pull failed: $2"
  else
    rm -rf "$2" && git clone "$1" "$2" || pause
  fi
}

function install_gift_ppa(){
  apt-get install software-properties-common -y && \
  add-apt-repository ppa:gift/stable -y &&  apt update || pause
  if grep -qEi "u 2|u 18" /etc/issue; then
    apt-get install libewf-tools libbde-tools libvshadow-tools -y || pause
  else
    make_warn "GIFT PPA packages skipped (not Ubuntu 18/2x): ewfmount (E01 images) and bdemount (BitLocker) for option 2, and vshadowmount, are not installed"
    pause
  fi
}

# ClickHouse: the case's records for th_case_query.py's /search (th_postprocess.py --clickhouse loads them).
# The official apt repository's LTS channel, at the version theramin is tested on, held so an apt upgrade doesn't
# move it (CLICKHOUSE_VERSION= to choose another). The package listens on 127.0.0.1/::1 only (ports 8123 HTTP,
# 9000 native), with an empty password for the default user, and enables clickhouse-server.service; data in
# /var/lib/clickhouse. config.d/theramin.xml sizes it for a triage VM: TH_CLICKHOUSE_RAM_RATIO from
# /etc/theramin.conf (0.1-0.9), else half of RAM.
CLICKHOUSE_VERSION=${CLICKHOUSE_VERSION:-26.8.34.13}
# ClickHouse over the network (docs/GUIDE.md, "Several machines"): --clickhouse-clients A,B on the machine that
# runs ClickHouse lets those processors (addresses or networks) load into it.
# config.d/theramin-network.xml: listen on every IPv4 interface (127.0.0.1 included; replaces the package's ::1 and
# 127.0.0.1). users.d/theramin-network.xml: the default user (empty password) from this machine only, and a theramin
# user with a password (its SHA-256 here; the password itself in CLICKHOUSE_SECRET) from this machine and the clients.
# The theramin user can do anything in the theramin database and read system tables (the loads' free-space check
# reads system.parts and system.mutations; the deletes wait on system.mutations). No TLS: see the plan, decision 1.
CLICKHOUSE_SECRET=/etc/theramin-clickhouse.secret
CLICKHOUSE_CONFIG=${CLICKHOUSE_CONFIG:-/etc/clickhouse-server}
function clickhouse_clients_valid(){
  local c
  [ -n "${1//[, ]/}" ] || return 1
  for c in ${1//,/ }; do
    [[ "$c" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}(/[0-9]{1,2})?$ ]] || [[ "$c" =~ ^[0-9A-Fa-f:]+(/[0-9]{1,3})?$ ]] || return 1
  done
}
function clickhouse_network_files(){  # CLIENTS SHA256_HEX
  local clients=$1 sha=$2 c nets=""
  for c in ${clients//,/ }; do nets+="        <ip>$c</ip>"$'\n'; done
  mkdir -p "$CLICKHOUSE_CONFIG/config.d" "$CLICKHOUSE_CONFIG/users.d"
  cat > "$CLICKHOUSE_CONFIG/config.d/theramin-network.xml" <<XML
<!-- install-forensic-tools.sh, option clickhouse-clients (theramin): listen on every IPv4 interface.
     Removed by the installer option clickhouse-local. No two hyphens in a row in these comments: XML forbids them. -->
<clickhouse>
  <listen_host>0.0.0.0</listen_host>
</clickhouse>
XML
  cat > "$CLICKHOUSE_CONFIG/users.d/theramin-network.xml" <<XML
<!-- install-forensic-tools.sh, option clickhouse-clients (theramin): the default user (no password) from this machine only;
     theramin (password in $CLICKHOUSE_SECRET) from this machine and the machines listed. -->
<clickhouse>
  <users>
    <default>
      <networks replace="replace">
        <ip>127.0.0.1</ip>
        <ip>::1</ip>
      </networks>
    </default>
    <theramin>
      <password_sha256_hex>$sha</password_sha256_hex>
      <networks>
        <ip>127.0.0.1</ip>
        <ip>::1</ip>
$nets      </networks>
      <profile>default</profile>
      <quota>default</quota>
      <grants>
        <query>GRANT ALL ON theramin.*</query>
        <query>GRANT SELECT ON system.*</query>
      </grants>
    </theramin>
  </users>
</clickhouse>
XML
  chmod 640 "$CLICKHOUSE_CONFIG/users.d/theramin-network.xml"
  chgrp clickhouse "$CLICKHOUSE_CONFIG/config.d/theramin-network.xml" "$CLICKHOUSE_CONFIG/users.d/theramin-network.xml" 2>/dev/null
  return 0
}

# The ClickHouse settings in /etc/theramin.conf: ch_url, ch_clients
function clickhouse_settings(){
  read -r ch_url ch_clients < <( [ -f /etc/theramin.conf ] && . /etc/theramin.conf >/dev/null 2>&1
    echo "${THERAMIN_CLICKHOUSE_URL:--} ${THERAMIN_CLICKHOUSE_CLIENTS:--}" )
  [ "$ch_url" = - ] && ch_url=""; [ "$ch_clients" = - ] && ch_clients=""
  return 0
}
# A URL naming this machine (loopback or none): the ClickHouse installed here (clickhouse_search.is_local)
function clickhouse_url_local(){
  local host
  host=$(echo "$1" | sed -E 's|^[a-zA-Z]+://||; s|^\[([^]]*)\].*|\1|; s|[:/].*||' | tr 'A-Z' 'a-z')
  [ -z "$host" ] || [ "$host" = localhost ] || [ "$host" = "::1" ] || [[ "$host" == 127.* ]]
}

# The theramin user's password: kept when the file exists, else made (32 letters and digits). 0640 root:theramin-cases
# when that group exists (the case server reads it), else 0600 root.
function clickhouse_secret(){
  # one kept from a prompt that took a paste's terminal markers (ESC[200~) can't be typed on another machine: made again
  if [ -s "$CLICKHOUSE_SECRET" ] && head -n 1 "$CLICKHOUSE_SECRET" | tr -d '\n' | grep -q '[[:cntrl:]]'; then
    make_warn "$CLICKHOUSE_SECRET holds control characters (a paste's terminal markers): a new password is made; give it to each processor and case server again"
    rm -f "$CLICKHOUSE_SECRET"
  fi
  if [ ! -s "$CLICKHOUSE_SECRET" ]; then
    (umask 077; head -c 48 /dev/urandom | base64 | tr -d '/+=\n' | head -c 32 > "$CLICKHOUSE_SECRET"; echo >> "$CLICKHOUSE_SECRET")
    echo "Made the theramin user's ClickHouse password: $CLICKHOUSE_SECRET"
  fi
  secret_mode
}
function secret_mode(){
  if getent group theramin-cases >/dev/null 2>&1; then
    chown root:theramin-cases "$CLICKHOUSE_SECRET" && chmod 640 "$CLICKHOUSE_SECRET"
  else
    chown root:root "$CLICKHOUSE_SECRET" && chmod 600 "$CLICKHOUSE_SECRET"
  fi
}

# ufw (when active): the rules this installer added (comment theramin-clickhouse) replaced by one per client
function clickhouse_ufw(){
  local c n
  command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q '^Status: active' || return 0
  for n in $(ufw status numbered 2>/dev/null | sed -n 's/^\[ *\([0-9][0-9]*\)\].*theramin-clickhouse.*/\1/p' | sort -rn); do
    ufw --force delete "$n" >/dev/null
  done
  for c in ${1//,/ }; do
    ufw allow from "$c" to any port 8123 proto tcp comment theramin-clickhouse >/dev/null && echo "ufw: $c may reach port 8123"
  done
  return 0
}

# After ClickHouse is installed here: listening for the clients (THERAMIN_CLICKHOUSE_CLIENTS), or this machine only
function clickhouse_network(){
  local sha
  if [ -n "$ch_clients" ]; then
    if ! clickhouse_clients_valid "$ch_clients"; then
      make_red "THERAMIN_CLICKHOUSE_CLIENTS=$ch_clients: addresses or networks (192.168.1.20, 10.0.0.0/24), comma-separated; ClickHouse kept for this machine only"
      pause; return
    fi
    clickhouse_secret
    sha=$(head -n 1 "$CLICKHOUSE_SECRET" | tr -d '\n' | sha256sum | cut -d' ' -f1)
    clickhouse_network_files "$ch_clients" "$sha"
    clickhouse_ufw "$ch_clients"
    echo "ClickHouse: listening on the network for $ch_clients (user theramin, password in $CLICKHOUSE_SECRET)"
  else
    if [ -f "$CLICKHOUSE_CONFIG/config.d/theramin-network.xml" ] || [ -f "$CLICKHOUSE_CONFIG/users.d/theramin-network.xml" ]; then
      rm -f "$CLICKHOUSE_CONFIG/config.d/theramin-network.xml" "$CLICKHOUSE_CONFIG/users.d/theramin-network.xml"
      clickhouse_ufw ""
      echo "ClickHouse: this machine only again (no THERAMIN_CLICKHOUSE_CLIENTS)"
    fi
  fi
}

# --clickhouse-url URL: the password for that ClickHouse's theramin user into CLICKHOUSE_SECRET (THERAMIN_CLICKHOUSE_PASSWORD,
# else asked at the terminal; a file already there is kept when nothing new is given)
function clickhouse_remote_secret(){
  local pw=${THERAMIN_CLICKHOUSE_PASSWORD:-}
  if [ -z "$pw" ] && [ -s "$CLICKHOUSE_SECRET" ] && [ -z "$ch_url_option" ]; then secret_mode; return 0; fi
  if [ -z "$pw" ]; then
    if [ -r /dev/tty ]; then
      read -r -s -p "The theramin user's ClickHouse password (on the ClickHouse machine: sudo cat $CLICKHOUSE_SECRET): " pw < /dev/tty
      echo
    fi
    if [ -z "$pw" ] && [ -s "$CLICKHOUSE_SECRET" ]; then secret_mode; return 0; fi
    [ -n "$pw" ] || { make_red "No ClickHouse password given (THERAMIN_CLICKHOUSE_PASSWORD, or at the prompt)"; pause; return 1; }
  fi
  # A paste into the prompt can carry the terminal's bracketed-paste markers (ESC[200~ ... ESC[201~: Windows
  # Terminal sends them): they, any other control character and spaces around it are not the password.
  pw=${pw//$'\e[200~'/}; pw=${pw//$'\e[201~'/}
  pw=$(printf '%s' "$pw" | tr -d '[:cntrl:]' | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')
  [ -n "$pw" ] || { make_red "No ClickHouse password given (only control characters)"; pause; return 1; }
  (umask 077; printf '%s\n' "$pw" > "$CLICKHOUSE_SECRET")
  secret_mode
  echo "ClickHouse password kept in $CLICKHOUSE_SECRET"
}

function install_clickhouse(){
  clickhouse_settings
  if [ -n "$ch_url" ] && ! clickhouse_url_local "$ch_url"; then
    echo "ClickHouse: not installed here; this machine uses $ch_url (THERAMIN_CLICKHOUSE_URL)"
    [ -n "$ch_clients" ] && make_warn "THERAMIN_CLICKHOUSE_CLIENTS is for the machine that runs ClickHouse: ignored here"
    clickhouse_remote_secret
    return
  fi
  apt-get install -y apt-transport-https ca-certificates curl gnupg || { pause; return; }
  curl -fsSL 'https://packages.clickhouse.com/rpm/lts/repodata/repomd.xml.key' | \
    gpg --dearmor --yes -o /usr/share/keyrings/clickhouse-keyring.gpg || { pause; return; }
  echo "deb [signed-by=/usr/share/keyrings/clickhouse-keyring.gpg arch=$(dpkg --print-architecture)] https://packages.clickhouse.com/deb lts main" \
    > /etc/apt/sources.list.d/clickhouse.list
  apt-get update || pause
  apt-mark unhold clickhouse-server clickhouse-client clickhouse-common-static >/dev/null 2>&1
  # </dev/null: the package's "clickhouse install" step never waits for a password at a terminal
  apt-get install -y --allow-downgrades "clickhouse-common-static=$CLICKHOUSE_VERSION" \
    "clickhouse-server=$CLICKHOUSE_VERSION" "clickhouse-client=$CLICKHOUSE_VERSION" </dev/null || { pause; return; }
  apt-mark hold clickhouse-server clickhouse-client clickhouse-common-static >/dev/null
  mkdir -p /etc/clickhouse-server/config.d
  cat > /etc/clickhouse-server/config.d/theramin.xml <<'EOF'
<!-- install-forensic-tools.sh (theramin): ClickHouse on a triage VM, not a 32 GB database server.
     Its defaults: 90% of RAM, an 8 GB uncompressed cache, a 5 GB mark cache, metric/trace/text logs always on.
     Edit here, not config.xml (the package replaces that); restart: systemctl restart clickhouse-server -->
<clickhouse>
  <max_server_memory_usage_to_ram_ratio>RATIO</max_server_memory_usage_to_ram_ratio>
  <mark_cache_size>536870912</mark_cache_size>
  <uncompressed_cache_size>268435456</uncompressed_cache_size>
  <index_mark_cache_size>268435456</index_mark_cache_size>
  <logger><level>warning</level></logger>
  <metric_log remove="1"/>
  <asynchronous_metric_log remove="1"/>
  <trace_log remove="1"/>
  <text_log remove="1"/>
  <query_thread_log remove="1"/>
</clickhouse>
EOF
  local ratio
  ratio=$( [ -f /etc/theramin.conf ] && . /etc/theramin.conf >/dev/null 2>&1; echo "${TH_CLICKHOUSE_RAM_RATIO:-}" )
  if [ -n "$ratio" ] && ! awk -v r="$ratio" 'BEGIN { exit !(r ~ /^[0-9]*\.?[0-9]+$/ && r >= 0.1 && r <= 0.9) }'; then
    make_warn "TH_CLICKHOUSE_RAM_RATIO=$ratio in /etc/theramin.conf: not between 0.1 and 0.9; using 0.5"
    ratio=""
  fi
  sed -i "s|>RATIO<|>${ratio:-0.5}<|" /etc/clickhouse-server/config.d/theramin.xml
  echo "ClickHouse: up to ${ratio:-0.5} of RAM"
  clickhouse_network
  systemctl enable clickhouse-server && systemctl restart clickhouse-server || { pause; return; }
  for i in $(seq 1 30); do
    curl -fs 'http://127.0.0.1:8123/?query=select%20version()' && return
    sleep 1
  done
  make_red "ClickHouse didn't answer on 127.0.0.1:8123: journalctl -u clickhouse-server"
  pause
}

# theramin's settings: /etc/theramin.conf, kept when it exists, else written with /cases, port 8780, every interface.
# The optional settings' lines in the settings file, each with its comment (theramin and install-forensic-tools.sh
# write the same text): setting_block KEY [VALUE]
optional_settings="TH_CASES_LOGIN TH_RESOURCES_ROOT TH_SOURCE_ROOT TH_EXTRACT_DIR TH_WORK_DIR TH_WORKERS TH_DUCKDB_MEMORY TH_CLICKHOUSE_RAM_RATIO THERAMIN_ROLE THERAMIN_CLICKHOUSE_URL THERAMIN_CLICKHOUSE_USER THERAMIN_CLICKHOUSE_PASSWORD_FILE THERAMIN_CLICKHOUSE_CLIENTS THERAMIN_SHARED_STATE"
function setting_block(){
  case $1 in
    TH_CASES_LOGIN) cat <<EOF
# How the case server asks who you are. Empty or caddy: a user name and password (sudo theramin users add NAME),
# over HTTPS on TH_CASES_PORT, by Caddy in front of it (its own certificate authority: each browser warns once).
# token: the login link over plain HTTP, as before 2026-11-28. A change takes a full install.
TH_CASES_LOGIN=$2
EOF
    ;;
    TH_RESOURCES_ROOT) cat <<EOF
# What the machines sharing the cases folder share that isn't a case: the main server's theramin for its processors
# (repo.git), the processors' one-time join files (join/), each machine's version (machines/) and a processor's shared
# case state (state/). Empty: theramin-resources beside TH_CASES_ROOT (/cases -> /theramin-resources), so each
# machine finds it from its own path to the cases folder. Set it when that folder isn't reachable there.
TH_RESOURCES_ROOT=$2
EOF
    ;;
    THERAMIN_SHARED_STATE) cat <<EOF
# Each case's state -- its IOC list, Ask logs, LLM permission, saved reports -- and the saved keyword lists, in a
# folder every machine uses (on the share, e.g. /mnt/share/theramin-resources/state) instead of this machine's own
# /var/lib/theramin-cases. Empty: this machine's (one machine). install-forensic-tools.sh --shared-state DIR sets it
# (a processor gets <TH_RESOURCES_ROOT>/state); run the installer again after editing it.
THERAMIN_SHARED_STATE=$2
EOF
    ;;
    THERAMIN_CLICKHOUSE_URL) cat <<EOF
# ClickHouse (the record search's index). Empty: this machine's (http://127.0.0.1:8123). Another machine's, for a
# processor or case server that uses it: install-forensic-tools.sh --clickhouse-url http://HOST:8123 sets this, the
# user and the password file.
THERAMIN_CLICKHOUSE_URL=$2
EOF
    ;;
    THERAMIN_CLICKHOUSE_USER) cat <<EOF
# ClickHouse's user (empty: default, which only this machine can use; theramin for another machine's)
THERAMIN_CLICKHOUSE_USER=$2
EOF
    ;;
    THERAMIN_CLICKHOUSE_PASSWORD_FILE) cat <<EOF
# The file holding that user's password (its first line; the password itself is never written here, this file is
# readable by every user)
THERAMIN_CLICKHOUSE_PASSWORD_FILE=$2
EOF
    ;;
    THERAMIN_CLICKHOUSE_CLIENTS) cat <<EOF
# On the machine that runs ClickHouse: the other machines that may use it (addresses or networks, comma-separated,
# e.g. 192.168.1.20,192.168.1.21). Set: ClickHouse listens on the network, for the theramin user and a password, and
# only for these (ufw rules too, when ufw is on). Empty: this machine only. install-forensic-tools.sh
# --clickhouse-clients LIST sets it; --clickhouse-local empties it; run the installer again after editing it.
THERAMIN_CLICKHOUSE_CLIENTS=$2
EOF
    ;;
    THERAMIN_ROLE) cat <<EOF
# What this machine does: all (empty: everything on one machine) or processor (adds evidence and post-processes into
# the main machine's cases folder and ClickHouse; no case server). install-forensic-tools.sh --role (or --join) sets
# it and installs what the role needs; changing it here changes only theramin's menu.
THERAMIN_ROLE=$2
EOF
    ;;
    TH_SOURCE_ROOT) cat <<EOF
# The folder the source prompts start in (options 2, 3 and 4), e.g. /mnt/hgfs/Images or /mnt/smb/images;
# Tab completes from there. Empty: option 2 starts at /mnt/image_mount/, the others with nothing.
TH_SOURCE_ROOT=$2
EOF
    ;;
    TH_EXTRACT_DIR) cat <<EOF
# Where a zipped disk image (or a Deflate64 collection zip) is unpacked before it is mounted; deleted once the image
# is processed. Empty: /var/tmp/theramin (local, fast), and the cases folder for an image that doesn't fit there.
TH_EXTRACT_DIR=$2
EOF
    ;;
    TH_WORK_DIR) cat <<EOF
# A folder on a local disk each host is processed in when the cases folder is on a network share: the parsers and
# post-processing write there, then the finished host folder is copied into its case (one copy instead of many
# small writes over the network) and the case summary is built in the case. Empty: straight into the case.
# Needs a few GB free per host being processed (more for a domain controller); under 5 GB free it isn't used.
TH_WORK_DIR=$2
EOF
    ;;
    TH_WORKERS) cat <<EOF
# Resources. Empty: sized from this machine each run (th_postprocess.py prints what it uses).
# Normalize's worker processes (empty: one per CPU, at most 4)
TH_WORKERS=$2
EOF
    ;;
    TH_DUCKDB_MEMORY) cat <<EOF
# DuckDB's memory limit: 6GB, 512MB or 40% (empty: what ClickHouse leaves less 10%, 40% of RAM by default;
# DuckDB's own 80% when ClickHouse isn't on this machine)
TH_DUCKDB_MEMORY=$2
EOF
    ;;
    TH_CLICKHOUSE_RAM_RATIO) cat <<EOF
# ClickHouse's share of RAM, 0.1 to 0.9 (empty: 0.5). Option 5 then e applies a change (restarts ClickHouse).
TH_CLICKHOUSE_RAM_RATIO=$2
EOF
    ;;
  esac
}
# Appends the optional settings a settings file doesn't have yet, empty
function add_missing_settings(){
  local key added=""
  for key in $optional_settings; do
    grep -q "^[[:space:]]*$key=" "$1" 2>/dev/null && continue
    setting_block "$key" >> "$1" && added+=" $key"
  done
  [ -n "$added" ] && echo "Added to $1 (empty):$added"
  return 0
}

# The resource settings for this machine, written into a new /etc/theramin.conf (and into keys an existing one
# lacks; values already set are kept):
#  - TH_WORKERS (normalize processes): one per CPU, at most 4 -- the most measured (1 -> 4 workers halved
#    normalizing on the test hosts; more is untested). 2 under 4 GB of RAM.
#  - TH_CLICKHOUSE_RAM_RATIO: about 6 GB for ClickHouse, as a share from 0.3 to 0.5. A large host's load needs a few
#    GB (a 2.25M-record host reached 3.16 GiB before the load's read-ahead was capped); more RAM serves DuckDB,
#    which builds the summary and spills to disk when short.
#  - TH_DUCKDB_MEMORY: what ClickHouse leaves less 10%, as a share of RAM (at least 20%).
# Shares, not sizes, for the two memory settings, so they follow a VM resized later; TH_WORKERS doesn't.
function optimal_settings(){
  hw_cpus=$(nproc)
  hw_ram_gb=$(awk '/^MemTotal:/ { printf "%.1f", $2 / 1048576 }' "${THERAMIN_MEMINFO:-/proc/meminfo}")
  opt_workers=$(( hw_cpus < 4 ? hw_cpus : 4 ))
  awk -v r="$hw_ram_gb" 'BEGIN { exit !(r < 4) }' && [ "$opt_workers" -gt 2 ] && opt_workers=2
  opt_ratio=$(awk -v r="$hw_ram_gb" 'BEGIN { x = 6 / r; if (x > 0.5) x = 0.5; if (x < 0.3) x = 0.3; printf "%.1f", x }')
  opt_duck=$(awk -v x="$opt_ratio" 'BEGIN { s = 0.9 - x; if (s < 0.2) s = 0.2; printf "%d%%", s * 100 + 0.5 }')
}

# The machine theramin was last sized for ("CPUs RAM_GB"): written by the installer when it sets the resource
# settings and by configure; the menu says when this machine differs (a VM moved or resized)
hardware_file=${THERAMIN_HARDWARE_FILE:-/var/lib/theramin/hardware}

# The hardware record: this machine's CPUs and RAM now
function record_hardware(){
  optimal_settings
  mkdir -p "$(dirname "$hardware_file")" 2>/dev/null
  echo "$hw_cpus $hw_ram_gb" > "$hardware_file" 2>/dev/null
  return 0
}

# The optional settings a settings file lacks, appended with this machine's values (TH_SOURCE_ROOT empty);
# settings_written lists them for the summary
function add_settings_for_machine(){
  local key value
  optimal_settings
  for key in $optional_settings; do
    grep -q "^[[:space:]]*$key=" "$1" 2>/dev/null && continue
    case $key in
      TH_WORKERS) value=$opt_workers ;; TH_CLICKHOUSE_RAM_RATIO) value=$opt_ratio ;;
      TH_DUCKDB_MEMORY) value=$opt_duck ;; THERAMIN_ROLE) value=$install_role ;; *) value="" ;;
    esac
    setting_block "$key" "$value" >> "$1" && settings_written+=" $key"
  done
  # sized here: theramin's menu says when it later runs on other hardware (sudo theramin configure)
  case " $settings_written " in *" TH_WORKERS "*|*" TH_CLICKHOUSE_RAM_RATIO "*|*" TH_DUCKDB_MEMORY "*) record_hardware ;; esac
  return 0
}

# set_setting FILE KEY VALUE: the KEY= line changed (its comment block added when there is none)
function set_setting(){
  if grep -q "^[[:space:]]*$2=" "$1"; then
    local v=${3//\\/\\\\}; v=${v//|/\\|}; v=${v//&/\\&}
    sed -i "s|^[[:space:]]*$2=.*|$2=$v|" "$1"
  else
    setting_block "$2" "$3" >> "$1"
  fi
}
# --role given: the file's THERAMIN_ROLE set to it
function set_role_setting(){
  [ -n "$role_option" ] || return 0
  set_setting "$1" THERAMIN_ROLE "$install_role"
}
# TH_RESOURCES_ROOT from the settings, else theramin-resources beside the cases folder (theramin's resources_default)
function resources_folder(){
  local conf=$1 root res
  read -r root res < <( . "$conf" >/dev/null 2>&1; echo "${TH_CASES_ROOT:-/cases} ${TH_RESOURCES_ROOT:--}" )
  if [[ "$res" == /?* ]]; then echo "${res%/}"; else root=$(dirname "${root%/}"); echo "${root%/}/theramin-resources"; fi
}
# --shared-state DIR|local; a processor without one gets <TH_RESOURCES_ROOT>/state
function set_shared_setting(){
  local conf=$1 root now
  case $shared_option in
    local) set_setting "$conf" THERAMIN_SHARED_STATE ""; return 0 ;;
    "") ;;
    *) set_setting "$conf" THERAMIN_SHARED_STATE "${shared_option%/}"; return 0 ;;
  esac
  now=$( . "$conf" >/dev/null 2>&1; echo "${THERAMIN_SHARED_STATE:-}" )
  if [ -z "$now" ] && [ "${install_role:-all}" != all ]; then
    root=$(resources_folder "$conf")
    set_setting "$conf" THERAMIN_SHARED_STATE "$root/state"
    echo "THERAMIN_SHARED_STATE=$root/state (role $install_role: each case's state on the share)"
  fi
  return 0
}
# --clickhouse-clients / --clickhouse-local / --clickhouse-url: their settings written (before ClickHouse is installed)
function set_clickhouse_settings(){
  local conf=$1
  [ -n "$ch_clients_option" ] && set_setting "$conf" THERAMIN_CLICKHOUSE_CLIENTS "${ch_clients_option#-}"
  case $ch_url_option in
    "") ;;
    local) set_setting "$conf" THERAMIN_CLICKHOUSE_URL ""; set_setting "$conf" THERAMIN_CLICKHOUSE_USER ""
           set_setting "$conf" THERAMIN_CLICKHOUSE_PASSWORD_FILE "" ;;
    *) set_setting "$conf" THERAMIN_CLICKHOUSE_URL "$ch_url_option"; set_setting "$conf" THERAMIN_CLICKHOUSE_USER theramin
       set_setting "$conf" THERAMIN_CLICKHOUSE_PASSWORD_FILE "$CLICKHOUSE_SECRET" ;;
  esac
  return 0
}

# The machine's role: --role, else THERAMIN_ROLE in /etc/theramin.conf, else all (an unknown saved value: all, said).
# saved_role: what the file said before this install (empty: none, or all), for what a change leaves behind.
function resolve_role(){
  saved_role=$( [ -f /etc/theramin.conf ] && . /etc/theramin.conf >/dev/null 2>&1; echo "${THERAMIN_ROLE:-}" )
  case $saved_role in ""|all|processor) ;;
    server) make_warn "THERAMIN_ROLE=server in /etc/theramin.conf: that role was removed (2026-12-05), installing as all"; saved_role="" ;;
    *) make_warn "THERAMIN_ROLE=$saved_role in /etc/theramin.conf isn't all or processor: taken as all"; saved_role="" ;;
  esac
  [ "$saved_role" = all ] && saved_role=""
  install_role=${role_option:-${saved_role:-all}}
}
function role_serves(){ [ "$install_role" != processor ]; }

# A role changed by this install: what the old role installed stays (nothing is removed), and what to do about it
function role_change_note(){
  local was=${saved_role:-all}
  [ -n "$role_option" ] && [ "$was" != "$install_role" ] || return 0
  echo ""
  make_head "Role: $was -> $install_role (THERAMIN_ROLE in /etc/theramin.conf)"
  if [ "$install_role" = processor ] && [ -f /etc/systemd/system/theramin-cases.service ]; then
    echo "  The case server is still installed$(systemctl is-active -q theramin-cases 2>/dev/null && echo ' and running'): a processor"
    echo "  serves no cases. To stop it: sudo systemctl disable --now theramin-cases"
  fi
  return 0
}

# The settings file's first part: write_settings_file FILE ROOT PORT BIND
function write_settings_file(){
  cat > "$1" <<SETTINGS
# theramin settings (sudo theramin: option 5, then e, edits this file and applies it)
#
# The folder new cases go in by default: /cases/<case name>. A case folder can be anywhere else too.
TH_CASES_ROOT=$2
# The case server (option 5): every case under TH_CASES_ROOT and every case folder theramin has used elsewhere.
# TH_CASES_PORT: its port. TH_CASES_BIND: the address it listens on (0.0.0.0: every interface, other machines too,
# behind a user name and password; 127.0.0.1: this machine only, reach it from elsewhere through ssh -L).
# After a change by hand: systemctl restart theramin-cases
TH_CASES_PORT=$3
TH_CASES_BIND=$4
SETTINGS
  chmod 644 "$1"
}

function install_settings(){
  local root=/cases port=8780 bind=0.0.0.0
  [ -n "$settings_done" ] && return 0
  settings_done=1
  install -d -m 755 /var/lib/theramin   # the case registry theramin's cleanup reads (cases.tsv)
  if [ -f /etc/theramin.conf ]; then
    add_settings_for_machine /etc/theramin.conf
    set_role_setting /etc/theramin.conf
    set_clickhouse_settings /etc/theramin.conf
    set_shared_setting /etc/theramin.conf
    return
  fi
  settings_new=1
  write_settings_file /etc/theramin.conf "$root" "$port" "$bind"
  add_settings_for_machine /etc/theramin.conf
  set_clickhouse_settings /etc/theramin.conf
  set_shared_setting /etc/theramin.conf
  chmod 644 /etc/theramin.conf
  echo "Wrote /etc/theramin.conf (TH_CASES_ROOT=$root)"
}

# Caddy in front of the case server (TH_CASES_LOGIN empty or caddy): user names and passwords (sudo theramin users),
# HTTPS from its own certificate authority. Ubuntu's package; theramin writes /etc/caddy/Caddyfile (theramin caddy,
# run before each case server start) in place of the package's sample site on port 80.
function cases_login_caddy(){
  local v; v=$( [ -f /etc/theramin.conf ] && . /etc/theramin.conf >/dev/null 2>&1; echo "${TH_CASES_LOGIN:-}" )
  [ "$(echo "$v" | tr 'A-Z' 'a-z')" != token ]
}
function install_caddy(){
  cases_login_caddy || return 0
  command -v caddy >/dev/null || apt-get install -y caddy || { make_red "Caddy didn't install: the case server keeps the login link until it does"; pause; return 1; }
  systemctl enable caddy >/dev/null 2>&1
  return 0
}

# The case server (theramin menu 5): th_case_query.py --cases-root over every case folder under TH_CASES_ROOT, and
# --case-registry over every case folder theramin has used elsewhere. Started (and at boot) only from option 5; an
# install restarts it when it is running. Its own user, which can only read the
# cases (ProtectSystem=strict) and writes only /var/lib/theramin-cases: the login token, each case's Ask log and LLM
# permission (state/), its LLM settings (llm.toml, llm_keys.env). Settings: /etc/theramin.conf (kept).
function install_case_server(){
  local state_dir=/var/lib/theramin-cases/state keywords_dir=/var/lib/theramin-cases/keywords rw=""
  id theramin-cases >/dev/null 2>&1 || useradd --system --home-dir /var/lib/theramin-cases --shell /usr/sbin/nologin theramin-cases || { pause; return; }
  install -d -m 750 -o theramin-cases -g theramin-cases /var/lib/theramin-cases
  install_settings
  shared_settings
  local login="" pre="" after=""
  if install_caddy && cases_login_caddy; then
    # --login settings: TH_CASES_LOGIN read at each start; theramin caddy (as root: "+") writes Caddy's site first
    login=" --login settings" pre=$'\nExecStartPre=-+/usr/local/bin/theramin caddy --quiet' after=" caddy.service"
  fi
  if [ -n "$shared_state" ]; then
    state_dir=$shared_state/state keywords_dir=$shared_state/keywords
    # "-": a share not mounted yet doesn't stop the service from starting (its pages say what's missing)
    rw=" -$shared_state"
  fi
  cat > /etc/systemd/system/theramin-cases.service <<EOF
# install-forensic-tools.sh (theramin): settings in /etc/theramin.conf
[Unit]
Description=theramin case server (th_case_query.py --cases-root): every case, its summary, search and Ask page
After=network-online.target clickhouse-server.service$after
Wants=network-online.target

[Service]
User=theramin-cases
Group=theramin-cases
EnvironmentFile=/etc/theramin.conf
Environment=HOME=/var/lib/theramin-cases
Environment=THERAMIN_LLM_CONFIG=/var/lib/theramin-cases/llm.toml
Environment=THERAMIN_LLM_KEYS=/var/lib/theramin-cases/llm_keys.env
Environment=THERAMIN_KEYWORDS_DIR=$keywords_dir
ExecStart=/opt/venv/bin/th_case_query.py --cases-root \${TH_CASES_ROOT} --port \${TH_CASES_PORT} --bind \${TH_CASES_BIND} --case-registry /var/lib/theramin/cases.tsv --token-file /var/lib/theramin-cases/token --state-dir $state_dir$login$pre
Restart=on-failure
RestartSec=5
UMask=0077
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=read-only
PrivateTmp=true
PrivateDevices=true
ReadWritePaths=/var/lib/theramin-cases$rw

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  [ -n "$shared_state" ] && shared_state_ready
  systemctl is-active -q theramin-cases && systemctl restart theramin-cases
  if [ -n "$login" ]; then
    /usr/local/bin/theramin caddy --quiet
    [ -n "$(/usr/local/bin/theramin users list 2>/dev/null | grep -v '^No users')" ] || \
      make_warn "The case server asks for a user name and password now: add the first user with  sudo theramin users add NAME"
  fi
}

# THERAMIN_SHARED_STATE from /etc/theramin.conf (no trailing /)
function shared_settings(){
  shared_state=$( [ -f /etc/theramin.conf ] && . /etc/theramin.conf >/dev/null 2>&1; echo "${THERAMIN_SHARED_STATE:-}" )
  shared_state=${shared_state%/}
}

# The shared state folder made (state/, keywords/); this machine's own state copied into it once (a case or list
# already there is never replaced); then whether the case server's user can write in it -- on a CIFS share the mount's
# uid/gid and modes decide, not the folder's
function shared_state_ready(){
  local d n copied=0 kept=0 f
  if ! mkdir -p "$shared_state/state" "$shared_state/keywords" 2>/dev/null; then
    make_red "Can't make $shared_state (is the share mounted?): the case server keeps no IOC lists or reports until it can"
    return 0
  fi
  for d in /var/lib/theramin-cases/state/*/; do
    [ -d "$d" ] || continue
    n=$(basename "$d")
    if [ -e "$shared_state/state/$n" ]; then kept=$((kept + 1)); continue; fi
    cp -r --preserve=timestamps "$d" "$shared_state/state/$n" 2>/dev/null && copied=$((copied + 1))
  done
  for f in /var/lib/theramin-cases/keywords/*.txt; do
    [ -f "$f" ] || continue
    [ -e "$shared_state/keywords/$(basename "$f")" ] || cp --preserve=timestamps "$f" "$shared_state/keywords/" 2>/dev/null
  done
  [ "$copied" -gt 0 ] && echo "Shared state $shared_state: $copied case(s)' state copied from this machine, $kept already there (kept); this machine's copy stays in /var/lib/theramin-cases/state"
  # the service user owns what it makes on a local disk; on a share chown does nothing (and fails quietly)
  chown -R theramin-cases:theramin-cases "$shared_state" 2>/dev/null
  if ! runuser -u theramin-cases -- sh -c 'f=$(mktemp -p "$1" .theramin-write.XXXXXX) && rm -f "$f"' _ "$shared_state/state" 2>/dev/null; then
    make_red "The case server (user theramin-cases) can't write in $shared_state: IOC lists, reports and Ask logs won't be saved."
    make_red "  On a CIFS share the mount decides: add gid=theramin-cases,dir_mode=0775,file_mode=0775 to its options (fstab), remount, and run this again."
  else
    echo "Shared state: $shared_state (the case server can write in it)"
  fi
  return 0
}

# What theramin expects of the machine: 8 GB of RAM and 2 CPUs or more. Below that, a warning of what to expect
# (installing goes on). Shown before installing and again at the end.
function check_resources(){
  local ram_gb cpus
  ram_gb=$(awk '/^MemTotal:/ { printf "%.1f", $2 / 1048576 }' /proc/meminfo)
  cpus=$(nproc)
  echo "This machine: $cpus CPU(s), $ram_gb GB of RAM (theramin expects 8 GB and 2 CPUs or more; 16 GB for large cases)"
  if awk -v r="$ram_gb" 'BEGIN { exit !(r < 4) }'; then
    make_red "Under 4 GB of RAM: ClickHouse and DuckDB will be short of memory; post-processing a large host (a domain"
    make_red "controller, millions of event log records) may fail. Give the VM more memory, or set TH_DUCKDB_MEMORY and"
    make_red "TH_CLICKHOUSE_RAM_RATIO in /etc/theramin.conf (option 5 then e), or run without ClickHouse (--no-clickhouse)."
  elif awk -v r="$ram_gb" 'BEGIN { exit !(r < 7.5) }'; then
    make_warn "Under 8 GB of RAM: DuckDB spills to disk building large cases' summaries and ClickHouse loads run slower."
  fi
  [ "$cpus" -lt 2 ] && make_warn "1 CPU: normalizing runs in one process and DuckDB on one core; expect long post-processing."
  return 0
}

# ermount and er2 (dfir-scripts' EverReady-Disk-Mount) and mtt (Hal Pomeranz's "mount that thing", CC BY-SA 4.0,
# downloaded, not kept here): for mounting images by hand. theramin mounts images itself and calls none of them.
# Their tools come with this install (ewfmount, affuse, qemu-nbd, bdemount, vshadowmount, lvm, ntfs-3g, parted, and
# hand_apt_pkgs: xmount, hfsprogs; exfatprogs is in sift_apt_pkgs).
# The clone is its own folder, not /usr/local/src/dfir-scripts/ermount as before 2026-11-06 (--reinstall removes
# that folder as a leftover). A failed download keeps an mtt already installed.
MTT_URL=https://raw.githubusercontent.com/halpomeranz/dfis/refs/heads/master/mtt.sh
function install_mount_tools(){
  local tmp
  git_sync https://github.com/dfir-scripts/EverReady-Disk-Mount.git /usr/local/src/EverReady-Disk-Mount
  install -m 755 /usr/local/src/EverReady-Disk-Mount/ermount.sh /usr/local/bin/ermount || pause
  install -m 755 /usr/local/src/EverReady-Disk-Mount/er2.sh /usr/local/bin/er2 || pause
  tmp=$(mktemp)
  if wget -qO "$tmp" "$MTT_URL" && head -1 "$tmp" | grep -q '^#!.*bash'; then
    install -m 755 "$tmp" /usr/local/bin/mtt || pause
  else
    if [ -x /usr/local/bin/mtt ]; then make_red "mtt not downloaded from $MTT_URL: the installed copy is kept"
    else make_red "mtt not downloaded from $MTT_URL: not installed"; fi
  fi
  rm -f "$tmp"
}

# UAC (Thiago Canozzo Lahr's Unix-like Artifacts Collector, Apache-2.0): theramin runs its offline profile on a
# Linux image's mounted system (uac_collect) and reads the collection with its Linux steps. Pinned, with the
# release's published SHA-256: the Linux parsers were checked against this version's output, so a new one is
# checked before UAC_VERSION moves. UAC runs from its own folder (it looks for artifacts/, bin/, lib/ ... in the
# working folder), so it isn't a command on PATH: /opt/uac links to the release's folder. A failed download keeps
# the UAC already installed.
UAC_VERSION=3.4.0
UAC_SHA256=d333b72990c25d48b93200648a58084f8b79ff917d1e609dd92ac6ba9fb387db
function install_uac(){
  local dir=/opt/uac-$UAC_VERSION tmp
  if [ -x "$dir/uac" ]; then
    echo "UAC $UAC_VERSION is current"
  else
    tmp=$(mktemp -d)
    if wget -qO "$tmp/uac.tar.gz" "https://github.com/tclahr/uac/releases/download/v$UAC_VERSION/uac-$UAC_VERSION.tar.gz" &&
       echo "$UAC_SHA256  $tmp/uac.tar.gz" | sha256sum -c --quiet - &&
       tar -xzf "$tmp/uac.tar.gz" -C /opt --no-same-owner && [ -x "$dir/uac" ]; then
      echo "UAC $UAC_VERSION installed in $dir"
    else
      make_red "UAC $UAC_VERSION not installed (download or checksum failed): Linux images can't be processed"
      rm -rf -- "$tmp"
      return 0
    fi
    rm -rf -- "$tmp"
  fi
  ln -sfn "$dir" /opt/uac
  # earlier versions
  find /opt -maxdepth 1 -type d -name 'uac-[0-9]*' ! -name "uac-$UAC_VERSION" -exec rm -rf -- {} + 2>/dev/null
  return 0
}

# What a processor (and an all-in-one machine) needs and a case server doesn't: the GIFT PPA, the mount and archive
# packages, BitsParser, the mount tools for use by hand, UAC, yarp, evtx_dump, Hayabusa and MemProcFS
function install_processing_tools(){
  #Install Gift PPA
  install_gift_ppa
  #Install Applications from Apt
  # ntfs-3g: theramin's VHD path mounts with -t ntfs (streams_interface=windows). 7zip gives the 7z command (p7zip-full
  # is only its transitional name on 24.04 and gone from 26.04)
  sift_apt_pkgs="fdupes afflib-tools qemu-utils lvm2 exfatprogs ntfs-3g pigz python-is-python3 jq unzip 7zip fd-find parted"
  apt-get install -y $sift_apt_pkgs
  for apt_pkg in $sift_apt_pkgs;
  do
    dpkg -s $apt_pkg >/dev/null 2>&1 || { make_red "$apt_pkg not installed"; pause; }
  done
  # For mounting by hand only (install_mount_tools): xmount (mtt's -W/-V/-A), hfsprogs (fsck.hfsplus; er2 names it).
  # Its own call, and a warning only: a release without one of them doesn't stop the install. No Ubuntu package has
  # the mount.exfat / mount.hfsplus helpers er2's -f exfat / -f hfsplus look for (exfat-fuse's is mount.exfat-fuse):
  # without -f, er2 finds the file system and the kernel mounts it.
  # fuse-zip mounts zipped collections in place; Ubuntu 26.04 has none, and theramin then extracts them with 7z
  # (mount_zip): a warning only
  apt-get install -y fuse-zip || true
  dpkg -s fuse-zip >/dev/null 2>&1 ||
    make_warn "fuse-zip not installed (Ubuntu 26.04 has none): zipped collections are extracted with 7z before processing"
  hand_apt_pkgs="xmount hfsprogs"
  apt-get install -y $hand_apt_pkgs || true
  for apt_pkg in $hand_apt_pkgs; do
    dpkg -s $apt_pkg >/dev/null 2>&1 || make_warn "$apt_pkg not installed: only mtt/er2 by hand need it"
  done

  #BitsParser: theramin's bits_parser carves deleted jobs and reads pre-1607 qmgr0/1.dat with it
  git_sync https://github.com/fireeye/BitsParser.git /usr/local/src/BitsParser
  install_mount_tools
  install_uac
  

  #yarp replays registry transaction logs for theramin's replay_hives and recovers deleted keys and values
  #(registry_deleted). GPL-3.0: kept in its own venv and run only as a subprocess through
  #external/yarp_hive_flush.py and external/yarp_registry_deleted.py, the two files that import it.
  python3 -m venv /opt/yarp_venv && /opt/yarp_venv/bin/pip install git+https://github.com/msuhanov/yarp.git || pause
  install_yarp_scripts
  #Download evtx_dump
  mkdir -p /usr/local/src/omerbenamram/evtx_dump/
  git_release="https://api.github.com/repos/omerbenamram/evtx/releases/latest"
  install_dir="/usr/local/src/omerbenamram/evtx_dump"
  current_ver=$($install_dir/evtx_dump -V 2>/dev/null|sed 's/.* /v/')
  latest_ver=$(curl -s "$git_release" | grep -Po '"tag_name": "\K.*?(?=")')
  if [ -z "$latest_ver" ]; then
    make_warn "evtx_dump: no release info from GitHub (rate limit?); keeping ${current_ver:-nothing installed}"
  elif [ "$current_ver" == "$latest_ver" ]; then
    echo "evtx_dump $current_ver is current"
  else
  curl -s $git_release | \
  grep -E 'browser_download_url.*64-unknown-linux-musl'| \
  awk -F'"' '{system("wget -O /usr/local/src/omerbenamram/evtx_dump/evtx_dump "$4) }'  && \
  chmod 755 $install_dir/evtx_dump && cp $install_dir/evtx_dump /usr/local/bin/evtx_dump || pause
  fi

  # Use Wget and curl to download tools

  #Hayabusa: binary from the latest release, rules kept current with update-rules.
  #run_hayabusa cd's here (/usr/local/src/Hayabusa) so the binary finds rules/ and config/.
  mkdir -p /usr/local/src/Hayabusa && cd /usr/local/src/Hayabusa
  release=$(curl -s https://api.github.com/repos/Yamato-Security/hayabusa/releases/latest)
  latest_ver=$(echo "$release" | jq -r '.tag_name // empty')
  current_ver=$(hayabusa help 2>/dev/null | head -n 1 | awk '{print $2}')
  if [ -z "$latest_ver" ]; then
    make_warn "Hayabusa: no release info from GitHub (rate limit?); keeping ${current_ver:-nothing installed}"
  elif [ "$current_ver" != "$latest_ver" ]; then
    url=$(echo "$release" | jq -r '.assets[].browser_download_url | select(endswith("-lin-x64-musl.zip"))')
    rm -f hayabusa-*-lin-x64-musl
    wget -qO hayabusa.zip "$url" && unzip -qo hayabusa.zip && rm hayabusa.zip && \
    install -m 755 "hayabusa-${latest_ver#v}-lin-x64-musl" /usr/local/bin/hayabusa || pause
  else
    echo "Hayabusa $current_ver is current"
  fi
  hayabusa update-rules -q || make_red "Hayabusa rules not updated"

  # MemProcFS (memory images: theramin's memory jobs run it, option 4 -> 2 / theramin memory start). Its Symbols folder (debug symbols downloaded,
  # or copied in for air-gapped use) is kept across a reinstall.
  [ -d /usr/local/src/MemProcFS/Symbols ] && rm -rf /usr/local/src/MemProcFS-Symbols.keep && \
    mv /usr/local/src/MemProcFS/Symbols /usr/local/src/MemProcFS-Symbols.keep
  rm -r /usr/local/src/MemProcFS/ 2>/dev/null
  mkdir -p /usr/local/src/MemProcFS
  cd /usr/local/src/MemProcFS
  curl -s "https://api.github.com/repos/ufrisk/MemProcFS/releases/latest" | \
  jq -r '.assets[] | .browser_download_url' |grep linux_x64| xargs curl -LO
  ls -A && tar -xvf /usr/local/src/MemProcFS/*.gz -C  /usr/local/src/MemProcFS/ && \
  rm /usr/local/src/MemProcFS/*.gz
  if [ -d /usr/local/src/MemProcFS-Symbols.keep ]; then
    mkdir -p /usr/local/src/MemProcFS/Symbols && chmod 777 /usr/local/src/MemProcFS/Symbols
    cp -a /usr/local/src/MemProcFS-Symbols.keep/. /usr/local/src/MemProcFS/Symbols/ && rm -rf /usr/local/src/MemProcFS-Symbols.keep
  fi
  cd /
}

# The th_ commands linked into /usr/local/bin (install_theramin_script)
TH_SUDO_COMMANDS="th_postprocess.py th_clickhouse.py th_case_info.py"
# --reinstall: what this installer puts in place and installs again
REINSTALL_OWN="/opt/venv /opt/yarp_venv /usr/local/src/BitsParser
  /usr/local/bin/th_postprocess.py /usr/local/bin/th_clickhouse.py /usr/local/bin/th_case_info.py
  /usr/local/src/omerbenamram /usr/local/src/Hayabusa /usr/local/src/MemProcFS /usr/local/bin/theramin
  /usr/local/bin/hayabusa /usr/local/bin/evtx_dump /usr/local/bin/secretsdump.py /usr/local/bin/fd /opt/chrome-headless-shell
  /usr/local/src/EverReady-Disk-Mount /usr/local/bin/ermount /usr/local/bin/er2 /usr/local/bin/mtt /opt/uac /opt/uac-$UAC_VERSION
  /etc/systemd/system/theramin-cases.service"
# Left by older installs of the dfir-scripts tool set and not installed any more (the Perl copies in
# /usr/local/bin are found by their names in the keydet89, RegRipper and dfir-scripts clones)
REINSTALL_LEFTOVER_SRC="BMC-Tools DidierStevensSuite EventTranscriptParser Ntdissector Silv3rhorn dfir-scripts kacos2000
  keydet89 regripper srum-dump RegistryFlush dfir_ntfs prefetchcarve usncarve WMI_Forensics KStrike sidr
  Python-Registry analyzeMFT installers WinEventLogs volatility3"
REINSTALL_LEFTOVER_BIN="densityscout nthasher winmem_decompress.py winmem_decompress lf rip.pl mft_dump sidr"

function reinstall_targets(){
  local p n hit
  for p in $REINSTALL_OWN; do [ -e "$p" ] || [ -L "$p" ] && echo "own $p"; done
  for n in $REINSTALL_LEFTOVER_SRC; do [ -e "/usr/local/src/$n" ] && echo "old /usr/local/src/$n"; done
  [ -d /opt/zimmermantools ] && echo "old /opt/zimmermantools"
  for p in /usr/local/bin/*; do
    [ -e "$p" ] || [ -L "$p" ] || continue
    n=$(basename "$p")
    case " $REINSTALL_OWN " in *" $p "*) continue ;; esac
    hit=""
    case " $REINSTALL_LEFTOVER_BIN " in *" $n "*) hit=1 ;; esac
    [ -z "$hit" ] && [ "${n##*.}" = pl ] && find /usr/local/src/keydet89 /usr/local/src/regripper /usr/local/src/dfir-scripts \
      -name "$n" -print -quit 2>/dev/null | grep -q . && hit=1
    [ -n "$hit" ] && echo "old $p"
  done
}

# --reinstall, --wipe, --wipe-all: lists what goes and what stays, asks, removes. --reinstall notes the case
# server's state to start it again once installed.
function reinstall_clean(){
  local others targets kind p size total answer
  others=$(pgrep -af 'th_postprocess\.py|(^|/)(ba)?sh [^ ]*theramin( |$)' | grep -v "^$$ ")
  if [ -n "$others" ]; then
    make_red "theramin or post-processing is running; let it finish (or stop it) first:"
    echo "$others" | while read -r pid cmd; do echo "  PID $pid ($(ps -o tty= -p "$pid" 2>/dev/null | xargs)): $cmd"; done
    exit 1
  fi
  targets=$(reinstall_targets)
  echo ""
  make_warn "$remove_option removes:"
  echo "$targets" | while read -r kind p; do
    [ -z "$p" ] && continue
    size=$(du -sh "$p" 2>/dev/null | cut -f1)
    [ "$kind" = old ] && echo "  ${size:-0}	$p   (older install)" || echo "  ${size:-0}	$p"
  done
  [ -d /usr/local/src/MemProcFS/Symbols ] && echo "  (MemProcFS's Symbols folder is kept: /usr/local/src/MemProcFS-Symbols.keep until the next install)"
  [ -n "$wipe_clickhouse" ] && echo "  ClickHouse's theramin database: every case's search rows"
  [ -n "$wipe_state" ] && echo "  everything in /var/lib/theramin-cases: login token, LLM settings and keys, Ask logs, IOC lists"
  [ -n "$wipe_settings" ] && echo "  /etc/theramin.conf (your cases folder, source folder and resource settings)"
  total=$(echo "$targets" | awk '{print $2}' | xargs -r du -sc 2>/dev/null | tail -1 | cut -f1)
  echo "  about $(awk -v k="${total:-0}" 'BEGIN { printf "%.1f", k / 1048576 }') GB in all"
  echo "Kept: every case folder (/cases and elsewhere), the case registry (/var/lib/theramin/cases.tsv), apt packages$(
    [ -z "$wipe_settings" ] && echo ", /etc/theramin.conf")$([ -z "$wipe_state" ] && echo ", /var/lib/theramin-cases")$(
    [ -z "$wipe_clickhouse" ] && echo ", ClickHouse's data")."
  if [ -n "$wipe" ]; then
    echo "Nothing is installed afterwards: run sudo ./install-forensic-tools.sh when you want theramin back."
    read -r -p "Type wipe to go on (anything else stops): " answer
    [ "$answer" = wipe ] || { echo "Nothing removed."; exit 1; }
  else
    echo "The installer then installs everything again."
    read -r -p "Type reinstall to go on (anything else stops): " answer
    [ "$answer" = reinstall ] || { echo "Nothing removed."; exit 1; }
  fi
  if systemctl cat theramin-cases >/dev/null 2>&1; then
    systemctl is-enabled -q theramin-cases 2>/dev/null && reinstall_service_enabled=1
    systemctl is-active -q theramin-cases 2>/dev/null && reinstall_service_active=1
    systemctl disable --now theramin-cases 2>/dev/null
  fi
  if [ -d /usr/local/src/MemProcFS/Symbols ]; then  # put back by main_install, now or at the next install
    rm -rf /usr/local/src/MemProcFS-Symbols.keep && mv /usr/local/src/MemProcFS/Symbols /usr/local/src/MemProcFS-Symbols.keep
  fi
  echo "$targets" | while read -r kind p; do
    [ -n "$p" ] && rm -rf -- "$p" && echo "removed $p"
  done
  systemctl daemon-reload
  if [ -n "$wipe_clickhouse" ]; then
    clickhouse-client -q "DROP DATABASE IF EXISTS theramin SYNC" && echo "dropped ClickHouse's theramin database" ||
      make_red "ClickHouse's theramin database not dropped (is clickhouse-server running?)"
  fi
  [ -n "$wipe_state" ] && [ -d /var/lib/theramin-cases ] && find /var/lib/theramin-cases -mindepth 1 -delete &&
    echo "emptied /var/lib/theramin-cases"
  [ -n "$wipe_settings" ] && rm -f /etc/theramin.conf && echo "removed /etc/theramin.conf"
  return 0
}

# --reinstall: the case server as it was before (enabled at boot, running)
function reinstall_restore_service(){
  [ -n "$reinstall_service_enabled" ] && systemctl enable theramin-cases
  [ -n "$reinstall_service_active" ] && systemctl start theramin-cases && echo "case server started again"
  return 0
}

# At the end of an install: the settings now in /etc/theramin.conf, what they give on this machine, which ones this
# install wrote, the case server, and where it can be reached from
function install_summary(){
  local conf=/etc/theramin.conf root src workers ratio duck state k mark
  read -r root src workers ratio duck < <( . "$conf" >/dev/null 2>&1
    echo "${TH_CASES_ROOT:-/cases} ${TH_SOURCE_ROOT:--} ${TH_WORKERS:--} ${TH_CLICKHOUSE_RAM_RATIO:--} ${TH_DUCKDB_MEMORY:--}" )
  for k in src workers ratio duck; do [ "${!k}" = - ] && printf -v "$k" ''; done
  optimal_settings
  mark(){ case " $settings_written " in *" $1 "*) echo "set by this install" ;; *) echo "kept" ;; esac; }
  echo ""
  make_head "theramin settings ($conf; edit with: sudo theramin, option 5, then e)"
  echo "  This machine: $hw_cpus CPUs, $hw_ram_gb GB of RAM"
  case $install_role in
    processor) echo "  THERAMIN_ROLE=processor   adds evidence and post-processes; the cases are served by a case server machine" ;;
    *) echo "  THERAMIN_ROLE=${saved_role:-all}   everything on this machine (other machines join it: sudo theramin add-processor)" ;;
  esac
  echo "  TH_CASES_ROOT=$root   new cases go here by default; a case folder can be anywhere"
  if ! role_serves; then
    echo "  Case server: not on this machine (role processor)"
  elif systemctl is-active -q theramin-cases 2>/dev/null; then
    echo "  Case server: running ($(systemctl is-enabled theramin-cases 2>/dev/null) at boot): every case; option 5 shows its login link"
  elif [ ! -e /var/lib/theramin/case-server-auto ]; then   # theramin's first_run_case_server
    echo "  Case server: starts the first time you run sudo theramin, and stays on (at boot too) until option 5, then 2"
  else
    echo "  Case server: stopped. Start it when you want the pages: sudo theramin, option 5, then 1 (it then starts at boot)"
  fi
  echo "  TH_SOURCE_ROOT=${src}   ${src:-(not set: option 2 starts at /mnt/image_mount/)}"
  xdir=$( . "$conf" >/dev/null 2>&1; echo "${TH_EXTRACT_DIR:-}" )
  echo "  TH_EXTRACT_DIR=${xdir}   ${xdir:+zipped images are unpacked here}${xdir:-(not set: zipped images are unpacked in /var/tmp/theramin, the cases folder when one does not fit)}"
  echo "  TH_WORKERS=${workers}   ($(mark TH_WORKERS)) $( [ -n "$workers" ] && echo "normalize runs $workers process(es) at a time" ||
    echo "empty: one per CPU, at most 4")"
  [ -n "$workers" ] && [ "$workers" != "$opt_workers" ] && echo "      for this machine: $opt_workers"
  echo "  TH_CLICKHOUSE_RAM_RATIO=${ratio}   ($(mark TH_CLICKHOUSE_RAM_RATIO))${ratio:+ }${ratio:-empty: 0.5,} ClickHouse up to $(awk -v r="$hw_ram_gb" -v x="${ratio:-0.5}" 'BEGIN { printf "%.1f", r * x }') GB"
  [ -n "$ratio" ] && [ "$ratio" != "$opt_ratio" ] && echo "      for this machine: $opt_ratio"
  if [ -n "$duck" ]; then
    echo "  TH_DUCKDB_MEMORY=${duck}   ($(mark TH_DUCKDB_MEMORY)) DuckDB's memory limit$( [[ "$duck" == *% ]] &&
      awk -v r="$hw_ram_gb" -v p="${duck%\%}" 'BEGIN { printf ": %.1f GB", r * p / 100 }')"
    [ "$duck" != "$opt_duck" ] && echo "      for this machine: $opt_duck"
  else
    echo "  TH_DUCKDB_MEMORY=   (kept) empty: what ClickHouse leaves, less 10%"
  fi
  [ -n "$workers" ] && echo "  TH_WORKERS is a count: after giving the VM more or fewer CPUs, run sudo theramin configure (menu c)."
  clickhouse_summary
  shared_settings
  if [ -n "$shared_state" ]; then
    echo "  THERAMIN_SHARED_STATE=$shared_state   each case's IOC list, reports, Ask logs and the saved keyword lists, for every machine"
  else
    echo "  THERAMIN_SHARED_STATE=   this machine's own state (/var/lib/theramin-cases); --shared-state DIR shares it with other machines"
  fi
  role_serves && network_guidance
  echo ""
}

# The summary's ClickHouse lines: where it is, who may use it, and whether it answers
function clickhouse_summary(){
  local ip out
  clickhouse_settings
  echo ""
  if [ -n "$ch_url" ] && ! clickhouse_url_local "$ch_url"; then
    echo "  THERAMIN_CLICKHOUSE_URL=$ch_url   another machine's ClickHouse (user theramin, password in $CLICKHOUSE_SECRET)"
    if out=$(timeout 20 /opt/venv/bin/th_clickhouse.py check 2>&1); then echo "      it answers: $out"
    else make_red "      it doesn't answer: $out"
         echo "      on the ClickHouse machine: install-forensic-tools.sh --clickhouse-clients <this machine's address>; the password; the firewall"
    fi
  elif [ -n "$ch_clients" ]; then
    ip=$(hostname -I 2>/dev/null | awk '{print $1}')
    echo "  THERAMIN_CLICKHOUSE_CLIENTS=$ch_clients   these machines may use this ClickHouse (port 8123)"
    echo "      to add a processor: sudo theramin add-processor (here), which prints the line to run on it"
    command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q '^Status: active' || \
      echo "      ufw is off: ClickHouse's own address list and the password are what keep other machines out"
  else
    echo "  ClickHouse: this machine only (--clickhouse-clients LIST lets processors elsewhere use it)"
  fi
}

# is_wsl: running in WSL 2
function is_wsl(){ grep -qi microsoft "${WSL_PROC_VERSION:-/proc/version}" 2>/dev/null; }

# wsl_mirrored: networkingMode=mirrored in %UserProfile%\.wslconfig (WSL 2, Windows 11 22H2 / build 22621 or later).
# The profile comes from Windows (cmd.exe through WSL interop); the file is created, or only its [wsl2]
# networkingMode line added/changed (other settings and the line endings kept; the old file copied to
# .wslconfig.theramin.bak). WSL_CMD and WSLCONFIG override the cmd.exe and the file (tests).
function wsl_mirrored(){
  local cmd=${WSL_CMD:-/mnt/c/Windows/System32/cmd.exe} winprof file build crlf=""
  is_wsl || { make_red "--wsl-mirrored: not WSL; nothing changed"; return 1; }
  if [ "$(wslinfo --networking-mode 2>/dev/null)" = mirrored ]; then
    echo "WSL networking is already mirrored"; return 0
  fi
  file=$WSLCONFIG
  if [ -z "$file" ]; then
    [ -x "$cmd" ] || { make_red "--wsl-mirrored: $cmd not found (Windows interop off?). Add the lines by hand: see docs/REFERENCE.md, Windows (WSL 2)"; return 1; }
    winprof=$(cd /mnt/c 2>/dev/null; "$cmd" /c 'echo %USERPROFILE%' 2>/dev/null | tr -d '\r')
    file=$(wslpath -u "$winprof" 2>/dev/null)/.wslconfig
    [ -n "$winprof" ] && [ -d "$(dirname "$file")" ] || { make_red "--wsl-mirrored: Windows' user profile not found ($winprof)"; return 1; }
    build=$(cd /mnt/c 2>/dev/null; "$cmd" /c ver 2>/dev/null | tr -d '\r' | sed -n 's/.*Version [0-9]*\.[0-9]*\.\([0-9]*\).*/\1/p')
    if [ -n "$build" ] && [ "$build" -lt 22621 ]; then
      make_red "--wsl-mirrored: Windows build $build; mirrored networking needs Windows 11 22H2 (22621) or later. Nothing changed."
      return 1
    fi
  fi
  if [ ! -s "$file" ]; then
    printf '[wsl2]\r\nnetworkingMode=mirrored\r\n' > "$file" || { make_red "--wsl-mirrored: can't write $file"; return 1; }
  elif tr -d '\r' < "$file" | awk '{ t = $0; gsub(/[ \t]/, "", t); t = tolower(t) }
        t ~ /^\[/ { in2 = (t == "[wsl2]") } in2 && t == "networkingmode=mirrored" { f = 1 } END { exit !f }'; then
    echo "networkingMode=mirrored is already in $file"
  else
    grep -q $'\r$' "$file" && crlf=1
    # the first copy is the user's own file: never replaced by a later run's
    [ -e "$file.theramin.bak" ] || cp -p "$file" "$file.theramin.bak" || { make_red "--wsl-mirrored: can't copy $file"; return 1; }
    awk -v crlf="$crlf" '
      function out(l) { printf "%s%s\n", l, (crlf ? "\r" : "") }
      { line = $0; sub(/\r$/, "", line); t = line; gsub(/^[ \t]+|[ \t]+$/, "", t) }
      t ~ /^\[/ { if (in2 && !done) { out("networkingMode=mirrored"); done = 1 }
                  in2 = (tolower(t) == "[wsl2]"); seen2 = seen2 || in2 }
      in2 && tolower(t) ~ /^networkingmode[ \t]*=/ { if (!done) out("networkingMode=mirrored"); done = 1; next }
      { print }
      END { if (!done) { if (!seen2) out("[wsl2]"); out("networkingMode=mirrored") } }
    ' "$file" > "$file.new" && mv "$file.new" "$file" || { make_red "--wsl-mirrored: can't write $file"; return 1; }
    echo "  (the old file: $file.theramin.bak)"
  fi
  echo "Set networkingMode=mirrored in $file"
  echo "  It takes effect after WSL restarts: close this window, run  wsl --shutdown  in Windows (PowerShell), open"
  echo "  Ubuntu again. The case server is then at http://localhost:<port>/ and at Windows' own address."
  echo "  Other machines need the port allowed (PowerShell as Administrator):"
  echo "    New-NetFirewallHyperVRule -Name theramin-cases -DisplayName \"theramin case server\" -Direction Inbound \\"
  echo "      -VMCreatorId '{40E0AC32-46A5-438A-A0B2-2B479E8F2E90}' -Protocol TCP -LocalPorts <port>"
}

# After installing: where the case servers can be reached from (TH_CASES_BIND), and how to keep them on this machine
function network_guidance(){
  local bind port
  read -r bind port < <( [ -f /etc/theramin.conf ] && . /etc/theramin.conf >/dev/null 2>&1
    echo "${TH_CASES_BIND:-0.0.0.0} ${TH_CASES_PORT:-8780}" )
  echo ""
  echo "  TH_CASES_BIND=$bind   (the address the case server listens on, port $port)"
  if is_wsl && [ "$(wslinfo --networking-mode 2>/dev/null)" != mirrored ]; then
    echo "      WSL with NAT networking: Windows' browser opens it at the WSL address ($(hostname -I 2>/dev/null | awk '{print $1}'),"
    echo "      which changes when WSL restarts); other machines can't reach it. A fixed address and localhost:"
    echo "        sudo ./install-forensic-tools.sh --wsl-mirrored   (Windows 11 22H2 or later)"
  fi
  case $bind in
    127.0.0.1|::1|localhost)
      echo "      now: this machine only. From another machine, an SSH tunnel:"
      echo "        ssh -L ${port%% *}:127.0.0.1:${port%% *} <user>@<this machine>   then open the login link in that machine's browser" ;;
    *)
      echo "      now: every interface. Any machine that can reach this one opens a case with its login link; the link is"
      echo "      the only protection (no password), so anyone who has it reads every case served."
      echo "      suggested: TH_CASES_BIND=127.0.0.1 unless other machines need the pages: this machine only, and from"
      echo "      elsewhere through an SSH tunnel (ssh -L ${port%% *}:127.0.0.1:${port%% *} <user>@<this machine>)."
      echo "      Edit with: sudo theramin, option 5, then e (the case server restarts with it when running)" ;;
  esac
}

# chrome-headless-shell: the case server prints the client report to PDF with it (case_report/report_export.py).
# The current Stable build from Chrome for Testing, in /opt/chrome-headless-shell; its libraries from apt (a name with
# t64 on Ubuntu 24.04+, without on 22.04: whichever the release has); ldd says what is still missing; a test print.
CHROME_DIR=/opt/chrome-headless-shell
CHROME_LIBS="libnss3 libnspr4 libasound2t64|libasound2 libatk1.0-0t64|libatk1.0-0 libatk-bridge2.0-0t64|libatk-bridge2.0-0
  libcups2t64|libcups2 libdrm2 libgbm1 libxkbcommon0 libxcomposite1 libxdamage1 libxfixes3 libxrandr2 libpango-1.0-0
  libcairo2 libdbus-1-3 libglib2.0-0t64|libglib2.0-0 libx11-6 libxcb1 libxext6 fonts-liberation"
function install_chrome_headless(){
  local json ver url have pkgs="" alt p tmp missing
  json=$(curl -fsS https://googlechromelabs.github.io/chrome-for-testing/last-known-good-versions-with-downloads.json)
  ver=$(echo "$json" | jq -r '.channels.Stable.version // empty')
  url=$(echo "$json" | jq -r '.channels.Stable.downloads["chrome-headless-shell"][]? | select(.platform == "linux64") | .url')
  have=$(cat "$CHROME_DIR/VERSION" 2>/dev/null)
  if [ -z "$url" ]; then
    make_warn "chrome-headless-shell: no download information (offline?); keeping ${have:-nothing installed}. Without it the case server can't make PDFs (Print in the browser still can)"
  elif [ "$have" != "$ver" ]; then
    tmp=$(mktemp -d)
    if wget -qO "$tmp/chs.zip" "$url" && unzip -qo "$tmp/chs.zip" -d "$tmp"; then
      rm -rf "$CHROME_DIR" && mv "$tmp/chrome-headless-shell-linux64" "$CHROME_DIR" && echo "$ver" > "$CHROME_DIR/VERSION" &&
        chmod -R a+rX "$CHROME_DIR" && echo "chrome-headless-shell $ver installed in $CHROME_DIR"
    else
      make_red "chrome-headless-shell $ver not downloaded from $url"
    fi
    rm -rf "$tmp"
  else
    echo "chrome-headless-shell $have is current"
  fi
  [ -x "$CHROME_DIR/chrome-headless-shell" ] || return 0
  for alt in $CHROME_LIBS; do
    for p in ${alt//|/ }; do
      apt-cache show "$p" >/dev/null 2>&1 && { pkgs="$pkgs $p"; break; }
    done
  done
  apt-get install -y $pkgs >/dev/null || make_red "chrome-headless-shell: some of its libraries didn't install:$pkgs"
  missing=$(ldd "$CHROME_DIR/chrome-headless-shell" 2>/dev/null | awk '/not found/ {print $1}' | tr '\n' ' ')
  [ -n "$missing" ] && make_red "chrome-headless-shell still lacks: $missing(the case server's PDFs won't work)"
  tmp=$(mktemp -d)
  echo '<p>theramin</p>' > "$tmp/t.html"
  if timeout 60 "$CHROME_DIR/chrome-headless-shell" --no-sandbox --disable-gpu --no-pdf-header-footer --user-data-dir="$tmp/p" \
       --print-to-pdf="$tmp/t.pdf" "file://$tmp/t.html" >/dev/null 2>&1 && [ -s "$tmp/t.pdf" ]; then
    echo "chrome-headless-shell prints PDFs"
  else
    make_red "chrome-headless-shell didn't print a test PDF: the case server's Download PDF won't work"
  fi
  rm -rf "$tmp"
}

# theramin-core's build backend (pyproject.toml's [build-system] requires; a test checks they match). The full install
# puts it in /opt/venv so --code-only can build without pip fetching it: offline.
TH_BUILD_REQUIRES="setuptools>=77"

# theramin-core (this checkout's pyproject.toml, code in src/) into /opt/venv, with ARGS added to the one pip run (the
# processing tools' packages and the build backend, or --code-only's offline flags). Built from a copy: pip builds in
# the source folder, leaving root-owned build/ and egg-info in the checkout. -c: the exact versions it is verified on
# (constraints.txt).
function install_theramin_core(){
  local th_src
  th_src=$(mktemp -d)
  tar -C "$THERAMIN_DIR" --exclude=.git --exclude='.venv*' --exclude=__pycache__ --exclude=build --exclude='*.egg-info' -cf - . | tar -C "$th_src" -xf - || pause
  pip3 install -c "$th_src/constraints.txt" "$th_src[llm]" "$@" || pause
  rm -rf "$th_src"
  #stray copies outside the package: a queries folder here would override the package's saved queries
  rm -f /opt/venv/bin/th_case_ask.py && rm -rf /opt/venv/share/theramin
}

# The two yarp scripts (external/) into /opt/yarp_venv/bin, run on its python
function install_yarp_scripts(){
  local yarp_script
  for yarp_script in yarp_hive_flush.py:th_yarp_hive_flush.py yarp_registry_deleted.py:th_registry_deleted_parser.py; do
    cp "$THERAMIN_DIR/external/${yarp_script%%:*}" "/opt/yarp_venv/bin/${yarp_script#*:}" && \
      sed -i '1s|^#!/usr/bin/env python3$|#!/opt/yarp_venv/bin/python3|' "/opt/yarp_venv/bin/${yarp_script#*:}" && \
      chmod 755 "/opt/yarp_venv/bin/${yarp_script#*:}" || make_red "${yarp_script%%:*} not found"
  done
}

# /usr/local/bin/theramin from this checkout, stamped with its commit
function install_theramin_script(){
  local th_ver th_stamped
  # theramin itself comes from this repo, not the upstream dfir-scripts
  # clone, whose copy calls none of the th_ parsers installed above.
  # Stamped with the commit it came from (theramin --version): "<commit date> <short hash>", "+ changes" when the
  # checkout's theramin differs from it. safe.directory: the checkout is the user's, the installer runs as root.
  th_ver=$(git -c safe.directory="$THERAMIN_DIR" -C "$THERAMIN_DIR" log -1 --date=format-local:%Y-%m-%d --format='%cd %h' 2>/dev/null)
  [ -n "$th_ver" ] && ! git -c safe.directory="$THERAMIN_DIR" -C "$THERAMIN_DIR" diff --quiet HEAD -- theramin 2>/dev/null && \
    th_ver="$th_ver + changes"
  # A new temp file, not a fixed /tmp name: with fs.protected_regular=2 (Ubuntu's default) root can't write to a
  # file another user left in /tmp under that name (a test run did, 2026-11-15).
  th_stamped=$(mktemp) && \
    sed -e "s|^theramin_version=\"\"|theramin_version=\"${th_ver:-installed $(date -u +%Y-%m-%d), not from git}\"|" \
        -e "s|^theramin_checkout=\"\"|theramin_checkout=\"$(printf '%s' "$THERAMIN_DIR" | sed 's/[|&\\]/\\&/g')\"|" \
      "$THERAMIN_DIR/theramin" > "$th_stamped" && \
    install -m 755 "$th_stamped" /usr/local/bin/theramin || pause
  rm -f "$th_stamped"
  # The th_ commands the guide runs with sudo, where /opt/venv/bin isn't on sudo's path (secure_path)
  local c
  for c in $TH_SUDO_COMMANDS; do
    [ -x "/opt/venv/bin/$c" ] && ln -sf "/opt/venv/bin/$c" "/usr/local/bin/$c"
  done
  return 0
}

# --code-only: what changes when only theramin's own code changed -- theramin-core (without its dependencies), the
# yarp scripts, /usr/local/bin/theramin -- then the case server restarted. No apt, ClickHouse, tools or settings, and
# no network: pip builds with /opt/venv's own setuptools (--no-build-isolation) and looks at no index (--no-index).
function code_only_install(){
  if [ ! -x /opt/venv/bin/python3 ] || [ ! -f /usr/local/bin/theramin ]; then
    make_red "--code-only updates an installed theramin, and none is here: run sudo ./install-forensic-tools.sh"
    return 1
  fi
  if ! /opt/venv/bin/python3 -c "import sys, setuptools; sys.exit(int(setuptools.__version__.split('.')[0]) < ${TH_BUILD_REQUIRES#setuptools>=})" 2>/dev/null; then
    make_red "--code-only builds theramin-core offline with /opt/venv's setuptools ($TH_BUILD_REQUIRES), which an install
before 2026-11-22 didn't put there: run sudo ./install-forensic-tools.sh once (it does), then --code-only works offline."
    return 1
  fi
  VIRTUAL_ENV=/opt/venv
  PATH="$VIRTUAL_ENV/bin:$PATH"
  make_head "theramin-core (its dependencies as they are; offline)"
  install_theramin_core --no-deps --no-build-isolation --no-index
  # a dependency the checkout added or moved: --no-deps didn't install it
  local missing
  missing=$(/opt/venv/bin/pip check 2>/dev/null | grep -i '^theramin-core ')
  [ -n "$missing" ] && make_red "theramin-core's dependencies changed since the last full install:
$missing
Run sudo ./install-forensic-tools.sh (without --code-only)."
  if [ -x /opt/yarp_venv/bin/python3 ]; then make_head "yarp scripts"; install_yarp_scripts
  else make_warn "/opt/yarp_venv isn't installed: its scripts not updated (a full install makes it)"; fi
  make_head "/usr/local/bin/theramin"
  install_theramin_script
  if role_serves && systemctl is-active -q theramin-cases; then
    systemctl restart theramin-cases && echo "theramin-cases restarted"
  fi
  echo "Installed: $(sed -n 's/^theramin_version="\(.*\)"$/\1/p' /usr/local/bin/theramin)"
  [ -z "$missing" ]
}

function main_install(){
  check_resources
  apt remove libewf2 -y
  apt-get install -y file python3-venv git curl fdisk wget \
    software-properties-common libffi-dev libssl-dev ca-certificates || pause

  ############### Forensic Tools Download, Install and Confiuration ##########################
  #Make Disk Mount and Cases Directories
  mkdir -p /mnt/{raw,image_mount,vss,shadow,bde,smb,usb,zip}
  mkdir -p /cases

# setup python virtual environment
  VIRTUAL_ENV=/opt/venv
  python3 -m venv $VIRTUAL_ENV
  PATH="$VIRTUAL_ENV/bin:$PATH"
  source activate || pause
  


  #pip installs, in one resolver run. theramin-core (this repo's pyproject.toml,
  # code in src/) brings the parsers and post-processing as th_*.py commands in
  # /opt/venv/bin, on /opt/venv's python3 (so they run under sudo too), with the
  # versions they're tested on (mft <0.8, libesedb-python 20260704, duckdb <2, ...);
  # [llm] adds anthropic for th_case_query.py --llm anthropic.
  # pefile, bits_parser for BitsParser.py, impacket for secretsdump.py, sqlalchemy.
  install_theramin_core "$TH_BUILD_REQUIRES" "pefile>=2019.4.18" bits_parser sqlalchemy impacket
  ln -sf /opt/venv/bin/secretsdump.py /usr/local/bin/secretsdump.py

  install_settings   # before ClickHouse: its share of RAM comes from /etc/theramin.conf
  install_clickhouse
  install_processing_tools

  install_theramin_script
  if role_serves; then
    install_chrome_headless
    install_case_server
  else
    shared_settings
    [ -n "$shared_state" ] && { mkdir -p "$shared_state/state" "$shared_state/keywords" 2>/dev/null ||
      make_red "Can't make $shared_state (is the share mounted?)"; }
  fi

  #fd, the name fd-find's binary is used by
  ln -sf "$(which fdfind)" /usr/local/bin/fd

  deactivate
}

# --join DIR --code CODE (a processor of the main machine): the main machine's ClickHouse address and the theramin
# user's password from its join file in the shared cases folder (src/theramin_core/core/cluster_join.py, run with the
# system's python3: nothing of theramin is installed yet), checked against that ClickHouse before anything is
# installed; then this install is --role processor --clickhouse-url URL --shared-state local, the password given as
# THERAMIN_CLICKHOUSE_PASSWORD (never on a command line or the screen).
function join_main(){
  local out lines here
  [ -d "$join_dir" ] || { make_red "--join $join_dir: no such folder here (mount the cases share first)"; return 1; }
  join_resources=${join_resources:-$(dirname "$join_dir")/theramin-resources}; join_resources=${join_resources//\/\//\/}
  command -v python3 >/dev/null || { make_red "--join needs python3 (apt-get install python3)"; return 1; }
  echo "Reading join code $join_code in $join_resources and checking the main machine's ClickHouse ..."
  out=$(printf '%s\n' "$join_code" | python3 -I "$THERAMIN_DIR/src/theramin_core/core/cluster_join.py" read --check \
        --resources "$join_resources") || return 1
  mapfile -t lines <<< "$out"
  [[ "${lines[0]}" =~ ^https?://[^/[:space:]]+/?$ ]] && [ -n "${lines[1]}" ] || { make_red "The join file's values aren't readable"; return 1; }
  ch_url_option=${lines[0]}
  export THERAMIN_CLICKHOUSE_PASSWORD=${lines[1]}
  join_version=${lines[2]}
  role_option=processor
  shared_option=${shared_option:-local}
  make_green "Joining the main machine: ClickHouse $ch_url_option answers (the main machine runs theramin ${join_version:-?})"
  here=$(git -c safe.directory="$THERAMIN_DIR" -C "$THERAMIN_DIR" log -1 --date=format-local:%Y-%m-%d --format='%cd %h' 2>/dev/null)
  if [ -n "$join_version" ] && [ -n "$here" ] && [ "${join_version%% + *}" != "$here" ]; then
    make_warn "This checkout is $here, the main machine's theramin $join_version: the same commit on both is best (git pull, then the same here); go on anyway in 10 s, Ctrl+C stops"
    sleep 10
  fi
  return 0
}
# The first install on a machine, at a terminal, with no --role, --join or other install option (the user,
# 2026-12-05): main server (or standalone), or a processor of a main server. A processor answers the share's path
# (mounted first) and the join code, and the install goes on as --join DIR --code CODE. Later installs keep the
# saved role without asking. THERAMIN_TEST_TTY=1: the tests' terminal.
function ask_role(){
  local answer tries
  [ -z "$role_option$join_dir$remove_option$code_only$ch_url_option$ch_clients_option" ] || return 0
  [ -x "${THERAMIN_TEST_INSTALLED:-/usr/local/bin/theramin}" ] && return 0
  grep -qs '^THERAMIN_ROLE=' /etc/theramin.conf && return 0
  { [ -t 0 ] && [ -t 1 ]; } || [ -n "$THERAMIN_TEST_TTY" ] || return 0
  echo ""
  make_head "What is this machine?"
  echo "  1  Main server (or standalone): processes evidence, runs search (ClickHouse) and the case server with its"
  echo "     logins. The first machine is always this."
  echo "  2  Processor for a main server: processes evidence into the main server's cases folder (a share) and its"
  echo "     search; no case server of its own. Its menu has the processing options only."
  read -r -p "Choose 1 or 2 (Enter: 1): " answer
  case ${answer:-1} in
    1) return 0 ;;
    2) ;;
    *) make_red "1 or 2"; exit 2 ;;
  esac
  echo ""
  echo "Before going on:"
  echo "  - on the main server: sudo theramin add-processor (or its menu: 5, then p). It prints a join code, good for an hour."
  echo "  - on this machine: the main server's cases folder mounted (a share; any path)."
  for tries in 1 2 3; do
    read -r -e -p "This machine's path to the main server's cases folder: " join_dir
    join_dir=${join_dir%/}
    if [[ "$join_dir" != /?* ]]; then make_red "A full path, e.g. /mnt/cases"
    elif [ ! -d "$join_dir" ]; then make_red "$join_dir isn't there: mount the share first (then run the installer again, or type the path)"
    elif [ ! -d "$(dirname "$join_dir")/theramin-resources/join" ]; then make_red "No join file in $(dirname "$join_dir")/theramin-resources (beside $join_dir): run sudo theramin add-processor on the main server first, mount the share above the cases folder, or use the line it printed (--resources)"
    else break; fi
    join_dir=""
  done
  [ -n "$join_dir" ] || exit 2
  read -r -p "Join code (from sudo theramin add-processor): " join_code
  join_code=$(echo "$join_code" | tr -d ' \t')
  [ -n "$join_code" ] || { make_red "No join code"; exit 2; }
  return 0
}
# After a --join install: the cases folder and a local work folder set (theramin configure), the join file removed
function join_finish(){
  echo ""
  make_head "Joined: cases folder $join_dir, work folder /var/tmp/theramin-work"
  /usr/local/bin/theramin configure --yes --cases-root "$join_dir" --work-dir /var/tmp/theramin-work || \
    make_red "Set them by hand: sudo theramin configure --yes --cases-root $join_dir --work-dir /var/tmp/theramin-work"
  local res_default; res_default=$(dirname "$join_dir")/theramin-resources; res_default=${res_default//\/\//\/}
  if [ "$join_resources" != "$res_default" ]; then
    set_setting /etc/theramin.conf TH_RESOURCES_ROOT "$join_resources" && echo "TH_RESOURCES_ROOT=$join_resources"
  fi
  printf '%s\n' "$join_code" | python3 -I "$THERAMIN_DIR/src/theramin_core/core/cluster_join.py" done --resources "$join_resources" || \
    make_warn "The join file stays in $join_resources/join (it expires on its own)"
  echo "  Check it: sudo theramin doctor"
}
# This machine's theramin recorded in the shared cases folder (theramin machines), so the other machines sharing it
# see a version that differs from theirs (the menu, runs and the doctor warn)
function record_version(){
  # (the record moves what older versions kept in the cases folder to TH_RESOURCES_ROOT first, and says so)
  [ -x /usr/local/bin/theramin ] && /usr/local/bin/theramin machines --record --quiet 2>/dev/null
  # a main server's commit into the cases folder's repository, for its processors (theramin update)
  [ "${install_role:-all}" != processor ] && [ -x /usr/local/bin/theramin ] && /usr/local/bin/theramin publish
  return 0
}
# A processor loads into the main machine's ClickHouse: one without THERAMIN_CLICKHOUSE_URL (given or saved) would
# install a ClickHouse of its own and load there, where no case server searches: refused, with what to run instead
function processor_guard(){
  local url=$ch_url_option
  [ "$install_role" = processor ] || return 0
  [ "$url" = local ] && url=""
  if [ -z "$ch_url_option" ]; then clickhouse_settings; url=$ch_url; fi
  [ -n "$url" ] && ! clickhouse_url_local "$url" && return 0
  make_red "A processor loads into the main machine's ClickHouse, and none is given: this install would make one of its own, which no case server searches."
  echo "  On the main machine (the one that runs the case server): sudo theramin add-processor"
  echo "  It prints the line to run here: sudo ./install-forensic-tools.sh --join <this machine's path to the cases share> --code <code>"
  echo "  (Or by hand: --role processor --clickhouse-url http://MAIN:8123, with the password from the main machine's $CLICKHOUSE_SECRET.)"
  return 1
}

reinstall="" wipe="" wipe_clickhouse="" wipe_state="" wipe_settings="" remove_option="" wsl_mirror="" code_only=""
settings_done="" settings_written="" role_option="" install_role="" saved_role="" ch_clients_option="" ch_url_option=""
ch_url="" ch_clients="" shared_option="" shared_state="" join_dir="" join_code="" join_version="" join_resources=""
args=()
while [ $# -gt 0 ]; do
  case $1 in
    --role) [ $# -ge 2 ] || { make_red "--role needs all or processor"; exit 2; }
            role_option=$2; shift ;;
    --role=*) role_option=${1#--role=} ;;
    --clickhouse-clients) [ $# -ge 2 ] || { make_red "--clickhouse-clients needs addresses or networks"; exit 2; }
            ch_clients_option=$2; shift ;;
    --clickhouse-local) ch_clients_option=- ;;
    --shared-state) [ $# -ge 2 ] || { make_red "--shared-state needs a folder (or local)"; exit 2; }
            shared_option=$2; shift ;;
    --clickhouse-url) [ $# -ge 2 ] || { make_red "--clickhouse-url needs http://HOST:8123 (or local)"; exit 2; }
            ch_url_option=$2; shift ;;
    --join) [ $# -ge 2 ] || { make_red "--join needs this machine's path to the main machine's cases folder"; exit 2; }
            join_dir=$2; shift ;;
    --code) [ $# -ge 2 ] || { make_red "--code needs the join code (sudo theramin add-processor on the main machine)"; exit 2; }
            join_code=$2; shift ;;
    --resources) [ $# -ge 2 ] || { make_red "--resources needs this machine's path to the main machine's resources folder"; exit 2; }
            join_resources=${2%/}; shift ;;
    *) args+=("$1") ;;
  esac
  shift
done
case $role_option in ""|all|processor) ;;
  server) make_red "--role server was removed (2026-12-05): the main machine is role all, other machines join it (--join)"; exit 2 ;;
  *) make_red "--role $role_option: all or processor"; exit 2 ;;
esac
[ -z "$join_resources" ] || [ -n "$join_dir" ] || { make_red "--resources goes with --join (the line \`sudo theramin add-processor\` printed)"; exit 2; }
[ -z "$join_resources" ] || [[ "$join_resources" == /?* ]] || { make_red "--resources $join_resources: a full path"; exit 2; }
if [ -n "$join_dir$join_code" ]; then
  [ -n "$join_dir" ] && [ -n "$join_code" ] || { make_red "--join and --code go together (both are in the line \`sudo theramin add-processor\` printed on the main machine)"; exit 2; }
  [[ "$join_dir" == /?* ]] || { make_red "--join $join_dir: a full path (this machine's path to the main machine's cases folder)"; exit 2; }
  [ -z "$ch_url_option$ch_clients_option" ] || { make_red "--join sets the ClickHouse address itself: not with --clickhouse-url or --clickhouse-clients"; exit 2; }
  [ -z "$role_option" ] || [ "$role_option" = processor ] || { make_red "--join makes this machine a processor: not with --role $role_option"; exit 2; }
fi
if [ -n "$ch_clients_option" ] && [ "$ch_clients_option" != - ] && ! clickhouse_clients_valid "$ch_clients_option"; then
  make_red "--clickhouse-clients $ch_clients_option: addresses or networks (192.168.1.20, 10.0.0.0/24), comma-separated"; exit 2
fi
if [ -n "$ch_url_option" ] && [ "$ch_url_option" != local ] && ! [[ "$ch_url_option" =~ ^https?://[^/[:space:]]+/?$ ]]; then
  make_red "--clickhouse-url $ch_url_option: http://HOST:8123 (or local)"; exit 2
fi
# A URL naming this machine by one of its own addresses or names: ClickHouse would be taken to run elsewhere (no
# --clickhouse-clients setup, a password asked for, this machine made a client of itself)
if [ -n "$ch_url_option" ] && [ "$ch_url_option" != local ]; then
  ch_url_host=$(echo "$ch_url_option" | sed -E 's|^[a-zA-Z]+://||; s|^\[([^]]*)\].*|\1|; s|[:/].*||' | tr 'A-Z' 'a-z')
  for own in $(hostname -I 2>/dev/null) "$(hostname 2>/dev/null)" "$(hostname -f 2>/dev/null)"; do
    if [ -n "$own" ] && [ "${own,,}" = "$ch_url_host" ]; then
      make_red "--clickhouse-url $ch_url_option is this machine ($own): on the machine that runs ClickHouse use --clickhouse-clients (role all); --clickhouse-url is for the other machines"
      exit 2
    fi
  done
fi
if [ -n "$ch_url_option" ] && [ "$ch_url_option" != local ] && [ -n "$ch_clients_option" ] && [ "$ch_clients_option" != - ]; then
  make_red "--clickhouse-clients is for the machine that runs ClickHouse, --clickhouse-url for one that uses another's: not both"; exit 2
fi
for arg in "${args[@]}"; do
  case $arg in
    -h|--help) display_usage ;;
    --reinstall) reinstall=1 ;;
    --wipe) wipe=1 wipe_clickhouse=1 wipe_state=1 ;;
    --wipe-all) wipe=1 wipe_clickhouse=1 wipe_state=1 wipe_settings=1 ;;
    --wsl-mirrored) wsl_mirror=1 ;;
    --code-only) code_only=1 ;;
    *) make_red "Unknown option: $arg"; display_usage 2 ;;
  esac
  case $arg in --reinstall|--wipe|--wipe-all) [ -z "$remove_option" ] || [ "$remove_option" = "$arg" ] ||
    { make_red "One of --reinstall, --wipe, --wipe-all (a wipe installs nothing: run the installer again after it)"; exit 2; }
    remove_option=$arg ;; esac
done
[ -n "$code_only" ] && [ -n "$remove_option$ch_clients_option$ch_url_option$shared_option$wsl_mirror$join_dir" ] && \
  { make_red "--code-only updates theramin's own code only: run the other options without it"; exit 2; }
[ -n "$wsl_mirror" ] && [ -n "$wipe" ] && { make_red "--wsl-mirrored installs; a wipe doesn't: run it without --wipe"; exit 2; }
if [ -n "$shared_option" ] && [ "$shared_option" != local ] && [[ "$shared_option" != /* ]]; then
  make_red "--shared-state $shared_option: a full path (e.g. /mnt/share/theramin-resources/state), or local"; exit 2
fi
[ -n "$role_option$ch_clients_option$ch_url_option$shared_option$join_dir" ] && [ -n "$wipe" ] && \
  { make_red "--role and the --clickhouse options install; a wipe doesn't: run it without --wipe"; exit 2; }
[ $(whoami) != "root" ] && make_red "Requires root: sudo ./install-forensic-tools.sh" && exit 1
echo "cpu check"
arch |grep x86_64 || display_usage 1
# theramin is this script's folder: the bash script, its Python package (pyproject.toml, src/) and external/
THERAMIN_DIR=$(dirname "$(readlink -f "$0")")
if [ ! -f "$THERAMIN_DIR/theramin" ] || [ ! -f "$THERAMIN_DIR/pyproject.toml" ]; then
  make_red "theramin or its pyproject.toml not found in $THERAMIN_DIR: run the installer from a theramin checkout"
  exit 1
fi
make_head "theramin: $THERAMIN_DIR"
ask_role
[ -n "$join_dir" ] && { join_main || exit 1; }
resolve_role
[ -z "$wipe$code_only" ] && { processor_guard || exit 2; }
make_head "Role: $install_role$( [ -z "$role_option" ] && [ -n "$saved_role" ] && echo ' (from /etc/theramin.conf)')"
if [ -n "$wipe" ]; then
  reinstall_clean
  make_head "*****************************************"
  make_head "Wiped. Case folders are where they were; sudo ./install-forensic-tools.sh installs theramin again."
  exit 0
fi
if [ -n "$code_only" ]; then
  if [ -n "$role_option" ] && [ "$role_option" != "$saved_role" ]; then
    make_red "--code-only keeps the role ($saved_role): change it with a full install (--role $role_option without --code-only)"
    exit 2
  fi
  code_only_install || exit 1
  record_version
  make_head "Code updated."
  exit 0
fi
[ -n "$reinstall" ] && reinstall_clean
export DEBIAN_FRONTEND=noninteractive
which apt && apt-get update || pause
which apt && main_install
[ -n "$reinstall" ] && reinstall_restore_service
make_head "*****************************************"
check_resources | summary_colours
install_summary | summary_colours
role_change_note | summary_colours
[ -n "$join_dir" ] && join_finish
record_version
[ -n "$wsl_mirror" ] && { wsl_mirrored; echo ""; }


make_head "Install Complete!"

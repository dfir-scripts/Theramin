#!/usr/bin/env bash
# Compare SMB (cifs) mount options for theramin's two kinds of share work, without touching existing mounts:
# each option set mounts the share again at a temporary folder (its own TCP connection: nosharesock), runs the same
# tests, and unmounts it.
#
#   sudo scripts/smb_mount_bench.sh //SERVER/SHARE CREDENTIALS_FILE BIG_FILE FOLDER SCRATCH [OPTION_SET ...]
#
#   CREDENTIALS_FILE  a root-only file with "username=..." and "password=..." lines (mount.cifs credentials=)
#   BIG_FILE          a large file on the share, path relative to the share (an image segment: 1-4 GB)
#   FOLDER            a folder with thousands of files, relative to the share (a triage collection)
#   SCRATCH           a folder on the share this may write a temporary folder in (removed afterwards)
#   OPTION_SET        name=options (comma-separated mount.cifs options); without any, the sets below
#
# Tests, each after dropping the page cache: read BIG_FILE; walk FOLDER (find + stat of every file) twice, the second
# walk without dropping caches (theramin looks the same paths up again and again); 200 x 64 KiB writes each synced
# (the parsers' and post-processing's small writes); one 1 GiB write synced. A set with "ro" skips the writes.
# Results are this machine's: what the server negotiates carries over to another client, its network and disks don't.
set -u

if [ "$(id -u)" != 0 ]; then echo "Run with sudo (mounting and dropping caches need root)." >&2; exit 1; fi
if [ $# -lt 5 ]; then sed -n '2,17p' "$0" | sed 's/^# \{0,1\}//'; exit 2; fi
share=$1 cred=$2 big=$3 folder=$4 scratch=$5; shift 5
[ -r "$cred" ] || { echo "Credentials file not readable: $cred" >&2; exit 1; }

# credentials= is read by mount.cifs (cifs-utils); without it mount(8) calls the kernel directly, which ignores
# credentials= and logs in as nobody. Then the file's values are passed as options (a comma in the password is
# doubled, which the kernel reads as one comma, as mount.cifs does).
if command -v mount.cifs >/dev/null 2>&1; then
  auth="credentials=$cred"
else
  auth=
  while IFS= read -r line || [ -n "$line" ]; do
    line=${line%$'\r'}; line=${line#"${line%%[![:space:]]*}"}
    key=${line%%=*} val=${line#*=}
    case $key in
      username|user) auth+=",username=$val" ;;
      password|pass) auth+=",password=${val//,/,,}" ;;
      domain|dom|workgroup) auth+=",domain=$val" ;;
    esac
  done < "$cred"
  auth=${auth#,}
  [[ ",$auth" == *",username="* ]] || { echo "No username= line in $cred" >&2; exit 1; }
fi
common="$auth,uid=$(stat -c %u "$cred"),gid=$(stat -c %g "$cred"),iocharset=utf8,nosharesock"
if [ $# -eq 0 ]; then
  set -- \
    "now=vers=3.0,cache=strict,actimeo=1" \
    "3.1.1=vers=3.1.1,cache=strict,actimeo=1" \
    "3.1.1+actimeo60=vers=3.1.1,cache=strict,actimeo=60" \
    "images:ro=ro,vers=3.1.1,cache=ro,actimeo=60" \
    "3.1.1+multichannel=vers=3.1.1,cache=strict,actimeo=10,multichannel,max_channels=4" \
    "cases:singleclient=vers=3.1.1,cache=singleclient,actimeo=10"
fi

mnt=$(mktemp -d /tmp/smb-bench.XXXXXX)
err=$(mktemp /tmp/smb-bench-err.XXXXXX)
cleanup() { mountpoint -q "$mnt" && umount "$mnt"; rmdir "$mnt" 2>/dev/null; rm -f "$err"; }
trap cleanup EXIT

# The connections' (dialect cipher) pairs, one per line: the test mount's is the one added by mounting it.
# The kernel can print flags after the dialect ("Dialect 0x311 nosharesock"): take the word after "Dialect".
conns() { awk '/Dialect 0x/ {for (i = 1; i < NF; i++) if ($i == "Dialect") d = $(i + 1)} /Negotiated cipher/ {c=$0; sub(/.*\(/, "", c); sub(/\).*/, "", c); print d, c; d=""}
               /Encryption:/ && !/cipher/ {print d, "none"; d=""}' /proc/fs/cifs/DebugData 2>/dev/null | sort; }
drop() { sync; echo 3 > /proc/sys/vm/drop_caches; }
secs() { local t0 t1; t0=$(date +%s.%N); "$@" >/dev/null 2>&1; t1=$(date +%s.%N); awk -v a="$t0" -v b="$t1" 'BEGIN{printf "%.1f", b-a}'; }
walk() { find "$mnt/$folder" -type f -printf '%s\n' | wc -l; }
smallwrites() { local d=$mnt/$scratch/.smb-bench-$$; mkdir -p "$d" && for i in $(seq 200); do dd if=/dev/zero of="$d/f$i" bs=64k count=1 conv=fsync status=none; done; rm -rf "$d"; }
bigwrite() { local f=$mnt/$scratch/.smb-bench-$$.big; dd if=/dev/zero of="$f" bs=4M count=256 conv=fsync status=none; rm -f "$f"; }

size=0
printf "%-22s %-10s %-9s %7s %7s %7s %8s %8s\n" "set" "dialect" "cipher" "read" "walk" "again" "200 syncs" "1 GiB w"
for set in "$@"; do
  name=${set%%=*} opts=${set#*=}
  before=$(conns)
  if ! mount -t cifs "$share" "$mnt" -o "$opts,$common" 2>"$err"; then
    # mount(8)'s message is generic; the kernel logs the reason (CIFS: VFS: ...).
    printf "%-22s mount failed: %s| %s\n" "$name" "$(tr '\n' ' ' < "$err")" \
      "$(dmesg 2>/dev/null | grep -i 'cifs' | tail -2 | sed 's/^\[[^]]*\] *//' | tr '\n' ' ')"; continue
  fi
  if [ "$size" = 0 ]; then
    missing=
    [ -f "$mnt/$big" ] || missing+=" BIG_FILE=$big"
    [ -d "$mnt/$folder" ] || missing+=" FOLDER=$folder"
    [ -d "$mnt/$scratch" ] || missing+=" SCRATCH=$scratch"
    if [ -n "$missing" ]; then
      echo "Not found on the share (paths are relative to $share):$missing" >&2; umount "$mnt"; exit 1
    fi
    size=$(stat -c %s "$mnt/$big")
  fi
  info=$(comm -13 <(echo "$before") <(conns) | head -1)
  info=${info/0x300/3.0}; info=${info/0x302/3.0.2}; info=${info/0x311/3.1.1}; info=${info/0x210/2.1}
  dialect=${info%% *} cipher=${info#* }; [ -n "$info" ] || { dialect="?" cipher="?"; }
  drop; r=$(secs cat "$mnt/$big")
  drop; w1=$(secs walk); w2=$(secs walk)
  if [[ ",$opts," == *",ro,"* ]]; then s="-" b="-"
  else drop; s="$(secs smallwrites)s"; b="$(secs bigwrite)s"; fi
  mbps=$(awk -v s="$size" -v t="$r" 'BEGIN{ if (t > 0) printf "%.0f MB/s", s/t/1e6 }')
  printf "%-22s %-10s %-9s %7s %7s %7s %8s %8s   (read %s)\n" "$name" "$dialect" "$cipher" "${r}s" "${w1}s" "${w2}s" \
    "$s" "$b" "$mbps"
  umount "$mnt"
done
echo
echo "read: $(numfmt --to=iec "$size") file; walk/again: $(basename "$folder") twice; times in seconds (lower is better)."

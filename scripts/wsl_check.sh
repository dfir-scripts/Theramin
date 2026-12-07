#!/bin/bash
# wsl_check.sh: does this WSL (or any Linux) system have what theramin needs?
#
#   sudo ./scripts/wsl_check.sh
#
# Run it inside the WSL distribution, before or after install-forensic-tools.sh. It checks, and changes nothing
# that outlives the run:
#   - WSL 2 (not WSL 1), the distribution, systemd as PID 1 (ClickHouse and the case server are systemd units)
#   - FUSE (ewfmount, affuse, fuse-zip, bdemount, MemProcFS)
#   - loop devices with partition scanning, and an NTFS volume mounted the way theramin mounts one
#     (ntfs-3g show_sys_files: $MFT readable), on a small disk image it makes in a temporary folder
#   - nbd (qemu-nbd: VHD, VHDX, VMDK, VDI, qcow2), with the same disk as a VHDX when qemu-img is installed
#   - ewfmount on the repository's small E01 test file, when both are there
#   - where cases and image sources are (a Windows drive through /mnt/c is slow and has no Linux permissions)
#   - memory, CPUs and the network mode (who can reach the case server)
# Exit 0: nothing failed (warnings may remain); 1: something theramin needs is missing.
# Tools the installer adds (ntfs-3g, qemu-utils, libewf-tools) are skipped with a note when not installed yet:
# run the check again after the installer.

here=$(cd "$(dirname "$0")" && pwd)
pass=0 warn=0 fail=0 skip=0
work="" loopdev="" nbddev="" mnt="" ewfdir=""

ok()   { printf '  \e[32mPASS\e[0m %s\n' "$*"; pass=$((pass + 1)); }
warn() { printf '  \e[33mWARN\e[0m %s\n' "$*"; warn=$((warn + 1)); }
bad()  { printf '  \e[31mFAIL\e[0m %s\n' "$*"; fail=$((fail + 1)); }
skip() { printf '  SKIP %s\n' "$*"; skip=$((skip + 1)); }
hint() { printf '       %s\n' "$@"; }
head_() { printf '\n\e[1m%s\e[0m\n' "$*"; }

cleanup() {
  cd /
  [ -n "$mnt" ] && mountpoint -q "$mnt" && { umount "$mnt" 2>/dev/null || umount -l "$mnt"; }
  [ -n "$ewfdir" ] && mountpoint -q "$ewfdir" && { fusermount -u "$ewfdir" 2>/dev/null || umount -l "$ewfdir"; }
  [ -n "$loopdev" ] && losetup -d "$loopdev" 2>/dev/null
  [ -n "$nbddev" ] && qemu-nbd -d "$nbddev" >/dev/null 2>&1
  [ -n "$work" ] && rm -rf "$work"
}
trap cleanup EXIT

case $1 in
  -h|--help) sed -n '2,19p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
  "") ;;
  *) echo "Unknown option: $1 (--help)" >&2; exit 2 ;;
esac

# settings theramin reads (only the two folders matter here)
conf=${THERAMIN_CONF:-/etc/theramin.conf}
cases_root=/cases source_root=""
if [ -r "$conf" ]; then
  v=$(. "$conf" 2>/dev/null; echo "$TH_CASES_ROOT"); [ -n "$v" ] && cases_root=$v
  source_root=$(. "$conf" 2>/dev/null; echo "$TH_SOURCE_ROOT")
fi

######## WSL and the distribution
head_ "WSL"
kver=$(uname -r)
if grep -qi microsoft /proc/version 2>/dev/null || [ -n "$WSL_DISTRO_NAME" ]; then
  if [ -d /sys/block ] && [ -e /proc/sys/kernel/osrelease ] && ! grep -q 'Microsoft' /proc/sys/kernel/osrelease; then
    ok "WSL 2 (kernel $kver${WSL_DISTRO_NAME:+, distribution $WSL_DISTRO_NAME})"
  else
    bad "WSL 1 (kernel $kver): no real Linux kernel, so no loop, nbd or FUSE"
    hint "In Windows: wsl --set-version ${WSL_DISTRO_NAME:-<distribution>} 2"
  fi
  wsl=1
else
  ok "not WSL (kernel $kver): the checks below apply to any Linux"
  wsl=""
fi
if [ -r /etc/os-release ]; then
  . /etc/os-release
  if [ "$ID" = ubuntu ]; then
    case $VERSION_ID in
      2[2-9].*) ok "Ubuntu $VERSION_ID" ;;
      *) warn "Ubuntu $VERSION_ID: the installer is tested on 22.04/24.04 (GIFT's ewfmount/bdemount need a supported release)" ;;
    esac
  else
    warn "$PRETTY_NAME: the installer expects Ubuntu (apt, the GIFT PPA)"
  fi
fi

head_ "systemd"
if [ "$(cat /proc/1/comm 2>/dev/null)" = systemd ]; then
  ok "systemd is PID 1"
else
  bad "PID 1 is $(cat /proc/1/comm 2>/dev/null): ClickHouse, the case server and the memory jobs need systemd"
  hint "Add to /etc/wsl.conf:   [boot]" "                        systemd=true" \
       "then in Windows:        wsl --shutdown   (and open the distribution again)"
fi

if [ "$(id -u)" != 0 ]; then
  head_ "Devices"
  bad "not root: the device checks need it (sudo $0)"
  echo; echo "$pass passed, $warn warnings, $fail failed"
  exit 1
fi

######## FUSE
head_ "FUSE (ewfmount, affuse, fuse-zip, bdemount, MemProcFS)"
if [ -c /dev/fuse ]; then ok "/dev/fuse"; else bad "no /dev/fuse"; fi
if command -v fusermount >/dev/null || command -v fusermount3 >/dev/null; then ok "fusermount"; else skip "fusermount not installed yet (fuse package; the installer adds it)"; fi

######## loop + NTFS
head_ "Loop devices and NTFS (raw and split images, E01/AFF after FUSE, BitLocker)"
work=$(mktemp -d /var/tmp/theramin-wslcheck.XXXXXX)
disk=$work/disk.raw
if ! command -v sfdisk >/dev/null; then
  skip "sfdisk not installed (fdisk package): no test disk"
else
  truncate -s 72M "$disk"
  printf 'label: gpt\nstart=2048, size=131072, type=EBD0A0A2-B9E5-4433-87C0-68B6B72699C7\n' | sfdisk -q "$disk" >/dev/null 2>&1
  have_ntfs=""
  if command -v mkntfs >/dev/null; then
    truncate -s 64M "$work/vol.ntfs"
    if mkntfs -q -F -Q -L SGCHECK "$work/vol.ntfs" >/dev/null 2>&1; then
      dd if="$work/vol.ntfs" of="$disk" bs=1M seek=1 conv=notrunc,sparse status=none && have_ntfs=1
    fi
    rm -f "$work/vol.ntfs"
  fi
  if loopdev=$(losetup -r -P -f --show "$disk" 2>"$work/err"); then
    ok "losetup -r -P ($loopdev)"
    part=""
    for _ in $(seq 20); do [ -b "${loopdev}p1" ] && part=${loopdev}p1 && break; sleep 0.25; done
    if [ -n "$part" ]; then
      ok "partition device ${part} (partition scanning works)"
    else
      warn "no ${loopdev}p1: theramin falls back to a loop device at the partition's offset (slower to set up, works)"
      part=$(losetup -r -f --show -o $((2048 * 512)) --sizelimit $((131072 * 512)) "$disk") && \
        { losetup -d "$loopdev"; loopdev=$part; }
    fi
    if command -v partx >/dev/null && [ "$(partx -g -r -o NR "$loopdev" 2>/dev/null | head -n 1)" = 1 ]; then
      ok "partx reads the partition table"
    elif [ "$part" != "$loopdev" ]; then
      bad "partx can't read the test disk's partition table"
    fi
    if [ -z "$have_ntfs" ]; then
      skip "mkntfs not installed (ntfs-3g; the installer adds it): no NTFS test"
    else
      t=$(blkid -p -o value -s TYPE "$part" 2>/dev/null)
      [ "$t" = ntfs ] && ok "blkid sees NTFS" || bad "blkid says '${t:-nothing}' for the NTFS partition"
      mnt=$work/mnt; mkdir -p "$mnt"
      if ntfs-3g -o ro,show_sys_files,streams_interface=windows,nodev,nosuid,noexec "$part" "$mnt" 2>"$work/err"; then
        ok "ntfs-3g mounted it read-only as theramin does"
        if [ -f "$mnt/\$MFT" ] && head -c 4 "$mnt/\$MFT" | grep -q FILE; then
          ok "\$MFT readable (show_sys_files)"
        else
          bad "\$MFT not readable on the mounted volume"
        fi
        umount "$mnt"
      else
        bad "ntfs-3g mount failed: $(head -n 1 "$work/err")"
      fi
    fi
    losetup -d "$loopdev"; loopdev=""
  else
    bad "losetup failed: $(head -n 1 "$work/err")"
  fi
fi

######## nbd
head_ "nbd (qemu-nbd: VHD, VHDX, VMDK, VDI, qcow2)"
modprobe nbd max_part=16 2>"$work/err"
if [ -e /sys/block/nbd0 ]; then
  ok "nbd devices (/dev/nbd0...)"
  if ! command -v qemu-nbd >/dev/null || ! command -v qemu-img >/dev/null; then
    skip "qemu-nbd/qemu-img not installed (qemu-utils; the installer adds it)"
  elif [ -f "$disk" ]; then
    qemu-img convert -O vhdx "$disk" "$work/disk.vhdx" 2>/dev/null
    for n in $(seq 0 15); do
      [ -e /sys/block/nbd$n ] && [ "$(cat /sys/block/nbd$n/size)" = 0 ] && [ ! -e /sys/block/nbd$n/pid ] && nbddev=/dev/nbd$n && break
    done
    if [ -z "$nbddev" ]; then
      warn "no free nbd device to test with"
    elif qemu-nbd -r -f vhdx -c "$nbddev" "$work/disk.vhdx" 2>"$work/err"; then
      for _ in $(seq 20); do [ -b "${nbddev}p1" ] && break; sleep 0.25; done
      [ -b "${nbddev}p1" ] && ok "a VHDX attached with qemu-nbd, partition ${nbddev}p1" \
        || warn "VHDX attached but no ${nbddev}p1 (theramin falls back to an offset loop device)"
      qemu-nbd -d "$nbddev" >/dev/null 2>&1; nbddev=""
    else
      bad "qemu-nbd failed: $(head -n 1 "$work/err")"
    fi
  fi
else
  bad "no nbd module: VHD/VHDX/VMDK/VDI/qcow2 images can't be attached (raw, split, E01 and AFF still can)"
  if [ -n "$wsl" ]; then
    hint "The WSL kernel may not include nbd. Options:" \
         "  - VHD/VHDX: in Windows (admin), wsl --mount --vhd <file> --bare, then give theramin the /dev/sdX it adds" \
         "  - convert the image to raw: qemu-img convert -O raw <image> <image>.raw" \
         "  - a custom WSL kernel with CONFIG_BLK_DEV_NBD (kernel= in %UserProfile%\\.wslconfig)"
  fi
fi

######## ewfmount
head_ "ewfmount (E01)"
e01=$here/../tests/data/ewfacquire_2mb.E01
if ! command -v ewfmount >/dev/null; then
  skip "ewfmount not installed (libewf-tools from the GIFT PPA; the installer adds it)"
elif [ ! -f "$e01" ]; then
  skip "no tests/data/ewfacquire_2mb.E01 beside this script to try"
else
  ewfdir=$work/ewf; mkdir -p "$ewfdir"
  if ewfmount "$e01" "$ewfdir" >/dev/null 2>"$work/err" && [ -f "$ewfdir/ewf1" ]; then
    ok "ewfmount ($(stat -c %s "$ewfdir/ewf1") bytes as $ewfdir/ewf1)"
    fusermount -u "$ewfdir" 2>/dev/null || umount "$ewfdir"
  else
    bad "ewfmount failed: $(head -n 1 "$work/err")"
  fi
fi

######## udev
head_ "udev"
if command -v udevadm >/dev/null && udevadm settle -t 5 2>/dev/null; then ok "udevadm settle"; else warn "udevadm settle failed (theramin waits for the disk's size itself)"; fi

######## folders
head_ "Folders"
fs_of() { findmnt -n -o FSTYPE -T "$1" 2>/dev/null; }
check_folder() {   # <label> <folder> <what a Windows drive costs>
  local d=$2 t
  while [ ! -e "$d" ] && [ "$d" != / ]; do d=$(dirname "$d"); done
  t=$(fs_of "$d")
  case $t in
    9p|drvfs|v9fs|virtiofs) warn "$1 $2 is on a Windows drive ($t): $3" ;;
    "") warn "$1 $2: file system unknown" ;;
    *) ok "$1 $2 ($t)" ;;
  esac
}
check_folder "Cases root" "$cases_root" \
  "slow for DuckDB and the JSONL, and the case server's user can't be given permissions there; keep cases in the WSL file system (e.g. /cases) and reach them from Windows as \\\\wsl\$\\${WSL_DISTRO_NAME:-<distribution>}\\cases"
if [ -n "$source_root" ]; then
  check_folder "Image sources" "$source_root" \
    "images are read through 9p, several times slower than ext4; fine for a few, copy large ones or use wsl --mount"
fi
avail=$(df -B1 --output=avail "$( d=$cases_root; while [ ! -e "$d" ]; do d=$(dirname "$d"); done; echo "$d")" | tail -n 1)
echo "       free space for cases: $(numfmt --to=iec "$avail")"
[ -n "$wsl" ] && hint "WSL's virtual disk (ext4.vhdx) grows as needed but doesn't shrink by itself: after deleting cases," \
                      "wsl --shutdown, then Optimize-VHD or diskpart's 'compact vdisk' in Windows"

######## memory, CPUs
head_ "Memory and CPUs"
ram=$(awk '/^MemTotal/ {print $2 * 1024}' /proc/meminfo)
cpus=$(nproc)
msg="$(numfmt --to=iec "$ram") RAM, $cpus CPUs"
if [ "$ram" -lt $((4 * 1024 * 1024 * 1024)) ]; then bad "$msg: theramin needs 8 GB, at least 4"
elif [ "$ram" -lt $((7500 * 1024 * 1024)) ]; then warn "$msg: 8 GB or more recommended (16 GB for large cases)"
else ok "$msg"; fi
[ -n "$wsl" ] && hint "WSL 2 gets half of Windows' memory by default; more: %UserProfile%\\.wslconfig, [wsl2] memory=16GB," \
                      "processors=N, then wsl --shutdown. ClickHouse and DuckDB size themselves from what this shows."

######## network
head_ "Network (the case server, port ${TH_CASES_PORT:-8780})"
if [ -n "$wsl" ]; then
  mode=$(wslinfo --networking-mode 2>/dev/null)
  case $mode in
    mirrored) ok "mirrored networking: the case server is reachable as Windows' own address (allow the port in Windows Firewall)" ;;
    nat) ip=$(hostname -I 2>/dev/null | tr ' ' '\n' | grep -v ':' | grep -m1 .)
         warn "NAT networking: Windows' browser reaches it at the WSL address, https://${ip:-<WSL address>}:<port>/ (http:// with TH_CASES_LOGIN=token); other machines can't"
         hint "The address changes when WSL restarts (theramin's menu shows the current one; log in again after a change)." \
              "localhost may work as well (WSL forwards it unless localhostForwarding=false), but not everywhere." \
              "For other machines: networkingMode=mirrored under [wsl2] in %UserProfile%\\.wslconfig (a text file you create; it often doesn't exist), or a netsh interface portproxy rule." ;;
    *) warn "networking mode not known (wslinfo missing: an older WSL; 'wsl --update' in Windows). NAT is the default:" \
            && hint "Windows' browser uses the WSL address (hostname -I); other machines need mirrored mode or a portproxy rule." ;;
  esac
else
  ok "not WSL: as on any Linux server"
fi

echo
printf '%s passed, %s warnings, %s failed, %s skipped\n' "$pass" "$warn" "$fail" "$skip"
[ "$skip" -gt 0 ] && echo "Skipped checks need tools the installer adds: run this again after install-forensic-tools.sh."
[ "$fail" = 0 ]

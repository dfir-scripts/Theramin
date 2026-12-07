#!/usr/bin/env bash
# Refresh the local copy of the dfir-scripts reference (windows-forensic-reference.com) that the case server serves at
# /reference/: src/theramin_core/core/reference/dfir-scripts, from https://github.com/dfir-scripts/dfir-scripts.github.io
# (or a clone given as $1). Leaves out the site's own files (.git, CNAME, the social-preview og-image.png) and writes
# SOURCE.txt with the commit copied. Re-run, then reinstall the package (install-forensic-tools.sh) to update.
set -euo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
dest="$here/src/theramin_core/core/reference/dfir-scripts"
repo=https://github.com/dfir-scripts/dfir-scripts.github.io
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
if [ -n "${1:-}" ]; then
  src=$1
else
  git clone -q --depth 1 "$repo" "$tmp/site"
  src="$tmp/site"
fi
commit=$(git -c safe.directory="$src" -C "$src" log -1 --format='%H %cI')
rm -rf "$dest"
mkdir -p "$dest"
(cd "$src" && find . -path ./.git -prune -o -type f ! -name CNAME ! -name .favicon.svg ! -name og-image.png -print0 |
  tar --null -cf - -T -) | tar -xf - -C "$dest"
printf '%s\n%s\n' "$repo" "$commit" > "$dest/SOURCE.txt"
echo "$dest: $(find "$dest" -type f | wc -l) files from $repo $commit"

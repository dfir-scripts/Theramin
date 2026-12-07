#!/usr/bin/env bash
# Refresh the GTFOBins catalogue the case summary's GTFOBins page (Linux hosts) reads:
# src/theramin_core/core/reference/gtfobins/ (gtfobins.json as fetched, SOURCE.json with its URL, time, SHA-256 and the
# GTFOBins project's commit). From https://gtfobins.github.io/api.json, or an api.json given as $1 (a machine without
# network: download it elsewhere). Then reinstall the package (install-forensic-tools.sh) and run option 6 on a case
# to see it there.
set -euo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
exec python3 -I "$here/src/theramin_core/core/gtfobins_catalogue.py" "$@"

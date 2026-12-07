#!/usr/bin/env bash
# Refresh the LOLBAS catalogue the case summary's "LOLBAS binaries" page reads: src/theramin_core/core/reference/lolbas/
# (lolbas.json as fetched, SOURCE.json with its URL, time, SHA-256 and the LOLBAS project's commit), and the list of
# file names in reference/queries/lolbas_binaries.sql. From https://lolbas-project.github.io/api/lolbas.json, or a
# lolbas.json given as $1 (a machine without network: download it elsewhere). Then reinstall the package
# (install-forensic-tools.sh) and run option 6 on a case to see it there.
set -euo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
exec python3 -I "$here/src/theramin_core/core/lolbas_catalogue.py" "$@"

#!/usr/bin/env bash
# Refresh rkhunter's known rootkit files and folders the case summary's Linux pages read: src/theramin_core/core/
# reference/rkhunter/ (rootkits.json, SOURCE.json with rkhunter's version and the script's SHA-256). From Ubuntu's
# rkhunter package (downloaded and unpacked, never installed), or an rkhunter script given as $1. Then reinstall the
# package (install-forensic-tools.sh) and run option 6 on a case to see it there.
set -euo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
exec python3 -I "$here/src/theramin_core/core/rkhunter_catalogue.py" "$@"

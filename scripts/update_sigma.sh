#!/usr/bin/env bash
# Refresh SigmaHQ's Linux rules the case summary's Sigma page (Linux hosts) reads: src/theramin_core/core/reference/
# sigma/ (linux_rules.json, SOURCE.json with the release, time and the archive's SHA-256, the release's LICENSE.md; the
# Detection Rule License's text beside them isn't refreshed). From the latest SigmaHQ release, a release tag given as $1
# (r2026-07-01), or a release .tar.gz given as $1 (a machine without network: download it elsewhere). Then reinstall
# the package (install-forensic-tools.sh) and run option 6 on a case to see it there. Needs PyYAML (the dev venv's, or
# theramin's /opt/venv).
set -euo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
py=$here/.venv/bin/python
[ -x "$py" ] || py=/opt/venv/bin/python
[ -x "$py" ] || py=python3
exec "$py" -I "$here/src/theramin_core/core/sigma_rules.py" "$@"

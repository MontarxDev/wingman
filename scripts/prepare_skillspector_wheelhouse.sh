#!/usr/bin/env bash
# Authorized preparation before the image build. Uses the locked wheelhouse:
# a cached file is kept only when its sha256 matches supply/skillspector.lock.json.
# A missing file is fetched at that exact name and version and refused if the
# hash differs. This script does not rewrite the lock and does not solve
# dependency ranges. The image build itself does not run this script.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT}"
python3 -c "from lib.skillspector import stage_locked_wheelhouse; print(stage_locked_wheelhouse())"

#!/bin/bash
# Explicit observed persistence phases, not an implicit process-kill script.
set -eu
ROOT="$(cd "$(dirname "$0")/.." && pwd)"; cd "$ROOT"
source tests/device_fixture_helpers.sh
idh_fixture_require
exec "$IDH_PYTHON" -B tests/device_persistence_test.py "$@"

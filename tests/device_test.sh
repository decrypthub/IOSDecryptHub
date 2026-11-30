#!/bin/bash
# Explicit current owned-device scenarios. Never installs/starts/restarts/kills a target.
set -eu
ROOT="$(cd "$(dirname "$0")/.." && pwd)"; cd "$ROOT"
source tests/device_fixture_helpers.sh
idh_fixture_require
exec "$IDH_PYTHON" -B tests/device_scenario_test.py "$@"

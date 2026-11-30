#!/bin/bash
# Source only from an explicit current fixture test, never as product service logic.
idh_fixture_require(){
  local name
  for name in IDH_DEVICE_URL IDH_BUNDLE IDH_PID IDH_GENERATION; do
    [[ -n "${!name:-}" ]] || { echo "SKIP: explicit owned fixture requires $name"; exit 0; }
  done
  IDH_PYTHON="${IDH_PYTHON:-python3}"
  if ! "$IDH_PYTHON" -c 'import sys; assert sys.version_info >= (3,8)' >/dev/null 2>&1; then IDH_PYTHON=python; fi
}
idh_fixture_call(){
  local operation="$1" arguments="${2:-}"
  [[ -n "$arguments" ]] || arguments='{}'
  case "$operation" in objc_call|hook_import|hook_method|unhook|set_webkit_probe)
    arguments=$(printf '%s' "$arguments" | jq -c --arg generation "$IDH_GENERATION" '. + {process_generation:$generation}') || return 1 ;;
  esac
  "$IDH_PYTHON" -B tests/device_test_client.py --operation "$operation" --arguments "$arguments"
}

"""The sole supported current jailbreak product contract; never downgrade/guess."""
from __future__ import annotations
import re
from typing import Any

DEVICE_PRODUCT_CONTRACT = {
    "contractVersion": 4, "settingsSchemaVersion": 2, "ipcProtocol": 3,
    "deviceApiVersion": 1,
    "minimumOSVersion": "15.0", "productVersion": "2.0.0",
}

SUPPORTED_CONTRACT_VERSIONS = (3, 4)

_SEMVER_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")
_SUPPORTED_PRODUCT_MAJOR = 2


def _product_version_compatible(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    match = _SEMVER_RE.fullmatch(value)
    if not match:
        return False
    return int(match.group(1)) == _SUPPORTED_PRODUCT_MAJOR


def device_contract_matches(value: Any) -> bool:
    if not isinstance(value, dict) or set(value) != set(DEVICE_PRODUCT_CONTRACT):
        return False
    for key, expected in DEVICE_PRODUCT_CONTRACT.items():
        if key == "productVersion":
            if not _product_version_compatible(value[key]):
                return False
            continue
        if key == "contractVersion":
            if type(value[key]) is not int or value[key] not in SUPPORTED_CONTRACT_VERSIONS:
                return False
            continue
        if type(value[key]) is not type(expected) or value[key] != expected:
            return False
    return True

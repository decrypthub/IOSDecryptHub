"""Source-contract verification for M4 IDH Mode-0 out-of-process Mach observer in idhjd."""
from __future__ import annotations

import plistlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def main() -> int:
    # 1. Entitlements for jailbroken root task_for_pid out-of-process observation
    ent_path = ROOT / "daemon" / "idhjd-entitlements.plist"
    with ent_path.open("rb") as fh:
        ent = plistlib.load(fh)
    assert ent.get("platform-application") is True
    assert ent.get("com.apple.private.security.no-sandbox") is True
    assert ent.get("task_for_pid-allow") is True, "Missing task_for_pid-allow entitlement"
    assert ent.get("com.apple.system-task-ports") is True, "Missing com.apple.system-task-ports entitlement"

    # 2. Header & implementation contracts
    hdr = read("daemon/idh_oop_observer.h")
    impl = read("daemon/idh_oop_observer.inc.m")
    for fn in ("IDHOopMemoryRead", "IDHOopScanCrypto", "IDHOopSampleThreads", "IDHOopHwWatch"):
        assert fn in hdr, f"Missing {fn} in idh_oop_observer.h"
        assert f"NSDictionary *{fn}(NSDictionary *arguments)" in impl, f"Missing {fn} impl"

    for token in (
        "TARGET_OS_IPHONE",
        "mach_vm_read_overwrite",
        "mach_vm_region_recurse",
        "task_for_pid",
        "idh_oop_strip_pac",
        "idh_oop_is_protected_pid",
        "idh_oop_check_aes128_at",
        "idh_oop_check_aes256_at",
        "ARM_THREAD_STATE64",
        "ARM_DEBUG_STATE64",
        "task_swap_exception_ports",
        "task_set_exception_ports",
        '@"agentContacted": @NO',
        '@"backend": @"oop_mach_hw_debug"',
    ):
        assert token in impl, f"Missing expected Mode-0 Mach token {token!r} in idh_oop_observer.inc.m"

    # 3. Device API definitions & read-only flags
    dev_api = read("daemon/idh_device_api.m")
    for op in ("oop_memory_read", "oop_scan_crypto", "oop_sample_threads", "oop_hw_watch"):
        assert f'@"{op}"' in dev_api, f"Missing {op} in idh_device_api.m"
    assert 'NSSet *reads=[NSSet setWithArray:@[@"generate_device_profile"' in dev_api
    for op in ("oop_memory_read", "oop_scan_crypto", "oop_sample_threads", "oop_hw_watch"):
        assert f'@"{op}"' in dev_api.split("NSSet *reads=", 1)[1].split("];", 1)[0], f"{op} not marked readOnly"

    # 4. Session service wiring + off-stateQueue non-blocking execution
    svc = read("daemon/idh_session_service.m")
    assert '#import "idh_oop_observer.h"' in svc
    assert '#import "idh_oop_observer.inc.m"' in svc
    assert '[operation hasPrefix:@"oop_"]' in svc, "oop_* operations must execute off stateQueue"
    for op, fn in (
        ("oop_memory_read", "IDHOopMemoryRead"),
        ("oop_scan_crypto", "IDHOopScanCrypto"),
        ("oop_sample_threads", "IDHOopSampleThreads"),
        ("oop_hw_watch", "IDHOopHwWatch"),
    ):
        assert f'if ([tool isEqualToString:@"{op}"]) return {fn}(arguments);' in svc

    # 5. Updated Mac contract counts (13+4=17 device ops, 82+17=99 total definitions)
    assert "CHECK(ops.count==17);" in read("tests/device_api_contract_test.m")
    assert "CHECK(definitions.count==99);" in read("tests/capability_validation_test.py")

    print("PASS oop_observer_m4_20261227_test: entitlements, 4 Mode-0 Mach ops, off-stateQueue dispatch, strict schemas & counts verified")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

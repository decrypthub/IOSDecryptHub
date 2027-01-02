"""Source guards + macOS native runtime tests for zero-invasion offline injection diagnosis."""
from __future__ import annotations

from pathlib import Path
import plistlib
import re
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent.parent


def read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def _strip_comments(text: str) -> str:
    return re.sub(r"//[^\n]*|/\*.*?\*/", " ", text, flags=re.S)


def source_guards() -> None:
    hdr = read("daemon/idh_oop_observer.h")
    impl = read("daemon/idh_oop_observer.inc.m")
    svc = read("daemon/idh_session_service.m")
    mgr = read("app/DHAppStatusViewController.m")

    for sym in (
        "IDHOopParseProcArgs2Env",
        "IDHOopBinaryHasRestrictSegment",
        "IDHOopCheckChoicyPrefs",
        "IDHOopDiagnoseOfflineBundle",
    ):
        assert sym in hdr, f"Missing {sym} in daemon/idh_oop_observer.h"
        assert sym in impl, f"Missing {sym} in daemon/idh_oop_observer.inc.m"

    diag_section = impl.split("5. Zero-invasion passive offline-bundle injection diagnosis", 1)[1]
    diag_code = _strip_comments(diag_section)
    for forbidden in ("task_for_pid", "mach_vm_write", "mach_vm_allocate", "thread_create", "dlopen("):
        assert forbidden not in diag_code, f"Passive diagnosis must NEVER call {forbidden!r}"

    for token in (
        "KERN_PROCARGS2",
        "DYLD_INSERT_LIBRARIES=",
        "_SafeMode=1",
        "ActivePrewarm=1",
        "__RESTRICT",
        "com.opa334.choicyprefs.plist",
        "jailbreak_injection_missing",
        "safe_mode_or_tweak_disabled",
        "choicy_loader_blocked",
        "app_prewarm_or_not_injected",
        "injected_env_present_agent_unregistered",
        "likelyNotIdhBug",
        "hintZh",
    ):
        assert token in diag_section, f"Missing expected diagnostic token {token!r}"

    assert "offlineFailureForBundle:" in svc
    assert "IDHOopDiagnoseOfflineBundle(" in svc
    assert 'enriched[@"diagnosis"] = diag;' in svc
    assert '_settings[@"diagnosis"]' in mgr

    # Static loader filter must include Foundation alongside UIKit so thin-stub
    # apps (e.g. Unity 2019.3+ ProductName dynamically dlopen-ing UnityFramework/UIKit)
    # match ElleKit's spawn-time filter, while loader.m stays zero-syscall gated to .app.
    filter_plist = plistlib.loads((ROOT / "Filter.plist").read_bytes())
    bundles = filter_plist.get("Filter", {}).get("Bundles", [])
    assert bundles == ["com.apple.UIKit", "com.apple.Foundation"], f"Unexpected Filter.plist bundles: {bundles!r}"
    loader_src = read("src/loader.m")
    assert "static BOOL dh_loader_process_allowed(void)" in loader_src
    assert 'strstr(path, ".xpc/") || strstr(path, ".appex/")' in loader_src
    assert 'strncasecmp(slash - 4, ".app", 4) != 0' in loader_src
    ctor_body = loader_src.split("static void dh_loader_init(void)", 1)[1]
    assert ctor_body.lstrip().startswith("{\n    if (!dh_loader_process_allowed()) return;") or \
        ctor_body.lstrip().startswith("{\r\n    if (!dh_loader_process_allowed()) return;"), \
        "dh_loader_init must gate with dh_loader_process_allowed() as its very first statement"
    assert "@interface" not in loader_src and "@implementation" not in loader_src, \
        "loader.m must not define ObjC classes/categories so Foundation daemon mapping stays inert"
    assert "/var/jb/var/mobile/Library/Preferences/com.opa334.choicyprefs.plist" in diag_section
    assert 'usr/lib/TweakInject' in diag_section
    print("PASS source guards: passive read-only diagnosis (zero task_for_pid/injection), Foundation Filter.plist & loader gate verified")


def _build_macho_64(with_restrict: bool) -> bytes:
    # Minimal MH_MAGIC_64 header + 1 LC_SEGMENT_64 command
    seg_name = b"__RESTRICT".ljust(16, b"\x00") if with_restrict else b"__TEXT".ljust(16, b"\x00")
    seg_cmd = struct.pack(
        "<II16sQQQQiiii",
        0x19,  # LC_SEGMENT_64
        72,    # sizeof(segment_command_64)
        seg_name,
        0x100000000, 0x4000, 0, 0x4000, 5, 5, 0, 0,
    )
    mh = struct.pack(
        "<IiiIIIII",
        0xFEEDFACF,  # MH_MAGIC_64
        0x0100000C,  # CPU_TYPE_ARM64
        0,
        2,           # MH_EXECUTE
        1,           # ncmds
        len(seg_cmd),
        0,
        0,
    )
    return mh + seg_cmd


def _build_fat_macho(slice_bytes: bytes) -> bytes:
    # Big-endian FAT_MAGIC (0xcafebabe) with 1 ARM64 slice at offset 4096
    header = struct.pack(">II", 0xCAFEBABE, 1)
    arch = struct.pack(">iiIII", 0x0100000C, 0, 4096, len(slice_bytes), 12)
    return (header + arch).ljust(4096, b"\x00") + slice_bytes


def run_macos_native_fixture() -> None:
    if sys.platform != "darwin":
        print("SKIP macOS native runtime fixture: non-Darwin host")
        return

    with tempfile.TemporaryDirectory(prefix="idh-offline-diag-") as td:
        tmp = Path(td)
        thin_restrict = tmp / "thin_restrict"
        thin_normal = tmp / "thin_normal"
        fat_restrict = tmp / "fat_restrict"
        thin_restrict.write_bytes(_build_macho_64(True))
        thin_normal.write_bytes(_build_macho_64(False))
        fat_restrict.write_bytes(_build_fat_macho(_build_macho_64(True)))

        choicy_plist = tmp / "choicy.plist"
        with choicy_plist.open("wb") as fh:
            plistlib.dump({
                "appSettings": {
                    "com.disabled.app": {"tweakInjectionDisabled": True},
                    "com.wl.blocked": {
                        "tweakInjectionDisabled": False,
                        "customTweakConfigurationEnabled": True,
                        "allowDeny": 1,
                        "customTweakWhitelist": ["OtherTweak"],
                    },
                    "com.wl.allowed": {
                        "tweakInjectionDisabled": False,
                        "customTweakConfigurationEnabled": True,
                        "allowDeny": 1,
                        "customTweakWhitelist": ["IOSDecryptHubLoader"],
                    },
                    "com.bl.blocked": {
                        "tweakInjectionDisabled": False,
                        "customTweakConfigurationEnabled": True,
                        "allowDeny": 2,
                        "customTweakBlacklist": ["IOSDecryptHubLoader"],
                    },
                }
            }, fh)

        fixture_m = tmp / "fixture.m"
        fixture_m.write_text(
            f'''#import <Foundation/Foundation.h>
#import "{ROOT / "daemon/idh_oop_observer.h"}"
#import "{ROOT / "daemon/idh_oop_observer.inc.m"}"

#define CHECK(v) do {{ if (!(v)) {{ fprintf(stderr, "FAIL line %d: %s\\n", __LINE__, #v); return 1; }} }} while (0)

static NSData *makeProcArgs2(int32_t argc, NSString *execPath, NSArray<NSString *> *argv, NSArray<NSString *> *envp) {{
    NSMutableData *d = [NSMutableData data];
    [d appendBytes:&argc length:sizeof(argc)];
    [d appendBytes:execPath.UTF8String length:strlen(execPath.UTF8String) + 1];
    const char zeros[3] = {{0, 0, 0}};
    [d appendBytes:zeros length:3];
    for (NSString *a in argv) [d appendBytes:a.UTF8String length:strlen(a.UTF8String) + 1];
    for (NSString *e in envp) [d appendBytes:e.UTF8String length:strlen(e.UTF8String) + 1];
    return d;
}}

int main(void) {{
    @autoreleasepool {{
        // 1. KERN_PROCARGS2 without DYLD_INSERT_LIBRARIES (palera1n skipped app)
        NSData *noInject = makeProcArgs2(1, @"/var/containers/Bundle/Application/UUID/Dangdang.app/Dangdang",
                                         @[@"/var/containers/Bundle/Application/UUID/Dangdang.app/Dangdang"],
                                         @[@"HOME=/var/mobile", @"SECRET_TOKEN=should_not_leak"]);
        NSDictionary *p1 = IDHOopParseProcArgs2Env(noInject.bytes, noInject.length);
        CHECK([p1[@"execPath"] hasSuffix:@"Dangdang"]);
        CHECK(![p1[@"dyldInsertPresent"] boolValue]);
        CHECK(![p1[@"systemhookEnvPresent"] boolValue]);
        CHECK(![p1[@"safeModeEnv"] boolValue]);
        CHECK(![p1[@"activePrewarm"] boolValue]);
        CHECK([p1[@"dyldInsertBasenames"] count] == 0);
        // Never leak unrelated env vars
        NSString *p1Json = [[NSString alloc] initWithData:[NSJSONSerialization dataWithJSONObject:p1 options:0 error:nil] encoding:NSUTF8StringEncoding];
        CHECK(![p1Json containsString:@"SECRET_TOKEN"]);

        // 2. KERN_PROCARGS2 with DYLD_INSERT_LIBRARIES=systemhook.dylib
        NSData *withHook = makeProcArgs2(1, @"/var/containers/Bundle/Application/UUID/Aweme.app/Aweme",
                                         @[@"Aweme"],
                                         @[@"DYLD_INSERT_LIBRARIES=/cores/binpack/usr/lib/systemhook.dylib:/var/jb/usr/lib/foo.dylib"]);
        NSDictionary *p2 = IDHOopParseProcArgs2Env(withHook.bytes, withHook.length);
        CHECK([p2[@"dyldInsertPresent"] boolValue]);
        CHECK([p2[@"systemhookEnvPresent"] boolValue]);
        CHECK([p2[@"dyldInsertBasenames"] containsObject:@"systemhook.dylib"]);

        // 3. KERN_PROCARGS2 with _SafeMode=1 and ActivePrewarm=1
        NSData *safePre = makeProcArgs2(1, @"/app/Bin", @[@"Bin"], @[@"_SafeMode=1", @"ActivePrewarm=1"]);
        NSDictionary *p3 = IDHOopParseProcArgs2Env(safePre.bytes, safePre.length);
        CHECK([p3[@"safeModeEnv"] boolValue]);
        CHECK([p3[@"activePrewarm"] boolValue]);

        // 4. Truncated / invalid procargs2 safely returns nil
        uint8_t tiny[4] = {{0}};
        CHECK(IDHOopParseProcArgs2Env(tiny, sizeof(tiny)) == nil);

        // 5. On-disk Mach-O __RESTRICT detection (thin & FAT)
        CHECK(IDHOopBinaryHasRestrictSegment(@"{thin_restrict}"));
        CHECK(!IDHOopBinaryHasRestrictSegment(@"{thin_normal}"));
        CHECK(IDHOopBinaryHasRestrictSegment(@"{fat_restrict}"));
        CHECK(!IDHOopBinaryHasRestrictSegment(@"{tmp / 'nonexistent'}"));

        // 6. Choicy plist evaluation
        NSDictionary *c1 = IDHOopCheckChoicyPrefs(@"com.disabled.app", @"{choicy_plist}");
        CHECK([c1[@"choicyTweakDisabled"] boolValue] && ![c1[@"choicyLoaderBlocked"] boolValue]);
        NSDictionary *c2 = IDHOopCheckChoicyPrefs(@"com.wl.blocked", @"{choicy_plist}");
        CHECK(![c2[@"choicyTweakDisabled"] boolValue] && [c2[@"choicyLoaderBlocked"] boolValue]);
        NSDictionary *c3 = IDHOopCheckChoicyPrefs(@"com.wl.allowed", @"{choicy_plist}");
        CHECK(![c3[@"choicyTweakDisabled"] boolValue] && ![c3[@"choicyLoaderBlocked"] boolValue]);
        NSDictionary *c4 = IDHOopCheckChoicyPrefs(@"com.bl.blocked", @"{choicy_plist}");
        CHECK(![c4[@"choicyTweakDisabled"] boolValue] && [c4[@"choicyLoaderBlocked"] boolValue]);

        // 7. Fast-path diagnosis branches
        NSDictionary *dProt = IDHOopDiagnoseOfflineBundle(@"com.apple.springboard", YES, YES, YES);
        CHECK([dProt[@"reason"] isEqualToString:@"protected_core_bundle"]);
        NSDictionary *dMode = IDHOopDiagnoseOfflineBundle(@"com.dangdang.iphone", YES, NO, NO);
        CHECK([dMode[@"reason"] isEqualToString:@"mode_disabled"]);
        NSDictionary *dScope = IDHOopDiagnoseOfflineBundle(@"com.dangdang.iphone", NO, YES, NO);
        CHECK([dScope[@"reason"] isEqualToString:@"scope_disabled"]);

        puts("PASS macOS native offline injection diagnosis runtime fixture");
    }}
    return 0;
}}
''',
            encoding="utf-8",
        )
        out_bin = tmp / "fixture"
        subprocess.run(
            [
                "xcrun", "clang", "-fobjc-arc", "-fblocks", "-Wall", "-Wextra", "-Werror",
                "-framework", "Foundation",
                str(fixture_m), "-o", str(out_bin),
            ],
            check=True,
        )
        subprocess.run([str(out_bin)], check=True, timeout=10)


def main() -> int:
    source_guards()
    run_macos_native_fixture()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

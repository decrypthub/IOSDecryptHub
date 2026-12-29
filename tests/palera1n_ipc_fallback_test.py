"""Cross-platform source guards + macOS native runtime contract test for
two-tier Mach sandbox-extension + authenticated loopback IPC fallback (Issue #29).
"""
from pathlib import Path
import argparse
import re
import subprocess
import sys
import tempfile


def strip_comments(text: str) -> str:
    tokens = r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|//[^\n]*|/\*.*?\*/'
    return re.sub(tokens, lambda m: " " if m[0].startswith(("//", "/*")) else m[0], text, flags=re.S)


def source_guards(root: Path) -> int:
    hdr = (root / "src/session/idh_mach_transport.h").read_text(encoding="utf-8")
    mach_raw = (root / "src/session/idh_mach_transport.c").read_text(encoding="utf-8")
    mach = strip_comments(mach_raw)
    ipc = (root / "src/session/idh_session_ipc.m").read_text(encoding="utf-8")
    loader = (root / "src/loader.m").read_text(encoding="utf-8")
    daemon = (root / "daemon/idhjd.m").read_text(encoding="utf-8")
    deb = (root / "build_deb.sh").read_text(encoding="utf-8")

    checks = []

    def check(name: str, ok: bool) -> None:
        checks.append(bool(ok))
        print(("PASS " if ok else "FAIL ") + name, flush=True)

    # 1. Self-contained HMAC-SHA256 (immune to IDH's own CCHmac/CC_SHA256 hooks)
    check(
        "self_contained_hmac_no_commoncrypto_recursion",
        "idh_hmac_sha256(" in mach and "CCHmac" not in mach and "CC_SHA256" not in mach,
    )

    # 2. Tier 1: per-boot Mach sandbox extensions issued & consumed on demand
    check(
        "tier1_issues_app_and_system_mach_extensions",
        'issue("com.apple.app-sandbox.mach", service, 0)' in mach
        and 'issue("com.apple.security.exception.mach-lookup.global-name", service, 0)' in mach
        and 'sandbox_extension_consume' in mach,
    )

    # 3. Bootstrap state file enforces root ownership, no symlink, non-writable, and overrides umask(0077)
    check(
        "bootstrap_state_strict_security_checks",
        "O_RDONLY | O_NOFOLLOW" in mach
        and "st.st_uid != 0 || (st.st_mode & 0022) != 0" in mach
        and "fchmod(fd, 0644)" in mach,
    )

    # 4. Tier 2: privileged loopback port (<1024 on 127.0.0.1 only, never INADDR_ANY)
    check(
        "tier2_privileged_loopback_port_only",
        "INADDR_ANY" not in mach
        and "INADDR_LOOPBACK" in mach
        and "p >= 1 && p < 1024" in mach
        and "IDH_LOOPBACK_PORT_MIN 900u" in mach
        and "IDH_LOOPBACK_PORT_MAX 1020u" in mach,
    )

    # 5. Internal FD marked BEFORE connect() so Agent network hooks never capture IPC
    marker_pos = mach.find("if (g_internal_fd_marker) g_internal_fd_marker(fd);")
    connect_pos = mach.find("connect(fd, (const struct sockaddr *)&addr")
    check(
        "internal_fd_marked_before_connect",
        marker_pos != -1 and connect_pos != -1 and marker_pos < connect_pos,
    )
    check(
        "agent_registers_internal_fd_marker",
        "IDHTransportSetInternalFDMarker(dh_net_mark_internal_fd);" in ipc,
    )

    # 6. Server verifies client via real XNU kernel 4-tuple lookup (unique UID 501, no XPC/AppEx)
    check(
        "server_kernel_4tuple_unique_uid501_verify",
        "CTL_KERN, KERN_PROC, KERN_PROC_ALL" in mach
        and "IDH_PROC_PIDLISTFDS" in mach
        and "IDH_PROC_PIDFDSOCKETINFO" in mach
        and "if (euid != 501) continue;" in mach
        and "if (matches != 1 || matched_pid <= 1)" in mach
        and 'strstr(app->executable, ".xpc/") || strstr(app->executable, ".appex/")' in mach,
    )

    # 7. Compile-time ABI parity assertions against macOS <sys/proc_info.h>
    check(
        "xnu_socket_fdinfo_static_asserts_present",
        "_Static_assert(sizeof(struct idh_socket_fdinfo) == sizeof(struct socket_fdinfo)" in mach
        and "offsetof(struct idh_socket_fdinfo, psi.soi_proto.pri_tcp.tcpsi_ini.insi_lport)" in mach,
    )

    # 8. Daemon wires loopback listener, publishes bootstrap state, and retains source lifetime
    check(
        "daemon_wires_loopback_and_publishes_state",
        "IDHLoopbackServerListen(&loopbackServer)" in daemon
        and "IDHMachPublishBootstrapState(IDH_MACH_SERVICE" in daemon
        and "handleLoopback(client, &loopbackServer, service, state)" in daemon
        and "if (loopbackSource) [listeners addObject:loopbackSource];" in daemon,
    )

    # 9. Diagnostics label all transport tiers while keeping 11-arg os_log signature intact
    check(
        "diagnostics_labels_and_transport_constants",
        "IDH_TRANSPORT_MACH_EXT" in hdr
        and "IDH_TRANSPORT_LOOPBACK" in hdr
        and 'hasPrefix:@"mach_ext:"' in ipc
        and 'hasPrefix:@"loopback:"' in ipc,
    )

    # 10. Loader keeps 20ms initial probe and bounded single retry for com.apple.*
    check(
        "loader_bounded_first_attempt_and_apple_single_retry",
        "attempt==0?20U:" in loader
        and 'if([bundle hasPrefix:@"com.apple."])' in loader
        and "if(attempt<1)" in loader,
    )

    # 11. Package remove scripts clean up runtime ipc-bootstrap.conf
    check(
        "deb_scripts_cleanup_bootstrap_conf",
        deb.count("ipc-bootstrap.conf") >= 2,
    )

    # 12. No production use of IDH_TEST_HOST_TRANSPORT outside guarded blocks
    check(
        "test_macro_not_defined_in_production_sources",
        re.search(r"^\s*#\s*define\s+IDH_TEST_HOST_TRANSPORT", mach, re.M) is None,
    )

    print(
        f"SUMMARY palera1n_ipc_source_guards pass={sum(checks)} fail={len(checks) - sum(checks)}",
        flush=True,
    )
    return 0 if all(checks) else 1


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent)
    parser.add_argument("--guards-only", action="store_true")
    args = parser.parse_args()
    root = args.root.resolve()
    status = source_guards(root)
    if args.guards_only:
        return status
    if sys.platform != "darwin":
        print("SKIP runtime: native Darwin Mach/XNU contract test requires macOS SDK")
        return status or 77
    with tempfile.TemporaryDirectory(prefix="idh-palera1n-fallback-") as work:
        out = Path(work) / "test"
        cmd = [
            "xcrun",
            "--sdk",
            "macosx",
            "clang",
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-Wno-deprecated-declarations",
            f'-DIDH_MACH_SOURCE="{root / "src/session/idh_mach_transport.c"}"',
            str(Path(__file__).with_suffix(".c")),
            "-o",
            str(out),
        ]
        print("COMMAND", repr(cmd), flush=True)
        q = subprocess.run(cmd)
        if q.returncode:
            return q.returncode
        return subprocess.run([str(out)], timeout=20).returncode


if __name__ == "__main__":
    raise SystemExit(main())

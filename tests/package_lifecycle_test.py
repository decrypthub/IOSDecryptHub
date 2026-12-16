"""Run exact DEBIAN/postinst, DEBIAN/prerm, and DEBIAN/postrm blocks from build_deb.sh in private filesystem fixtures."""
from pathlib import Path
import argparse, os, subprocess, tempfile

parser = argparse.ArgumentParser()
parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent)
args = parser.parse_args()

source = (args.root / "build_deb.sh").read_text("utf-8")


def extract_heredoc(marker: str, sentinel: str) -> str:
    start = source.index(marker)
    nl = source.index("\n", start) + 1
    end = source.index(f"\n{sentinel}\n", nl)
    return source[nl:end]


postinst_tmpl = extract_heredoc('cat > "$STAGE/DEBIAN/postinst" << POSTINST', "POSTINST")
prerm_tmpl = extract_heredoc('cat > "$STAGE/DEBIAN/prerm" << PRERM', "PRERM")
postrm_tmpl = extract_heredoc('cat > "$STAGE/DEBIAN/postrm" << POSTRM', "POSTRM")
bash = r"C:\Program Files\Git\bin\bash.exe" if os.name == "nt" else "/bin/sh"


def render(script: str, root: Path, prefix: Path) -> str:
    rendered = script.replace("\\$", "$")
    rendered = rendered.replace("${PREFIX}", prefix.as_posix())
    rendered = rendered.replace("$APP_NAME", "IOSDecryptHubManager")
    rendered = rendered.replace("$DAEMON_BIN", "IOSDecryptHubUpdated")
    rendered = rendered.replace('ROOT_BASES="/ /rootfs"', f'ROOT_BASES="{root.as_posix()} {(root / "rootfs").as_posix()}"')
    rendered = rendered.replace('ROOT_BASES="/"', f'ROOT_BASES="{root.as_posix()}"')
    rendered = rendered.replace('"/rootfs/private/var"', f'"{(root / "rootfs/private/var").as_posix()}"')
    # Only rebase bare /var/mobile and /var/log (in postinst), never ${_B}/... or ${PREFIX}/...
    rendered = rendered.replace('"/var/mobile', f'"{(root / "var/mobile").as_posix()}')
    rendered = rendered.replace(" /var/mobile", f" {(root / 'var/mobile').as_posix()}")
    rendered = rendered.replace(">/var/mobile", f">{(root / 'var/mobile').as_posix()}")
    rendered = rendered.replace('>/var/log/iosdecrypthub-updated.log', f'>{(root / "var/log/iosdecrypthub-updated.log").as_posix()}')
    rendered = rendered.replace('>/var/log/iosdecrypthub-sessions.log', f'>{(root / "var/log/iosdecrypthub-sessions.log").as_posix()}')
    # Ensure no bare host /private/var or /var/mobile paths remain outside ${_B} or sandbox root
    stripped = rendered.replace(root.as_posix(), "<ROOT>")
    stripped = stripped.replace("${_B}/private/var/", "<BASE_PVAR>/").replace("${_B}/var/mobile", "<BASE_MOBILE>")
    stripped = stripped.replace("<ROOT>/private/var/", "<SANDBOX_PVAR>/").replace("<ROOT>/rootfs/private/var", "<SANDBOX_RPVAR>")
    stripped = stripped.replace("<ROOT>/var/mobile", "<SANDBOX_MOBILE>")
    stripped = stripped.replace("<ROOT>/jb/var/mobile", "<SANDBOX_JBMOBILE>")
    assert "/private/var/" not in stripped, stripped
    assert "/var/mobile" not in stripped, stripped
    return rendered


def populate_root_tree(base: Path) -> dict[str, Path]:
    db_dir = base / "private/var/db/idhjd-v1"
    run_dir = base / "private/var/run"
    cache_dir = base / "var/mobile/Library/Caches/com.iosdecrypthub"
    mgr_cache_dir = base / "var/mobile/Library/Caches/com.iosdecrypthub.manager"
    prefs_dir = base / "var/mobile/Library/Preferences"
    log_dir = base / "var/log"
    for d in (db_dir, run_dir, cache_dir, mgr_cache_dir, prefs_dir, log_dir):
        d.mkdir(parents=True, exist_ok=True)
    files = {
        "db_dir": db_dir,
        "cache_dir": cache_dir,
        "mgr_cache_dir": mgr_cache_dir,
        "sock": run_dir / "idhjd-v1.sock",
        "db_file": db_dir / "sessions.sqlite3",
        "cache_file": cache_dir / "updater.request.plist",
        "mgr_cache_file": mgr_cache_dir / "Cache.db",
        "log_updated": log_dir / "iosdecrypthub-updated.log",
        "log_sessions": log_dir / "iosdecrypthub-sessions.log",
        "log_lock": log_dir / "com.iosdecrypthub.updated.lock",
        "log_state": log_dir / "com.iosdecrypthub.updater.state.plist",
        "loader_plist": prefs_dir / "com.iosdecrypthub.loader.plist",
        "manager_plist": prefs_dir / "com.iosdecrypthub.manager.plist",
        "req_plist": prefs_dir / "com.iosdecrypthub.updater.request.plist",
        "state_plist": prefs_dir / "com.iosdecrypthub.updater.state.plist",
        "legacy_plist": prefs_dir / "com.iosdecrypthub.enabledBundles.plist",
        "scope_tmp": prefs_dir / ".idh-scope-12345",
        "lock_plist": prefs_dir / "com.iosdecrypthub.updated.lock",
    }
    for k, p in files.items():
        if not k.endswith("_dir"):
            p.write_bytes(b"fixture\n")
    return files


def run_case(mode: str, roothide_rootfs: bool = False) -> None:
    label = f"{'roothide_' if roothide_rootfs else ''}{mode}"
    with tempfile.TemporaryDirectory(prefix=f"idh-lifecycle-{label}-") as work:
        root = Path(work).resolve()
        prefix = root / "jb"
        fake_bin = root / "bin"
        fake_bin.mkdir(parents=True)
        calls_log = root / "calls.log"
        fail_once = root / "bootstrap.failonce"

        (fake_bin / "launchctl").write_text(
            f"""#!/bin/sh
echo "launchctl $*" >> "{calls_log.as_posix()}"
if [ "$1" = "bootstrap" ] && echo "$*" | grep -q "sessions.plist" && [ -f "{fail_once.as_posix()}" ]; then
    rm -f "{fail_once.as_posix()}"
    exit 5
fi
exit 0
""",
            encoding="utf-8",
            newline="\n",
        )
        os.chmod(fake_bin / "launchctl", 0o755)
        for tool in ("uicache", "killall", "chown", "sleep"):
            stub = fake_bin / tool
            stub.write_text(
                f'#!/bin/sh\necho "{tool} $*" >> "{calls_log.as_posix()}"\nexit 0\n',
                encoding="utf-8",
                newline="\n",
            )
            os.chmod(stub, 0o755)

        engine_dir = prefix / "usr/lib/IOSDecryptHub"
        launchd_dir = prefix / "Library/LaunchDaemons"
        jb_log_dir = prefix / "var/log"
        jb_prefs_dir = prefix / "var/mobile/Library/Preferences"
        for d in (engine_dir, launchd_dir, jb_log_dir, jb_prefs_dir):
            d.mkdir(parents=True, exist_ok=True)

        primary = populate_root_tree(root)
        rootfs_files = populate_root_tree(root / "rootfs") if roothide_rootfs else None

        jb_state_plist = jb_log_dir / "com.iosdecrypthub.updater.state.plist"
        jb_lock_plist = jb_log_dir / "com.iosdecrypthub.updated.lock"
        jb_loader_plist = jb_prefs_dir / "com.iosdecrypthub.loader.plist"
        jb_manager_plist = jb_prefs_dir / "com.iosdecrypthub.manager.plist"
        for f in (
            jb_state_plist, jb_lock_plist, jb_loader_plist, jb_manager_plist,
            engine_dir / "state.plist", engine_dir / "decrypt_helper.dylib",
            engine_dir / "IOSDecryptHubUpdated", engine_dir / "version.plist",
        ):
            f.write_bytes(b"fixture\n")

        env = os.environ.copy()
        env["PATH"] = f"{fake_bin.as_posix()}{os.pathsep}{env.get('PATH', '')}"

        postinst_script = root / "postinst.sh"
        prerm_script = root / "prerm.sh"
        postrm_script = root / "postrm.sh"
        postinst_script.write_text(render(postinst_tmpl, root, prefix), encoding="utf-8", newline="\n")
        prerm_script.write_text(render(prerm_tmpl, root, prefix), encoding="utf-8", newline="\n")
        postrm_script.write_text(render(postrm_tmpl, root, prefix), encoding="utf-8", newline="\n")

        if mode == "install":
            fail_once.write_text("1", encoding="utf-8")
            r = subprocess.run([bash, str(postinst_script), "configure"], env=env, capture_output=True, text=True)
            assert r.returncode == 0, f"postinst failed: {r.stderr}"
            calls = calls_log.read_text("utf-8").splitlines()
            assert "launchctl bootout system/com.iosdecrypthub.updated" in calls, calls
            assert "launchctl bootout system/com.iosdecrypthub.sessions" in calls, calls
            assert sum(1 for c in calls if c.startswith("launchctl bootstrap system ") and c.endswith("sessions.plist")) == 2, calls
            assert "killall -9 IOSDecryptHubManager" in calls, calls
            assert any(c.startswith("uicache -p ") and c.endswith("/Applications/IOSDecryptHubManager.app") for c in calls), calls
            assert primary["db_file"].exists() and primary["loader_plist"].exists()
            print(f"PASS package_lifecycle_{label}")
            return

        if mode in ("remove", "upgrade"):
            r1 = subprocess.run([bash, str(prerm_script), mode], env=env, capture_output=True, text=True)
            assert r1.returncode == 0, f"prerm {mode} failed: {r1.stderr}"
        r2 = subprocess.run([bash, str(postrm_script), mode], env=env, capture_output=True, text=True)
        assert r2.returncode == 0, f"postrm {mode} failed: {r2.stderr}"

        calls = calls_log.read_text("utf-8").splitlines() if calls_log.exists() else []
        trees = [primary] + ([rootfs_files] if rootfs_files else [])

        if mode == "upgrade":
            assert primary["db_file"].exists() and primary["loader_plist"].exists() and primary["sock"].exists()
            assert not any(c.startswith("uicache -u") for c in calls)
            assert not any(c.startswith("killall ") for c in calls)
        elif mode == "remove":
            assert "launchctl bootout system/com.iosdecrypthub.updated" in calls, calls
            assert "launchctl bootout system/com.iosdecrypthub.sessions" in calls, calls
            assert "killall -9 IOSDecryptHubManager" in calls, calls
            assert sum(1 for c in calls if c.startswith("uicache -u ") and c.endswith("/Applications/IOSDecryptHubManager.app")) == 2, calls
            assert not jb_lock_plist.exists()
            for t in trees:
                for gone_k in ("sock", "cache_dir", "mgr_cache_dir", "log_updated", "log_sessions", "lock_plist", "log_lock"):
                    assert not t[gone_k].exists(), f"remove left behind {gone_k}: {t[gone_k]}"
                assert t["db_file"].exists(), "remove must preserve user DB"
                assert t["loader_plist"].exists(), "remove must preserve scope preferences"
        elif mode == "purge":
            assert any(c.startswith("uicache -u ") for c in calls), calls
            for gone in (engine_dir, jb_state_plist, jb_lock_plist, jb_loader_plist, jb_manager_plist):
                assert not gone.exists(), f"purge left behind: {gone}"
            for t in trees:
                for k, p in t.items():
                    assert not p.exists(), f"purge left behind {k}: {p}"
        print(f"PASS package_lifecycle_{label}")


for scenario, rh in (
    ("install", False),
    ("upgrade", False),
    ("remove", False),
    ("purge", False),
    ("remove", True),
    ("purge", True),
):
    run_case(scenario, roothide_rootfs=rh)
print("SUMMARY package_lifecycle pass=6 fail=0")

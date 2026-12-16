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
    rendered = rendered.replace("/private/var/run/idhjd-v1.sock", (root / "private/var/run/idhjd-v1.sock").as_posix())
    rendered = rendered.replace("/private/var/db/idhjd-v1", (root / "private/var/db/idhjd-v1").as_posix())
    rendered = rendered.replace("/var/mobile", (root / "var/mobile").as_posix())
    rendered = rendered.replace("/var/log/iosdecrypthub-updated.log", (root / "var/log/iosdecrypthub-updated.log").as_posix())
    rendered = rendered.replace("/var/log/iosdecrypthub-sessions.log", (root / "var/log/iosdecrypthub-sessions.log").as_posix())
    stripped = rendered.replace(root.as_posix(), "<ROOT>")
    stripped = stripped.replace("<ROOT>/private/var/", "<SANDBOX_PVAR>/").replace("<ROOT>/var/mobile", "<SANDBOX_MOBILE>")
    assert "/private/var/" not in stripped, stripped
    assert "/var/mobile" not in stripped, stripped
    return rendered


def run_case(mode: str) -> None:
    with tempfile.TemporaryDirectory(prefix=f"idh-lifecycle-{mode}-") as work:
        root = Path(work).resolve()
        prefix = root / "jb"
        fake_bin = root / "bin"
        fake_bin.mkdir(parents=True)
        calls_log = root / "calls.log"
        fail_once = root / "bootstrap.failonce"

        # launchctl stub: simulates transient EIO on first bootstrap of sessions to verify retry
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
        for tool in ("uicache", "killall", "chown"):
            stub = fake_bin / tool
            stub.write_text(
                f'#!/bin/sh\necho "{tool} $*" >> "{calls_log.as_posix()}"\nexit 0\n',
                encoding="utf-8",
                newline="\n",
            )
            os.chmod(stub, 0o755)
        (fake_bin / "sleep").write_text(
            f'#!/bin/sh\necho "sleep $*" >> "{calls_log.as_posix()}"\nexit 0\n',
            encoding="utf-8",
            newline="\n",
        )
        os.chmod(fake_bin / "sleep", 0o755)

        engine_dir = prefix / "usr/lib/IOSDecryptHub"
        launchd_dir = prefix / "Library/LaunchDaemons"
        jb_log_dir = prefix / "var/log"
        db_dir = root / "private/var/db/idhjd-v1"
        run_dir = root / "private/var/run"
        cache_dir = root / "var/mobile/Library/Caches/com.iosdecrypthub"
        prefs_dir = root / "var/mobile/Library/Preferences"
        log_dir = root / "var/log"
        for d in (engine_dir, launchd_dir, jb_log_dir, db_dir, run_dir, cache_dir, prefs_dir, log_dir):
            d.mkdir(parents=True, exist_ok=True)

        sock = run_dir / "idhjd-v1.sock"
        db_file = db_dir / "sessions.sqlite3"
        cache_file = cache_dir / "updater.request.plist"
        log_updated = log_dir / "iosdecrypthub-updated.log"
        log_sessions = log_dir / "iosdecrypthub-sessions.log"
        loader_plist = prefs_dir / "com.iosdecrypthub.loader.plist"
        req_plist = prefs_dir / "com.iosdecrypthub.updater.request.plist"
        state_plist = prefs_dir / "com.iosdecrypthub.updater.state.plist"
        lock_plist = prefs_dir / "com.iosdecrypthub.updated.lock"
        jb_state_plist = jb_log_dir / "com.iosdecrypthub.updater.state.plist"
        jb_lock_plist = jb_log_dir / "com.iosdecrypthub.updated.lock"
        engine_state = engine_dir / "state.plist"
        for f in (
            sock, db_file, cache_file, log_updated, log_sessions,
            loader_plist, req_plist, state_plist, lock_plist,
            jb_state_plist, jb_lock_plist, engine_state,
            engine_dir / "decrypt_helper.dylib", engine_dir / "IOSDecryptHubUpdated", engine_dir / "version.plist",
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
            # Transient EIO on first bootstrap triggers sleep 1 + retry bootstrap
            assert sum(1 for c in calls if c.startswith("launchctl bootstrap system ") and c.endswith("sessions.plist")) == 2, calls
            assert "killall -9 IOSDecryptHubManager" in calls, calls
            assert any(c.startswith("uicache -p ") and c.endswith("/Applications/IOSDecryptHubManager.app") for c in calls), calls
            assert db_file.exists() and loader_plist.exists()
            print("PASS package_lifecycle_install")
            return

        if mode in ("remove", "upgrade"):
            r1 = subprocess.run([bash, str(prerm_script), mode], env=env, capture_output=True, text=True)
            assert r1.returncode == 0, f"prerm {mode} failed: {r1.stderr}"
        r2 = subprocess.run([bash, str(postrm_script), mode], env=env, capture_output=True, text=True)
        assert r2.returncode == 0, f"postrm {mode} failed: {r2.stderr}"

        calls = calls_log.read_text("utf-8").splitlines() if calls_log.exists() else []

        if mode == "upgrade":
            assert db_file.exists() and loader_plist.exists() and sock.exists()
            assert not any(c.startswith("uicache -u") for c in calls)
            assert not any(c.startswith("killall ") for c in calls)
        elif mode == "remove":
            assert "launchctl bootout system/com.iosdecrypthub.updated" in calls, calls
            assert "launchctl bootout system/com.iosdecrypthub.sessions" in calls, calls
            assert "killall -9 IOSDecryptHubManager" in calls, calls
            # uicache -u runs in prerm (before .app deletion) AND postrm
            assert sum(1 for c in calls if c.startswith("uicache -u ") and c.endswith("/Applications/IOSDecryptHubManager.app")) == 2, calls
            assert not sock.exists()
            assert not cache_dir.exists()
            assert not log_updated.exists()
            assert not log_sessions.exists()
            assert not lock_plist.exists()
            assert not jb_lock_plist.exists()
            assert db_file.exists(), "remove must preserve user DB for reinstall/upgrade"
            assert loader_plist.exists(), "remove must preserve scope preferences"
        elif mode == "purge":
            assert any(c.startswith("uicache -u ") for c in calls), calls
            for gone in (sock, cache_dir, log_updated, log_sessions, db_dir, engine_dir, loader_plist, req_plist, state_plist, lock_plist, jb_state_plist, jb_lock_plist):
                assert not gone.exists(), f"purge left behind: {gone}"
        print(f"PASS package_lifecycle_{mode}")


for scenario in ("install", "upgrade", "remove", "purge"):
    run_case(scenario)
print("SUMMARY package_lifecycle pass=4 fail=0")

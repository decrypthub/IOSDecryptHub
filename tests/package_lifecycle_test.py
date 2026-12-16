"""Run exact DEBIAN/prerm and DEBIAN/postrm blocks from build_deb.sh in private filesystem fixtures."""
from pathlib import Path
import argparse, os, re, subprocess, tempfile

parser = argparse.ArgumentParser()
parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent)
args = parser.parse_args()

source = (args.root / "build_deb.sh").read_text("utf-8")


def extract_heredoc(marker: str, sentinel: str) -> str:
    start = source.index(marker)
    nl = source.index("\n", start) + 1
    end = source.index(f"\n{sentinel}\n", nl)
    return source[nl:end]


prerm_tmpl = extract_heredoc('cat > "$STAGE/DEBIAN/prerm" << PRERM', "PRERM")
postrm_tmpl = extract_heredoc('cat > "$STAGE/DEBIAN/postrm" << POSTRM', "POSTRM")
bash = r"C:\Program Files\Git\bin\bash.exe" if os.name == "nt" else "/bin/sh"


def render(script: str, root: Path, prefix: Path) -> str:
    rendered = script.replace("\\$", "$")
    rendered = rendered.replace("${PREFIX}", prefix.as_posix())
    rendered = rendered.replace("$APP_NAME", "IOSDecryptHubManager")
    rendered = rendered.replace("/private/var/run/idhjd-v1.sock", (root / "private/var/run/idhjd-v1.sock").as_posix())
    rendered = rendered.replace("/private/var/db/idhjd-v1", (root / "private/var/db/idhjd-v1").as_posix())
    rendered = rendered.replace("/var/mobile", (root / "var/mobile").as_posix())
    rendered = rendered.replace("/var/log/iosdecrypthub-updated.log", (root / "var/log/iosdecrypthub-updated.log").as_posix())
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

        for tool in ("launchctl", "uicache"):
            stub = fake_bin / tool
            stub.write_text(
                f"#!/bin/sh\necho \"{tool} $*\" >> \"{calls_log.as_posix()}\"\nexit 0\n",
                encoding="utf-8",
                newline="\n",
            )
            os.chmod(stub, 0o755)

        engine_dir = prefix / "usr/lib/IOSDecryptHub"
        db_dir = root / "private/var/db/idhjd-v1"
        run_dir = root / "private/var/run"
        cache_dir = root / "var/mobile/Library/Caches/com.iosdecrypthub"
        prefs_dir = root / "var/mobile/Library/Preferences"
        log_dir = root / "var/log"
        for d in (engine_dir, db_dir, run_dir, cache_dir, prefs_dir, log_dir):
            d.mkdir(parents=True, exist_ok=True)

        sock = run_dir / "idhjd-v1.sock"
        db_file = db_dir / "sessions.sqlite3"
        cache_file = cache_dir / "updater.request.plist"
        log_file = log_dir / "iosdecrypthub-updated.log"
        loader_plist = prefs_dir / "com.iosdecrypthub.loader.plist"
        req_plist = prefs_dir / "com.iosdecrypthub.updater.request.plist"
        engine_state = engine_dir / "state.plist"
        for f in (sock, db_file, cache_file, log_file, loader_plist, req_plist, engine_state):
            f.write_bytes(b"fixture\n")

        env = os.environ.copy()
        env["PATH"] = f"{fake_bin.as_posix()}{os.pathsep}{env.get('PATH', '')}"

        prerm_script = root / "prerm.sh"
        postrm_script = root / "postrm.sh"
        prerm_script.write_text(render(prerm_tmpl, root, prefix), encoding="utf-8", newline="\n")
        postrm_script.write_text(render(postrm_tmpl, root, prefix), encoding="utf-8", newline="\n")

        if mode in ("remove", "upgrade"):
            r1 = subprocess.run([bash, str(prerm_script), mode], env=env, capture_output=True, text=True)
            assert r1.returncode == 0, f"prerm {mode} failed: {r1.stderr}"
        r2 = subprocess.run([bash, str(postrm_script), mode], env=env, capture_output=True, text=True)
        assert r2.returncode == 0, f"postrm {mode} failed: {r2.stderr}"

        calls = calls_log.read_text("utf-8").splitlines() if calls_log.exists() else []

        if mode == "upgrade":
            # Upgrade must not bootout prematurely, drop user DB/scope, or remove caches unexpectedly
            assert db_file.exists() and loader_plist.exists() and sock.exists()
            assert not any(c.startswith("uicache -u") for c in calls)
        elif mode == "remove":
            # Remove stops both daemons by label, clears Home Screen icon + temp cache/log/sock, keeps DB & scope
            assert any("launchctl bootout system/com.iosdecrypthub.updated" == c for c in calls), calls
            assert any("launchctl bootout system/com.iosdecrypthub.sessions" == c for c in calls), calls
            assert any(c.startswith("uicache -u ") and c.endswith("/Applications/IOSDecryptHubManager.app") for c in calls), calls
            assert not sock.exists()
            assert not cache_dir.exists()
            assert not log_file.exists()
            assert db_file.exists(), "remove must preserve user DB for reinstall/upgrade"
            assert loader_plist.exists(), "remove must preserve scope preferences"
        elif mode == "purge":
            # Purge removes everything cleanly including DB, scope, caches, logs, and Home Screen icon
            assert any(c.startswith("uicache -u ") for c in calls), calls
            assert not sock.exists()
            assert not cache_dir.exists()
            assert not log_file.exists()
            assert not db_dir.exists()
            assert not engine_dir.exists()
            assert not loader_plist.exists()
            assert not req_plist.exists()
        print(f"PASS package_lifecycle_{mode}")


for scenario in ("upgrade", "remove", "purge"):
    run_case(scenario)
print("SUMMARY package_lifecycle pass=3 fail=0")

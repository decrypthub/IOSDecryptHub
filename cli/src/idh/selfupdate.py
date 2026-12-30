"""idh self-update: dual-package (ios-decrypt-hub + decrypthub-vmp-core) PyPI/mirror check & upgrade."""

from __future__ import annotations

import contextlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.request
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from . import __version__
from .settings import load_settings, settings_path, update_settings

PYPI_JSON_URL = "https://pypi.org/pypi/ios-decrypt-hub/json"
PACKAGE_NAME = "ios-decrypt-hub"
CORE_PACKAGE_NAME = "decrypthub-vmp-core"

try:
    from decrypthub_vmp_core import pkg_updater as _core_updater  # type: ignore[attr-defined]
except Exception:  # pragma: no cover - backward-compatible with older decrypthub-vmp-core < 0.4.0
    _core_updater = None

_FALLBACK_SOURCES = (
    "https://pypi.org/pypi/{package}/json",
    "https://pypi.tuna.tsinghua.edu.cn/simple/{package}/",
    "https://mirrors.aliyun.com/pypi/simple/{package}/",
)
_PEP503_RE = re.compile(
    r"(?:^|[\s/>\"'=])([a-z0-9][a-z0-9._-]*?)-(\d+\.\d+(?:\.\d+)*)(?:-py\d|\.tar\.gz|\.whl)",
    re.IGNORECASE | re.MULTILINE,
)


def current_vmp_core_version() -> str:
    try:
        from decrypthub_vmp_core import __version__ as core_ver
        return str(core_ver)
    except Exception:
        return "0.0.0"


def version_tuple(value: str) -> tuple[int, ...]:
    """Convert a version string to a comparable integer tuple.

    This intentionally avoids a runtime dependency on packaging. Pre-release
    suffixes (``0.7.0rc1``) are treated as the numeric part, which is enough
    for the PyPI stable releases idh publishes.
    """

    numbers = [int(part) for part in re.findall(r"\d+", value or "")]
    return tuple(numbers) if numbers else (0,)


def is_newer(latest: str, current: str) -> bool:
    left = version_tuple(latest)
    right = version_tuple(current)
    length = max(len(left), len(right))
    left = left + (0,) * (length - len(left))
    right = right + (0,) * (length - len(right))
    return left > right


def _fetch_package_version(package: str, timeout: float = 5.0) -> str | None:
    if _core_updater is not None and hasattr(_core_updater, "fetch_latest_package_version"):
        return _core_updater.fetch_latest_package_version(package, timeout=timeout)
    want = re.sub(r"[-_.]+", "_", package.strip().lower())
    for tmpl in _FALLBACK_SOURCES:
        url = tmpl.format(package=package)
        try:
            req = urllib.request.Request(
                url,
                headers={"Accept": "application/vnd.pypi.simple.v1+json, application/json;q=0.9, text/html;q=0.8"},
            )
            with urllib.request.urlopen(req, timeout=timeout) as response:
                raw = response.read().decode("utf-8", "replace")
        except Exception:  # noqa: BLE001
            continue
        text = raw.strip()
        if text.startswith("{"):
            try:
                payload = json.loads(text)
            except json.JSONDecodeError:
                payload = None
            if isinstance(payload, dict):
                info = payload.get("info")
                if isinstance(info, dict) and isinstance(info.get("version"), str) and info["version"]:
                    return info["version"].strip()
                files = payload.get("files")
                if isinstance(files, list):
                    text = "\n".join(str(f.get("filename") or "") for f in files if isinstance(f, dict))
        best: str | None = None
        for m in _PEP503_RE.finditer(text):
            if re.sub(r"[-_.]+", "_", m.group(1).lower()) == want:
                if best is None or is_newer(m.group(2), best):
                    best = m.group(2)
        if best:
            return best
    return None


def latest_pypi_version(timeout: float = 5.0) -> str | None:
    return _fetch_package_version(PACKAGE_NAME, timeout=timeout)


def latest_vmp_core_version(timeout: float = 5.0) -> str | None:
    return _fetch_package_version(CORE_PACKAGE_NAME, timeout=timeout)


_DEFAULT_LATEST_PYPI = latest_pypi_version
_DEFAULT_LATEST_CORE = latest_vmp_core_version


def detect_install_method() -> str:
    override = os.environ.get("IDH_INSTALL_METHOD")
    if override:
        return override.strip().casefold()
    candidates = [Path(sys.executable).resolve()]
    script = shutil.which("idh")
    if script:
        candidates.append(Path(script).resolve())
    for candidate in candidates:
        text = str(candidate).casefold()
        if "uv" in text and "tools" in text:
            return "uv"
        if "pipx" in text and "venvs" in text:
            return "pipx"
        if "pipx" in text:
            return "pipx"
    return "pip"


def upgrade_commands(method: str, *, upgrade_core: bool = True) -> list[list[str]]:
    if _core_updater is not None and hasattr(_core_updater, "build_dual_upgrade_commands"):
        return _core_updater.build_dual_upgrade_commands(
            method,
            PACKAGE_NAME,
            upgrade_core=upgrade_core,
            core_package=CORE_PACKAGE_NAME,
            python_executable=sys.executable,
        )
    if method == "uv":
        cmd = ["uv", "tool", "upgrade", PACKAGE_NAME]
        if upgrade_core:
            cmd.extend(["--reinstall-package", CORE_PACKAGE_NAME])
        return [cmd]
    if method == "pipx":
        cmds = [["pipx", "upgrade", PACKAGE_NAME]]
        if upgrade_core:
            cmds.append(["pipx", "runpip", PACKAGE_NAME, "install", "--upgrade", CORE_PACKAGE_NAME])
        return cmds
    pkgs = [PACKAGE_NAME, CORE_PACKAGE_NAME] if upgrade_core else [PACKAGE_NAME]
    return [[sys.executable, "-m", "pip", "install", "--upgrade", *pkgs]]


def upgrade_command(method: str) -> list[str]:
    return upgrade_commands(method, upgrade_core=True)[0]


def run_upgrade(method: str, *, capture: bool = True, upgrade_core: bool = True) -> tuple[bool, str]:
    commands = upgrade_commands(method, upgrade_core=upgrade_core)
    outputs: list[str] = []
    for command in commands:
        try:
            result = subprocess.run(
                command,
                check=False,
                capture_output=capture,
                text=True,
            )
        except OSError as exc:
            return False, str(exc)
        if capture:
            out = ((result.stdout or "") + (result.stderr or "")).strip()
            if out:
                outputs.append(out)
        if result.returncode != 0:
            return False, "\n".join(outputs).strip() or f"command failed: {' '.join(command)}"
    return True, "\n".join(outputs).strip()


@contextlib.contextmanager
def _update_lock() -> Iterator[bool]:
    """Best-effort inter-process lock so two idh invocations do not upgrade together."""

    lock_path = settings_path().with_suffix(".update.lock")
    try:
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        handle = open(lock_path, "w", encoding="utf-8")  # noqa: SIM115 - held across yield
    except OSError:
        yield True
        return
    with handle:
        try:
            import fcntl

            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            lock_backend = "fcntl"
        except ImportError:
            try:
                import msvcrt

                handle.seek(0)
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
                lock_backend = "msvcrt"
            except (ImportError, OSError):
                yield False
                return
        except OSError:
            yield False
            return
        try:
            yield True
        finally:
            try:
                if lock_backend == "fcntl":
                    fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
                elif lock_backend == "msvcrt":
                    handle.seek(0)
                    msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
            except OSError:
                pass


def cached_update_status() -> dict[str, Any]:
    """Return non-blocking update visibility from local settings without network I/O."""

    settings = load_settings()
    latest = str(settings.get("last_update_version") or "").strip() or None
    if latest and is_newer(__version__, latest):
        latest = __version__
    return {
        "current": __version__,
        "latest": latest,
        "updateAvailable": bool(latest and is_newer(latest, __version__)),
        "autoUpdate": bool(settings.get("auto_update", True)),
    }


def cached_full_update_status() -> dict[str, Any]:
    """Return non-blocking dual-package (CLI + decrypthub-vmp-core) cached update state."""
    settings = load_settings()
    cli_latest = str(settings.get("last_update_version") or "").strip() or None
    if cli_latest and is_newer(__version__, cli_latest):
        cli_latest = __version__
    core_cur = current_vmp_core_version()
    core_latest = str(settings.get("last_vmp_core_version") or "").strip() or None
    if core_latest and is_newer(core_cur, core_latest):
        core_latest = core_cur
    cli_avail = bool(cli_latest and is_newer(cli_latest, __version__))
    core_avail = bool(core_latest and is_newer(core_latest, core_cur))
    return {
        "cli": {"name": PACKAGE_NAME, "current": __version__, "latest": cli_latest, "updateAvailable": cli_avail},
        "vmpCore": {"name": CORE_PACKAGE_NAME, "current": core_cur, "latest": core_latest, "updateAvailable": core_avail},
        "anyUpdateAvailable": bool(cli_avail or core_avail),
        "autoUpdate": bool(settings.get("auto_update", True)),
    }


def mcp_update_notice(*, device_version: str | None = None) -> dict[str, Any] | None:
    """Build a zero-network structured `updateNotice` for MCP `initialize` / `idh_quick_triage`."""
    st = cached_full_update_status()
    cli_st = st["cli"]
    core_st = st["vmpCore"]
    if _core_updater is not None and hasattr(_core_updater, "build_mcp_update_notice"):
        notice = _core_updater.build_mcp_update_notice(
            cli_name="idh",
            cli_version=cli_st["current"],
            core_version=core_st["current"],
            cached_cli_latest=cli_st["latest"],
            cached_core_latest=core_st["latest"],
            device_version=device_version,
        )
        # Also detect phone plugin > PC CLI minor/major jump even before PyPI cache refreshes
        if notice is None and device_version and is_newer(device_version, cli_st["current"]):
            return {
                "updateAvailable": True,
                "cli": cli_st,
                "vmpCore": core_st,
                "deviceVersion": device_version,
                "versionSkew": "cli_behind_device",
                "summary": (
                    f"iOS plugin ({device_version}) is newer than PC idh CLI ({cli_st['current']}); "
                    "run `idh update` to pull matching CLI & decrypthub-vmp-core capabilities."
                ),
                "recommendedCommands": ["idh update"],
            }
        if notice is not None and device_version and is_newer(device_version, cli_st["current"]) and "versionSkew" not in notice:
            notice["versionSkew"] = "cli_behind_device"
        return notice

    cli_behind = bool(device_version and is_newer(device_version, cli_st["current"]))
    if not (cli_st["updateAvailable"] or core_st["updateAvailable"] or cli_behind):
        return None
    parts: list[str] = []
    if cli_st["updateAvailable"]:
        parts.append(f"idh CLI {cli_st['current']} -> {cli_st['latest']}")
    if core_st["updateAvailable"]:
        parts.append(f"{CORE_PACKAGE_NAME} {core_st['current']} -> {core_st['latest']}")
    if cli_behind:
        parts.append(f"iOS plugin ({device_version}) is newer than PC idh CLI ({cli_st['current']})")
    return {
        "updateAvailable": True,
        "cli": cli_st,
        "vmpCore": core_st,
        **({"deviceVersion": device_version} if device_version else {}),
        **({"versionSkew": "cli_behind_device"} if cli_behind else {}),
        "summary": "Update available: " + "; ".join(parts) + ". Run `idh update`.",
        "recommendedCommands": ["idh update"],
    }


def _should_query_core() -> bool:
    # Avoid unexpected live network requests in unit tests that only monkeypatch `latest_pypi_version`.
    if latest_pypi_version is not _DEFAULT_LATEST_PYPI and latest_vmp_core_version is _DEFAULT_LATEST_CORE:
        return False
    return True


def check_for_update(timeout: float = 5.0) -> dict[str, Any]:
    latest = latest_pypi_version(timeout=timeout)
    core_cur = current_vmp_core_version()
    core_latest = latest_vmp_core_version(timeout=timeout) if _should_query_core() else None
    changes: dict[str, Any] = {}
    if latest:
        changes["last_update_check"] = time.time()
        changes["last_update_version"] = latest
    if core_latest:
        changes["last_update_check"] = time.time()
        changes["last_vmp_core_version"] = core_latest
    if changes:
        with contextlib.suppress(OSError):
            update_settings(**changes)
    cli_avail = bool(latest and is_newer(latest, __version__))
    core_avail = bool(core_latest and is_newer(core_latest, core_cur))
    return {
        "current": __version__,
        "latest": latest,
        "update_available": cli_avail,
        "core_current": core_cur,
        "core_latest": core_latest,
        "core_update_available": core_avail,
        "any_update_available": bool(cli_avail or core_avail),
    }


def maybe_auto_update(
    *,
    force: bool = False,
    allow_upgrade: bool = True,
    stream: Any = None,
) -> dict[str, Any]:
    """Check PyPI/mirrors on a throttle and optionally upgrade both idh and decrypthub-vmp-core."""

    if stream is None:
        stream = sys.stderr
    settings = load_settings()
    if not settings.get("auto_update", True) and not force:
        return {"status": "disabled"}
    now = time.time()
    last_check = float(settings.get("last_update_check") or 0.0)
    interval = float(settings.get("update_interval") or 0.0)
    if not force and last_check and now - last_check < interval:
        return {"status": "throttled", "last_check": last_check}

    latest = latest_pypi_version()
    core_cur = current_vmp_core_version()
    core_latest = latest_vmp_core_version() if _should_query_core() else None
    if not latest and not core_latest:
        return {"status": "network-error"}
    changes: dict[str, Any] = {"last_update_check": now}
    if latest:
        changes["last_update_version"] = latest
    if core_latest:
        changes["last_vmp_core_version"] = core_latest
    update_settings(**changes)

    cli_avail = bool(latest and is_newer(latest, __version__))
    core_avail = bool(core_latest and is_newer(core_latest, core_cur))
    if not cli_avail and not core_avail:
        return {
            "status": "up-to-date",
            "current": __version__,
            "latest": latest,
            "core_current": core_cur,
            "core_latest": core_latest,
        }

    if cli_avail:
        print(f"idh: new version available: {__version__} -> {latest}", file=stream)
    if core_avail:
        print(f"idh: new {CORE_PACKAGE_NAME} available: {core_cur} -> {core_latest}", file=stream)
    if not allow_upgrade:
        return {
            "status": "available",
            "current": __version__,
            "latest": latest,
            "core_current": core_cur,
            "core_latest": core_latest,
        }

    with _update_lock() as locked:
        if not locked:
            return {"status": "locked", "current": __version__, "latest": latest}
        method = detect_install_method()
        ok, output = run_upgrade(method)
    if ok:
        target_label = latest if cli_avail else f"{CORE_PACKAGE_NAME} {core_latest}"
        print(f"idh: upgraded to {target_label}; restart idh to use it", file=stream)
        return {
            "status": "upgraded",
            "current": __version__,
            "latest": latest,
            "core_current": core_cur,
            "core_latest": core_latest,
            "method": method,
        }
    print(f"idh: auto-update failed ({method}): {output}", file=stream)
    return {
        "status": "failed",
        "current": __version__,
        "latest": latest,
        "core_current": core_cur,
        "core_latest": core_latest,
        "method": method,
        "error": output,
    }

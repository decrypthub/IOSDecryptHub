from __future__ import annotations

from idh import __version__, selfupdate
from idh.selfupdate import detect_install_method, is_newer, version_tuple


def test_version_compare() -> None:
    assert version_tuple("0.7.0") == (0, 7, 0)
    assert is_newer("0.7.0", "0.6.9") is True
    assert is_newer("0.6.0", "0.6.0") is False
    assert is_newer("0.10.0", "0.9.9") is True


def test_detect_install_method_env(monkeypatch) -> None:
    monkeypatch.setenv("IDH_INSTALL_METHOD", "uv")
    assert detect_install_method() == "uv"
    monkeypatch.setenv("IDH_INSTALL_METHOD", "pipx")
    assert detect_install_method() == "pipx"


def test_maybe_auto_update_disabled(monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("IDH_SETTINGS_PATH", str(tmp_path / "settings.json"))
    monkeypatch.setenv("IDH_AUTO_UPDATE", "off")
    result = selfupdate.maybe_auto_update()
    assert result["status"] == "disabled"


def test_maybe_auto_update_up_to_date(monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("IDH_SETTINGS_PATH", str(tmp_path / "settings.json"))
    monkeypatch.setattr(selfupdate, "latest_pypi_version", lambda timeout=5.0: __version__)
    result = selfupdate.maybe_auto_update(force=True)
    assert result["status"] == "up-to-date"


def test_maybe_auto_update_upgrades(monkeypatch, tmp_path, capsys) -> None:
    monkeypatch.setenv("IDH_SETTINGS_PATH", str(tmp_path / "settings.json"))
    monkeypatch.setenv("IDH_INSTALL_METHOD", "uv")
    monkeypatch.setattr(selfupdate, "latest_pypi_version", lambda timeout=5.0: "9.9.9")
    calls: list[str] = []

    def fake_upgrade(method: str, *, capture: bool = True):
        calls.append(method)
        return True, "ok"

    monkeypatch.setattr(selfupdate, "run_upgrade", fake_upgrade)
    result = selfupdate.maybe_auto_update(force=True)
    assert result["status"] == "upgraded"
    assert calls == ["uv"]
    assert "new version available" in capsys.readouterr().err


def test_cached_update_status_reads_settings_without_network(monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("IDH_SETTINGS_PATH", str(tmp_path / "settings.json"))
    from idh.settings import update_settings
    update_settings(last_update_version="9.9.9", auto_update=True)
    cached = selfupdate.cached_update_status()
    assert cached == {
        "current": __version__,
        "latest": "9.9.9",
        "updateAvailable": True,
        "autoUpdate": True,
    }


def test_dual_package_upgrade_commands_include_vmp_core() -> None:
    assert selfupdate.upgrade_commands("uv") == [
        ["uv", "tool", "upgrade", "ios-decrypt-hub", "--reinstall-package", "decrypthub-vmp-core"]
    ]
    assert selfupdate.upgrade_commands("pipx") == [
        ["pipx", "upgrade", "ios-decrypt-hub"],
        ["pipx", "runpip", "ios-decrypt-hub", "install", "--upgrade", "decrypthub-vmp-core"],
    ]
    pip_cmd = selfupdate.upgrade_commands("pip")[0]
    assert "ios-decrypt-hub" in pip_cmd and "decrypthub-vmp-core" in pip_cmd


def test_maybe_auto_update_triggers_on_vmp_core_only_update(monkeypatch, tmp_path, capsys) -> None:
    monkeypatch.setenv("IDH_SETTINGS_PATH", str(tmp_path / "settings.json"))
    monkeypatch.setenv("IDH_INSTALL_METHOD", "uv")
    monkeypatch.setattr(selfupdate, "latest_pypi_version", lambda timeout=5.0: __version__)
    monkeypatch.setattr(selfupdate, "latest_vmp_core_version", lambda timeout=5.0: "9.9.9")
    calls: list[str] = []
    monkeypatch.setattr(selfupdate, "run_upgrade", lambda method, *, capture=True, upgrade_core=True: (calls.append(method) or True, "ok"))
    result = selfupdate.maybe_auto_update(force=True)
    assert result["status"] == "upgraded"
    assert calls == ["uv"]
    assert "decrypthub-vmp-core" in capsys.readouterr().err


def test_mcp_update_notice_surfaces_core_and_device_skew(monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("IDH_SETTINGS_PATH", str(tmp_path / "settings.json"))
    from idh.settings import update_settings
    # Clean state -> None
    assert selfupdate.mcp_update_notice() is None
    # Phone plugin newer than CLI -> cli_behind_device
    skew = selfupdate.mcp_update_notice(device_version="9.9.9")
    assert skew is not None
    assert skew["versionSkew"] == "cli_behind_device"
    assert "idh update" in skew["recommendedCommands"]
    # Cached vmp-core update -> notice appears without network
    update_settings(last_vmp_core_version="9.9.9")
    notice = selfupdate.mcp_update_notice()
    assert notice is not None
    assert notice["vmpCore"]["updateAvailable"] is True
    assert "decrypthub-vmp-core" in notice["summary"]

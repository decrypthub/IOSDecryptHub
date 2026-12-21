"""Authoritative local paths shared by the two configuration stores."""
from __future__ import annotations

import os
from pathlib import Path

CONFIG_PATH_ENV = "IDH_CONFIG_PATH"
SETTINGS_PATH_ENV = "IDH_SETTINGS_PATH"

def config_path() -> Path:
    override = os.environ.get(CONFIG_PATH_ENV)
    if override:
        return Path(override).expanduser()
    xdg = os.environ.get("XDG_CONFIG_HOME")
    root = Path(xdg).expanduser() if xdg else Path.home() / ".config"
    return root / "idh" / "connections.json"


def settings_path() -> Path:
    override = os.environ.get(SETTINGS_PATH_ENV)
    if override:
        return Path(override).expanduser()
    xdg = os.environ.get("XDG_CONFIG_HOME")
    root = Path(xdg).expanduser() if xdg else Path.home() / ".config"
    return root / "idh" / "settings.json"


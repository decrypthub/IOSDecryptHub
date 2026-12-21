"""Persistent manual endpoint configuration."""

from __future__ import annotations

import json
import inspect
from functools import wraps
import os
import tempfile
from dataclasses import replace
from collections.abc import Iterable
from pathlib import Path

from .models import AppEndpoint
from .device_identity import connection_label
from .configuration_io import locked_paths, recover_pending
from .configuration_paths import config_path, settings_path, CONFIG_PATH_ENV

CONFIG_VERSION = 2
_KINDS = {"app", "device"}



def _serialized_write(function):
    signature = inspect.signature(function)
    @wraps(function)
    def call(*args, **kwargs):
        values = signature.bind(*args, **kwargs).arguments
        target = Path(values.get("path") or values.get("target") or config_path())
        if target.absolute() == config_path().absolute():
            with locked_paths((target, settings_path())):
                recover_pending(target, settings_path())
                return function(*args, **kwargs)
        with locked_paths((target,)):
            return function(*args, **kwargs)
    return call


def _matches_connection(endpoint: AppEndpoint, value: str) -> bool:
    supplied = AppEndpoint.from_url(value)
    if not supplied.properties.get("input_path"):
        return endpoint.base_url.casefold() == supplied.base_url.casefold()
    if endpoint.kind == "device":
        return value.rstrip("/").casefold() == endpoint.connection_id.casefold()
    return supplied.connection_id.casefold() == endpoint.connection_id.casefold()


def _saved_url(endpoint: AppEndpoint) -> str:
    if endpoint.kind is None and "input_path" in endpoint.properties:
        return endpoint.base_url + endpoint.properties["input_path"]
    return endpoint.connection_id


def _validate_selection(data: dict, endpoints: list[AppEndpoint]) -> None:
    selected = data.get("selected")
    if selected and (not isinstance(selected, str) or not any(e.connection_id.casefold() == selected.casefold() for e in endpoints)):
        raise ValueError("connection config selected identity is not current; original file preserved")


def load_saved_endpoints(path: Path | None = None) -> list[AppEndpoint]:
    target = path or config_path()
    if target.absolute() == config_path().absolute():
        recover_pending(target, settings_path())
    if not target.exists():
        return []
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"cannot read connection config {target}: {exc}") from exc
    version = data.get("version") if isinstance(data, dict) else None
    if type(version) is not int or version != CONFIG_VERSION:
        raise ValueError(f"unsupported connection config format: {target}")
    values = data.get("endpoints")
    if not isinstance(values, list):
        raise ValueError(f"connection config endpoints must be an array: {target}")
    try:
        loaded: list[AppEndpoint] = []
        for item in values:
            url = item.get("url") if isinstance(item, dict) else None
            if not isinstance(url, str):
                raise ValueError(
                    f"connection config endpoints must be objects with a url: {target}"
                )
            kind = item.get("kind")
            if kind is not None and kind not in _KINDS:
                raise ValueError(f"connection config has an unknown kind: {target}")
            endpoint = AppEndpoint.from_url(url).with_kind(kind if isinstance(kind, str) else None)
            if kind == "device" and url.rstrip("/").casefold() != endpoint.device_url.casefold():
                raise ValueError("device connection configuration must use /api/device")
            # USB 条目的 loopback 转发口每次重新挂载都会变，只有记住 udid 才能在下次启动
            # 重新拉起转发（resolve_endpoint 靠 properties["usb_udid"] 判断）。
            usb = item.get("usb")
            if isinstance(usb, str) and usb:
                endpoint = endpoint.with_properties({"transport": "usb", "usb_udid": usb})
            if "label" in item:
                endpoint = endpoint.with_properties({"display_name": connection_label(item["label"])})
            loaded.append(endpoint)
        _validate_selection(data, loaded)
        return loaded
    except ValueError as exc:
        if str(exc).startswith("connection config"):
            raise
        raise ValueError(f"connection config contains an invalid address: {exc}") from exc


@_serialized_write
def save_endpoint(endpoint: AppEndpoint, path: Path | None = None) -> bool:
    target = path or config_path()
    existing = load_saved_endpoints(target)
    canonical = endpoint.connection_id.casefold()
    if endpoint.kind in _KINDS and any(item.kind in _KINDS and item.kind != endpoint.kind
            and item.base_url.casefold() == endpoint.base_url.casefold() for item in existing):
        raise ValueError("connection product kind changed; explicit connection removal is required")
    updated: list[AppEndpoint] = []
    found = False
    changed = False
    selected = load_selected(target)
    for item in existing:
        current_discovery = (item.base_url.casefold() == endpoint.base_url.casefold()
            and ((item.kind is None and not item.properties.get("input_path"))
                 or (endpoint.kind is None and not endpoint.properties.get("input_path"))))
        if item.connection_id.casefold() != canonical and not current_discovery:
            updated.append(item)
            continue
        found = True
        kind = endpoint.kind if endpoint.kind in _KINDS else item.kind
        if kind != item.kind:
            changed = True
            old_id = item.connection_id
            item = item.with_kind(kind)
            if selected and selected.casefold() == old_id.casefold():
                selected = item.connection_id
        updated.append(item)
    if not found:
        updated.append(endpoint)
        changed = True
    if not changed:
        return False
    _write_endpoints(updated, target, selected=selected)
    return True


@_serialized_write
def remove_endpoint(value: str, path: Path | None = None) -> bool:
    target = path or config_path()
    existing = load_saved_endpoints(target)
    remaining = [item for item in existing if not _matches_connection(item, value)]
    if len(remaining) == len(existing):
        return False
    selected = load_selected(target)
    removed_selection = selected and not any(e.connection_id.casefold() == selected.casefold() for e in remaining)
    _write_endpoints(remaining, target, selected="" if removed_selection else None)
    return True


@_serialized_write
def replace_endpoint(
    value: str, endpoint: AppEndpoint, path: Path | None = None
) -> bool:
    """Swap one saved address for another in a single atomic write.

    USB endpoints get a fresh loopback forwarder port on every re-attach, so a saved
    address can go stale while the device is still connected. Rewriting the entry
    (instead of remove-then-save) keeps the file consistent and carries the
    ``selected`` pointer over to the new address.
    """
    target = path or config_path()
    existing = load_saved_endpoints(target)
    original = next((item for item in existing if _matches_connection(item, value)), None)
    if original is None:
        return False
    if original.kind in _KINDS and endpoint.kind in _KINDS and original.kind != endpoint.kind:
        raise ValueError("connection product kind changed; original connection preserved")
    canonical = original.connection_id.casefold()
    updated: list[AppEndpoint] = []
    seen: set[str] = set()
    for item in existing:
        if item.connection_id.casefold() == canonical:
            # 与 save_endpoint 同一规则：地址一定换新；新条目没带可信 kind 时继承旧的
            candidate = endpoint if endpoint.kind in _KINDS else endpoint.with_kind(item.kind)
            if not candidate.properties.get("display_name") and item.properties.get("display_name"):
                candidate = candidate.with_properties({"display_name": item.properties["display_name"]})
        else:
            candidate = item
        key = candidate.connection_id.casefold()
        if key in seen:
            # 旧地址与新地址同时存在时只保留一条
            continue
        seen.add(key)
        updated.append(candidate)
    old_selected = load_selected(target)
    selected = endpoint.connection_id if old_selected and old_selected.casefold() == canonical else None
    _write_endpoints(updated, target, selected=selected)
    return True


@_serialized_write
def rename_endpoint(value: str, label: object, path: Path | None = None, *, registered: AppEndpoint | None = None) -> bool:
    """Rename this PC connection only; blank clears its label, without changing its route."""
    name = connection_label(label)
    target = path or config_path()
    existing = load_saved_endpoints(target)
    updated = []
    found = False
    for entry in existing:
        if _matches_connection(entry, value):
            properties = dict(entry.properties)
            properties.pop("display_name", None)
            if name:
                properties["display_name"] = name
            entry = replace(entry, properties=properties)
            found = True
        updated.append(entry)
    if not found and registered is not None and _matches_connection(registered, value):
        properties = dict(registered.properties)
        properties.pop("display_name", None)
        if name:
            properties["display_name"] = name
        updated.append(replace(registered, properties=properties))
        found = True
    if found:
        _write_endpoints(updated, target)
    return found


@_serialized_write
def clear_endpoints(path: Path | None = None) -> int:
    target = path or config_path()
    existing = load_saved_endpoints(target)
    if existing or target.exists():
        _write_endpoints([], target)
    return len(existing)


def load_selected(path: Path | None = None) -> str | None:
    target = path or config_path()
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return None
    selected = data.get("selected") if isinstance(data, dict) else None
    return selected if isinstance(selected, str) and selected else None


@_serialized_write
def save_selected(value: str, path: Path | None = None) -> None:
    target = path or config_path()
    endpoints = load_saved_endpoints(target)
    _validate_selection({"selected": value}, endpoints)
    _write_endpoints(endpoints, target, selected=value)


@_serialized_write
def _write_endpoints(
    endpoints: Iterable[AppEndpoint], target: Path, *, selected: str | None = None
) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    if selected is None and target.exists():
        # 其它写路径不改当前选中，读旧文件保留
        try:
            data = json.loads(target.read_text(encoding="utf-8"))
            if isinstance(data, dict) and isinstance(data.get("selected"), str):
                selected = data["selected"]
        except (OSError, UnicodeError, json.JSONDecodeError):
            pass
    items = sorted(endpoints, key=lambda item: item.connection_id.casefold())
    payload: dict[str, object] = {
        "version": CONFIG_VERSION,
        "endpoints": [
            {"url": _saved_url(item),
             **({"kind": item.kind} if item.kind else {}),
             **({"usb": item.properties["usb_udid"]} if item.properties.get("usb_udid") else {}),
             **({"label": item.properties["display_name"]} if item.properties.get("display_name") else {})}
            for item in items],
    }
    if selected and any(item.connection_id.casefold() == selected.casefold() for item in items):
        payload["selected"] = selected
    fd, temporary = tempfile.mkstemp(prefix=f".{target.name}.", dir=target.parent, text=True)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, 0o600)
        os.replace(temporary, target)
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass

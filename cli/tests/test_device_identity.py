from __future__ import annotations
from idh import connections

from idh.contract import DEVICE_PRODUCT_CONTRACT
import hashlib
import json
import threading
from concurrent.futures import ThreadPoolExecutor
from http.server import ThreadingHTTPServer
from queue import Queue
from urllib.error import HTTPError
from urllib.request import Request, urlopen
import pytest
from idh import cli, config
from idh.device_identity import connection_label
from idh.models import AppEndpoint


def endpoint(port=10148, **props):
    return AppEndpoint.from_url(f"127.0.0.1:{port}").with_kind("device").with_properties(props)


@pytest.mark.parametrize("value", [None, True, 3, "x"*65, "name\nother", "name\u202eother", "\tname", "\ud800"])
def test_invalid_names_are_rejected(value):
    with pytest.raises(ValueError): connection_label(value)


def test_names_persist_offline_and_survive_selection_usb_move_and_clear(tmp_path):
    path = tmp_path / "connections.json"
    a = endpoint(10148, transport="usb", usb_udid="00008030-00112233AABBCCDD")
    b = endpoint(10192)
    config.save_endpoint(a, path); config.save_endpoint(b, path); config.save_selected(b.connection_id, path)
    assert config.rename_endpoint(a.connection_id, "  我的 iPhone 11  ", path)
    loaded = config.load_saved_endpoints(path)
    renamed = next(e for e in loaded if e.connection_id == a.connection_id)
    assert renamed.properties["display_name"] == "我的 iPhone 11"
    config.save_selected(a.connection_id, path)
    moved = endpoint(19901, transport="usb", usb_udid=a.properties["usb_udid"])
    assert config.replace_endpoint(a.connection_id, moved, path)
    entry = next(e for e in config.load_saved_endpoints(path) if e.connection_id == moved.connection_id)
    assert entry.properties["display_name"] == "我的 iPhone 11"
    assert config.load_selected(path) == moved.connection_id
    before = path.read_bytes()
    with pytest.raises(ValueError): config.rename_endpoint(moved.connection_id, "bad\nname", path)
    assert path.read_bytes() == before
    assert config.rename_endpoint(moved.connection_id, "", path)
    assert "display_name" not in next(e for e in config.load_saved_endpoints(path) if e.connection_id == moved.connection_id).properties
    assert config.load_selected(path) == moved.connection_id
    assert not config.rename_endpoint("127.0.0.1:9", "other", path)


def test_rename_write_failure_preserves_original(tmp_path, monkeypatch):
    path = tmp_path / "connections.json"; e = endpoint(); config.save_endpoint(e, path); before = path.read_bytes()
    def fail(*_args, **_kwargs): raise OSError("read-only fixture")
    monkeypatch.setattr(config.os, "replace", fail)
    with pytest.raises(OSError): config.rename_endpoint(e.connection_id, "new", path)
    assert path.read_bytes() == before


def test_registered_manual_connection_is_named_in_one_atomic_write(tmp_path, monkeypatch):
    path=tmp_path/"connections.json";entry=endpoint()
    calls=[];original=config._write_endpoints
    def write(*a,**kw):calls.append(1);return original(*a,**kw)
    monkeypatch.setattr(config,"_write_endpoints",write)
    assert config.rename_endpoint(entry.connection_id,"手动连接",path,registered=entry)
    assert len(calls)==1 and config.load_saved_endpoints(path)[0].properties["display_name"]=="手动连接"
    before=path.read_bytes()
    assert not config.rename_endpoint("127.0.0.1:9","bad",path,registered=entry)
    assert path.read_bytes()==before

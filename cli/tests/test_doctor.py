from __future__ import annotations

from dataclasses import replace
import json

from idh import cli, doctor
from idh.models import AppEndpoint
from idh.prompts import PromptStore
from idh.usbmux import UsbMuxError


def test_doctor_ready_with_online_device(monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("IDH_CONFIG_PATH", str(tmp_path / "config.json"))
    monkeypatch.setenv("IDH_SETTINGS_PATH", str(tmp_path / "settings.json"))
    monkeypatch.setattr(doctor, "usbmux_devices", lambda timeout=2.0: [{"udid": "00008110-DEMO", "product_id": 4776}])

    ep = AppEndpoint.from_url("http://192.168.1.50:8088")

    def fake_probe(endpoint: AppEndpoint, timeout: float = 3.0) -> AppEndpoint:
        return replace(
            endpoint.with_kind("device").with_properties({"status": "online", "idh_version": "2.0.0"}),
            observed_apps=("com.example.app",),
        )

    monkeypatch.setattr(doctor, "probe_endpoint", fake_probe)
    report = doctor.run_doctor([ep], prompt_store=PromptStore(cache=tmp_path / "empty-cache"))
    assert report["ok"] is True
    assert report["status"] == "ready"
    assert report["usb"]["available"] is True
    assert report["usb"]["count"] == 1
    assert report["skills"]["count"] >= 7
    assert report["endpoints"][0]["online"] is True
    assert report["endpoints"][0]["apps"] == ["com.example.app"]
    text = doctor.format_doctor_report(report)
    assert "IDH Doctor [READY]" in text
    assert "ios-decrypt-hub" in text


def test_doctor_flags_contract_mismatch_and_usb_error(monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("IDH_CONFIG_PATH", str(tmp_path / "config.json"))
    monkeypatch.setenv("IDH_SETTINGS_PATH", str(tmp_path / "settings.json"))

    def fail_usb(timeout: float = 2.0):
        raise UsbMuxError("usbmuxd unavailable: test")

    monkeypatch.setattr(doctor, "usbmux_devices", fail_usb)

    ep = AppEndpoint.from_url("http://192.168.1.50:8088")

    def fake_probe(endpoint: AppEndpoint, timeout: float = 3.0) -> AppEndpoint:
        return endpoint.with_kind("device").with_properties({"status": "unreachable", "error": "contract_mismatch"})

    monkeypatch.setattr(doctor, "probe_endpoint", fake_probe)
    report = doctor.run_doctor([ep], prompt_store=PromptStore(cache=tmp_path / "empty-cache"))
    assert report["ok"] is False
    assert report["status"] == "error"
    assert report["usb"]["available"] is False
    assert "Protocol mismatch" in (report["endpoints"][0]["hint"] or "")


def test_cli_doctor_and_skills_json(monkeypatch, tmp_path, capsys) -> None:
    monkeypatch.setenv("IDH_CONFIG_PATH", str(tmp_path / "config.json"))
    monkeypatch.setenv("IDH_SETTINGS_PATH", str(tmp_path / "settings.json"))
    monkeypatch.setenv("IDH_PROMPT_CACHE", str(tmp_path / "empty-cache"))
    monkeypatch.setattr(doctor, "usbmux_devices", lambda timeout=2.0: [])

    rc = cli.main(["doctor", "--no-saved", "--json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "warn"
    assert payload["skills"]["count"] >= 7

    rc = cli.main(["skills", "--json"])
    assert rc == 0
    skills_payload = json.loads(capsys.readouterr().out)
    assert skills_payload["count"] >= 7

    rc = cli.main(["skills", "signature-and-token-recovery"])
    assert rc == 0
    assert "correlate_request" in capsys.readouterr().out

    rc = cli.main(["skills", "missing-skill"])
    assert rc == 1

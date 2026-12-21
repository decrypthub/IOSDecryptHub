"""Regression tests for 2026-12-21 Batch 2 (#8 Windows JSON ASCII safety + #4 docs)."""
from __future__ import annotations

import argparse
import io
import json
import sys

from idh import cli
from idh.prompts import PromptStore


def test_p2_8_print_json_uses_ascii_on_windows_pipes_and_explicit_flag(monkeypatch, capsys):
    sample = {"literal": "原始…✓\U0001f680", "ok": True}

    # Explicit --ensure-ascii always escapes non-ASCII
    args = argparse.Namespace(ensure_ascii=True)
    cli._print_json(sample, args)
    out = capsys.readouterr().out
    assert out.isascii()
    assert json.loads(out) == sample
    # Must encode cleanly in Windows CP936/GBK without UnicodeEncodeError/UnicodeDecodeError
    out.encode("gbk")

    # Auto mode on Windows non-TTY pipe escapes non-ASCII
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(cli.sys, "stdout", io.StringIO())
    assert cli._use_ensure_ascii(argparse.Namespace(ensure_ascii=None)) is True
    cli._print_json(sample, argparse.Namespace(ensure_ascii=None))
    piped = cli.sys.stdout.getvalue()
    assert piped.isascii()
    assert json.loads(piped) == sample


def test_parser_accepts_ensure_ascii_top_level_and_on_call():
    parser = cli.build_parser()
    a1 = parser.parse_args(["--ensure-ascii", "call", "get_stats", "--json"])
    assert a1.ensure_ascii is True
    a2 = parser.parse_args(["call", "get_stats", "--json", "--ensure-ascii"])
    assert a2.ensure_ascii is True


def test_dynamic_hook_skill_documents_return_value_and_shared_cache(tmp_path):
    store = PromptStore(cache=tmp_path / "empty")
    body = store.get_skill("dynamic-hook-and-trace")
    assert body is not None
    assert "payload.returnValue" in body
    assert "allow_external_image" in body
    assert "x0`–`x28" in body or "x0–x28" in body or "x29" in body

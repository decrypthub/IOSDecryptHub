# idh

[中文](README.md) | **English**

AI-Agent-first iOS runtime forensics and reverse-engineering CLI & MCP gateway for IOSDecryptHub. Jailbreak devices expose **idh.device/1** domain capabilities (crypto interception, hooking, tracing, disassembly, files, symbols, and dumping); the CLI hands all reverse-engineering and analysis capabilities directly to desktop agents and AI agents via standard MCP and scriptable CLI commands, without a human-operated desktop browser panel.

## Product positioning

IDH is built as a forensic and reverse-engineering powerhouse designed specifically for AI agents. Starting from the 2.0 architecture, the desktop component removes the human-operated web panel and converges on MCP + CLI for desktop automation and AI clients (distinct from the runtime Agent injected into an iOS app).

## Release 2.3.1

CLI **2.3.1** matches jailbreak packages **[v2.1.1](https://github.com/decrypthub/IOSDecryptHub/releases/tag/v2.1.1)** (and protocol-compatible `2.x.y`, iOS 15+, preferring product contract 4 with graceful fallback to 2.0.4's contract 3; IPC 3, device API 1, settings schema 2). Includes **21 stable MCP tools** (12 core + 9 shared PC-side `vmp_*` static/disassembly/Unicorn emulation/Oracle tools with iOS Mach-O `LC_DYLD_CHAINED_FIXUPS`, Darwin `svc #0x80`, Darwin stack varargs, and ARMv8.1 LSE atomic support), HTTP/1.1 Keep-Alive `IDHSession` SDK (with Mode-0 `oop_*` wrappers), and strong-typed `objc_call` guards. Protocol-compatible `2.x.y` device releases remain interoperable without forcing lockstep upgrades; old v1 protocol/schema fallback is intentionally unsupported.

- **5-minute quickstart**: see [QUICKSTART.en.md](QUICKSTART.en.md) (`idh doctor`, Claude Code / Codex MCP setup, and real AI Agent prompt examples)
- **7 built-in AI reverse-engineering & forensic skills**: inspect via `idh skills` or MCP `idh_list_skills` / `idh_get_skill` (auto-refreshed every 6h)
- **Downloads & updates**: CLI via [PyPI (`ios-decrypt-hub` 2.3.1)](https://pypi.org/project/ios-decrypt-hub/2.3.1/); device packages via [ios.decrypthub.com](https://ios.decrypthub.com/) (Sileo / Zebra) or [GitHub Releases](https://github.com/decrypthub/IOSDecryptHub/releases)

The device owns configuration, injection scope, process identities and raw records. Manager uses the same service locally without a PC.

## Install & update

```bash
uv tool install ios-decrypt-hub
# or
pip install --upgrade ios-decrypt-hub
idh connect usb
idh doctor
```

Run `idh doctor --check-update` for one-shot diagnostics, `idh update` to upgrade manually, or rely on the built-in PyPI update check (`idh status --json` also reports cached update availability without extra network latency).

```text
idh connect usb
idh connect usb:<UDID>
idh connect <HOST>:8088
idh devices --json
idh tools --target <CONNECTION_ID> --json
idh call <CONNECTION_ID> get_injection_scope --json
idh mcp --target <CONNECTION_ID>
idh export <CONNECTION_ID> --bundle-id <BUNDLE_ID> --output <OUTPUT_JSON>
```

USB is preferred. LAN requires an explicit Manager setting and trusts the local network; the service has no additional Bearer/account authentication and must not be exposed publicly. The CLI prints device connection and command output only; it does not start a browser panel.

## MCP workflows

The stable CLI tool directory contains 21 tools: 12 device/trace/skill tools (`idh_quick_triage`, `idh_read_memory_chain`, `idh_batch_operations`, `idh_list_processes`, `idh_list_capabilities`, `idh_call_operation`, `idh_process_snapshot`, `idh_export_events`, `idh_pull_trace`, `idh_analyze_trace`, `idh_list_skills`, `idh_get_skill`) plus 9 shared PC-side VMP workbench tools (`vmp_analyze_binary`, `vmp_disasm`, `vmp_snapshot_for_emu`, `vmp_emu_run`, `vmp_emu_dispatch`, `vmp_emu_diff`, `vmp_analyze_trace`, `vmp_probe_crypto`, `vmp_verify_oracle`). Discover actual current operation schemas with `detail=full`; bind process operations to the observed bundle and generation (or let single-process auto-resolve bind `_resolvedProcess`). Mutations require explicit confirmation (`allow_mutation=true`). There is no hidden direct-tool fallback to the old jailbreak MCP service.

CLI and MCP share bounded fixed-sequence archive traversal, cancellation, errors and atomic local-file publication. A retention-limited archive is not complete historical data outside that window. List pause, presentation filters, clearing the view, capture policy and actual archive deletion have distinct meanings. File/symbol/Dump capabilities are not replaced with event export.

## Development

See [docs/ARCHITECTURE_DECOUPLING_2026-11-28.md](docs/ARCHITECTURE_DECOUPLING_2026-11-28.md) and [../contracts/idh-device-v1.json](../contracts/idh-device-v1.json). Run source-scoped Python tests with `PYTHONPATH=src`. The repository no longer contains Vue/Vite panel sources or a bundled `panel.html`. Host fixtures do not establish physical-device acceptance.

Use `--no-auto-update` during candidate verification. By default it does not publish a Release/APT/PyPI version, push main or modify global installations; external releases require explicit user authorization.

## Current formats only

Jailbreak connection IDs use `http://HOST:8088/api/device`; add a current device with `idh connect http://HOST:8088`. Old jailbreak MCP IDs, parameter aliases, unowned display preferences and artifact-ledger formats are not converted or downgraded. The PC ledger accepts schema2 only. Offline rollback evidence is not a runtime compatibility path. See [docs/CURRENT_FORMAT_ONLY_2026-11-28.md](docs/CURRENT_FORMAT_ONLY_2026-11-28.md).

## DecryptHub Ecosystem

- [DecryptHub Community](https://decrypthub.com/) · [GitHub Organization](https://github.com/decrypthub)
- [IOSDecryptHub](https://github.com/decrypthub/IOSDecryptHub) (`cli/` directory) · [Website & Signed APT Repo](https://ios.decrypthub.com/)
- [IOSDecryptHubTrollStore (TrollStore Edition)](https://github.com/decrypthub/IOSDecryptHubTrollStore)
- [AndroidDecryptHub (ADH)](https://github.com/decrypthub/AndroidDecryptHub)
- [WebDecryptHub (WDH)](https://github.com/decrypthub/WebDecryptHub)

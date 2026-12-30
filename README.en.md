# IOSDecryptHub (IDH)

[中文](README.md) | **English**

![Version](https://img.shields.io/badge/version-v2.2.0-1f6feb)
![Platform](https://img.shields.io/badge/iOS-15%2B%20Rootless%20%7C%20RootHide-3ddc84)
![CLI](https://img.shields.io/badge/CLI-ios--decrypt--hub%202.4.0-8a5cf6)
![License](https://img.shields.io/badge/license-MIT-blue)
[![Telegram](https://img.shields.io/badge/Telegram-%40decrypthubteam-26A5E4?logo=telegram&logoColor=white)](https://t.me/decrypthubteam)

An **AI-Agent-first** runtime analysis tool for jailbroken iOS. Install one `.deb` on your phone and `idh` on your computer to let Claude Code, Codex, or Cursor inspect crypto, network calls, files, call stacks, and binaries directly.

## What it does

- **Runtime evidence without a proxy**: Captures common crypto, network, Keychain, and file activity with call stacks inside the target process.
- **Dynamic hooks & tracing**: Supports `hook_import`, `hook_method`, `hook_inline`, and QBDI instruction traces with memory-access logging and checkpoint filtering.
- **Memory, disassembly & dumping**: ASLR-safe pointer-chain reads, symbolication, xrefs, disassembly, and FairPlay unpacking.
- **Built for AI Agents**: `idh mcp` exposes **24 stable MCP tools** (15 device/pull/trace/skill tools + 9 shared PC-side VMP static/disassembly/Unicorn emulation/Oracle `vmp_*` tools; reaching **101 live operations**: 82 in-process + 19 device-level including 6 Mode-0 zero-injection Mach observers) and **7 built-in analysis skills**.
- **Per-app isolation**: Injects only into apps you enable and relaunch in Manager; state-changing calls require explicit confirmation.

## Quick start

### 1. Install on your iPhone (jailbroken iOS 15+)

Add the signed APT repository in Sileo or Zebra and install `com.iosdecrypthub` (**v2.2.0**, also on [v2.2.0 Release](https://github.com/decrypthub/IOSDecryptHub/releases/tag/v2.2.0)):

```text
https://ios.decrypthub.com/
```

- Rootless: `iphoneos-arm64`
- RootHide: `iphoneos-arm64e` (do not mix architectures)

Open **IOSDecryptHub** on the Home Screen, enable your target app, and **relaunch it**.

### 2. Install `idh` and connect (Python 3.10+)

```bash
pip install -U ios-decrypt-hub

# USB recommended (or enable LAN in Manager first and use <PHONE_IP>:8088)
idh connect usb
idh doctor
```

When `idh doctor` prints `IDH Doctor [READY]`, you are good to go.

### 3. Add to your MCP client

```json
{
  "mcpServers": {
    "ios-decrypt-hub": {
      "command": "idh",
      "args": ["mcp"]
    }
  }
}
```

> With multiple devices online, run `idh devices` and pass `["mcp", "--target", "<CONNECTION_ID>"]`.

Example prompt:

> “Confirm the target app is online, then figure out how `X-Sign` in the login request I just triggered is computed. Cite event seqs and call stacks, and write an offline Python script to verify it.”

## Common CLI commands

```bash
idh status --json                                   # Connections & online processes
idh tools --target <CONNECTION_ID> --json           # Live device capability catalogue
idh dump-memory 0x109229d80 85000 -o dump.bin       # Stream memory to disk
idh pull-trace -o trace.jsonl                       # Pull QBDI trace locally
idh analyze-trace --mode vmp trace.jsonl            # Offline VMP trace analysis
idh skills                                          # List 7 built-in analysis skills
```

## Notes & limits

- **Authorized use only**: Analyze only devices and apps you own or have permission to test. Never expose ports to the public internet.
- **Trust model**: The phone daemon listens on `127.0.0.1:8088` by default. LAN mode is opt-in and unauthenticated—use only on trusted local networks.
- **Upgrades & uninstall**: Upgrade as a single package via Sileo / Zebra. Normal `remove` keeps history and scope; `purge` clears everything.
- **Release link**: GitHub's `latest` tag is kept for legacy updater compatibility; grab current builds from [v2.2.0 Release](https://github.com/decrypthub/IOSDecryptHub/releases/tag/v2.2.0) or the APT repo.

## Docs & development

- [Website & Docs](https://ios.decrypthub.com/docs.html) · [5-min Quickstart](cli/QUICKSTART.en.md) · [CLI Reference](cli/README.en.md)
- Architecture & internals: [docs/INDEX.md](docs/INDEX.md) · [Product Architecture](docs/PRODUCT_ARCHITECTURE.md) · [Hook & Trace Design](docs/HOOK_AND_TRACE_DESIGN.md) · [Listener Boundary](docs/LISTENER_BOUNDARY.md)
- Build from source (macOS + Xcode + `dpkg`/`ldid`/`cmake`/`ninja`): run `tools/build_dobby_ios.sh` and `tools/build_qbdi_ios.sh`, then `make deb`. CLI tests: `cd cli && python -m pytest tests -q`.

## DecryptHub Ecosystem

[DecryptHub](https://decrypthub.com/) · [AndroidDecryptHub](https://github.com/decrypthub/AndroidDecryptHub) · [WebDecryptHub](https://github.com/decrypthub/WebDecryptHub)

## License

Original source is [MIT-licensed](LICENSE); third-party notices are in [NOTICE](NOTICE).

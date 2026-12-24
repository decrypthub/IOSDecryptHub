# IOSDecryptHub (IDH) · Jailbreak edition

[中文](README.md) | **English**

![Version](https://img.shields.io/badge/version-v2.0.8-1f6feb)
![Platform](https://img.shields.io/badge/platform-iOS%2015%2B%20Rootless%20%7C%20RootHide-3ddc84)
![License](https://img.shields.io/badge/license-MIT-blue)
![CLI](https://img.shields.io/badge/CLI-ios--decrypt--hub%202.1.0-8a5cf6)

IOSDecryptHub (**IDH**) is an **Agent-first iOS jailbreak runtime forensics and reverse-analysis platform** for **Rootless / RootHide on iOS 15+**. A single `.deb` delivers the persistent `idhjd` daemon, native Manager app, injection Loader, and in-process Agent. The desktop CLI ([`cli/`](cli/README.en.md), PyPI `ios-decrypt-hub`) exposes all device capabilities to AI agents through standard MCP and command-line interfaces.

Current release: **v2.0.8** (**82 native capabilities**, `contractVersion: 4`, Rootless `arm64` + RootHide `arm64/arm64e`), paired with **`ios-decrypt-hub 2.1.0`** (10 stable MCP tools, 7 built-in AI reverse-engineering Skills). The TrollStore edition is maintained separately at [IOSDecryptHubTrollStore](https://github.com/decrypthub/IOSDecryptHubTrollStore).

Ecosystem: [DecryptHub](https://decrypthub.com/) · [GitHub org](https://github.com/decrypthub) · [AndroidDecryptHub (ADH)](https://github.com/decrypthub/AndroidDecryptHub) · [WebDecryptHub (WDH)](https://github.com/decrypthub/WebDecryptHub)

## Capabilities

| Area | Capabilities |
|---|---|
| **Hooks & tracing** | `hook_import` (fishhook), `hook_method` (ObjC), `hook_inline` (Dobby / executable memory), `trace_live_arm` / `trace_live_read` (QBDI live call-site tracing), control-flow tracing, GCD / NSOperation / Swift Task async causal chains |
| **Runtime capture** | Hash/HMAC, symmetric/asymmetric crypto, Keychain, file I/O, network requests/responses, WebKit probes, and system activity; `query_events` / `wait_events` / `export_events` and `correlate_request` correlation |
| **Memory, symbols & images** | Memory read/search/mapping, ASLR `module+offset` multi-hop pointer chains, Mach-O info, imports/functions, symbol resolution, string/selector/function xrefs, disassembly, function analysis, bounded ARM64 constant reconstruction |
| **ObjC / Swift runtime** | ObjC method lookup, live instance discovery, ivar dumping, `objc_call`, GPB message building, data export, Swift task/async state inspection |
| **Dumps, files & unpacking** | App images, process/resource HTTP, `dump_status` / `start_dump`, file listing/reading/export, `idh pull-image`, process-generation resource fences |
| **Agent control plane** | 82 native capabilities, `idh.device/1` device API, 10 CLI MCP tools (including `idh_quick_triage`, `idh_read_memory_chain`, `idh_batch_operations`), 7 built-in/auto-updated AI reverse-engineering Skills |

The live operation catalogue is authoritative via `idh tools` / `idh_list_capabilities`. See [docs/HOOK_AND_TRACE_DESIGN.md](docs/HOOK_AND_TRACE_DESIGN.md) and [docs/INDEX.md](docs/INDEX.md) for design boundaries.

## Architecture

```text
PC      AI Agent / CLI (idh) / MCP gateway
            │  USB (usbmux) or opt-in LAN
            ▼
Phone   idhjd (port 8088)  ──  scope · sessions · storage · bounded analysis · device API
            ├── Manager (UIKit)   injection scope, status, connection, LAN switch
            ├── Loader (static UIKit filter) ──► target app
            └── Agent (in-process)  hooks · capture · trace · dump · bounded IPC
```

- **Agent**: runs inside the target process and only handles capture, hooks, bounded runtime operations/tracing, and bounded IPC. Hit threads never write to disk, send network traffic, or perform full symbolication. In-process resource HTTP (`8089..8108`) is permanently bound to `127.0.0.1`.
- **Loader**: static UIKit Filter that checks the scope snapshot before loading the full Agent. Unselected apps remain in the lightweight Loader; WebKit XPC / AppEx processes are excluded.
- **`idhjd`**: persistent device service listening on `8088` (loopback by default; opt-in LAN only), owning scope, sessions, storage, bounded analysis, and the device-domain API. It does not expose MCP externally.
- **Manager**: native UIKit (Objective-C) client that uses limited local business APIs; it does not directly edit root files or run arbitrary shell commands.
- **CLI** (`cli/`): `idh` handles connections, capability discovery/invocation, export, `doctor`, and the stdio MCP gateway (10 stable tools).

## Quick start

### Requirements

- Jailbroken iOS 15+ device: Rootless (`iphoneos-arm64`) or RootHide (`iphoneos-arm64e`).
- Python 3.10+ with `ios-decrypt-hub` on the computer; USB via usbmux or LAN explicitly enabled in Manager.
- Building from source requires macOS, Xcode, `dpkg`, `ldid`, `cmake`, and `ninja`.

### 1. Install the device package

Add the signed APT repository [https://ios.decrypthub.com/](https://ios.decrypthub.com/) in Sileo / Zebra and install or update `IOSDecryptHub`. The package updates `idhjd`, Manager, Loader, Agent, and resources together; no manual dylib assembly is needed. Alternatively, download the Rootless or RootHide `.deb` from the [v2.0.8 Release](https://github.com/decrypthub/IOSDecryptHub/releases/tag/v2.0.8).

Enable injection for the target app in Manager, save, and launch or restart the app.

### 2. Install the CLI and connect

```bash
uv tool install ios-decrypt-hub
# or: pip install -U ios-decrypt-hub

idh connect usb                  # USB; use idh connect usb:<UDID> with multiple devices
# or: idh connect <HOST>:8088     # after enabling LAN in Manager
idh devices --json
idh doctor                       # environment, USB, contract, Skills, and live apps
```

### 3. Connect an MCP client

```bash
claude mcp add ios-decrypt-hub -- idh mcp
```

Generic MCP configuration (Codex / Cursor / Claude Desktop):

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

With multiple devices online, use `["mcp", "--target", "<CONNECTION_ID>"]` (list connection IDs with `idh devices`). Discover the actual device operation catalogue with `idh tools --target <CONNECTION_ID> --json` before invoking an exact operation name.

### 4. Common commands

```bash
idh status --json
idh tools --target <CONNECTION_ID> --json
idh call <CONNECTION_ID> get_injection_scope --json
idh call <CONNECTION_ID> <OPERATION> --arguments '<JSON>' --json
idh skills                       # list the 7 built-in AI reverse-engineering Skills
idh mcp --target <CONNECTION_ID>
```

State-changing operations require explicit `--allow-mutation`; mutation confirmation is enforced on the device side and cannot be bypassed by the CLI. See [cli/README.en.md](cli/README.en.md) and [cli/QUICKSTART.md](cli/QUICKSTART.md) for details.

### Build from source

```bash
brew install dpkg ldid cmake ninja
bash tools/build_dobby_ios.sh    # Dobby static library (arm64 + arm64e)
bash tools/build_qbdi_ios.sh     # QBDI/LLVM static library (long build)
make test-updater                # offline updater/version-boundary tests
make test-hook-runtime test-unwind-runtime test-hook-ios-build
make test-flow-runtime
make deb                         # build Rootless and RootHide complete packages
```

Dobby/QBDI static libraries are local build artifacts and are not tracked in Git; the first QBDI build compiles LLVM and can take a while. See `vendor/` for arm64e scope and limitations, and [docs/PROGRESS.md](docs/PROGRESS.md) / [AGENTS.md](AGENTS.md) for full build, signing, and device verification scope.

## Project layout

```text
src/core/capabilities/  82 native capabilities (separately compiled domain units and schema catalog)
src/core/               capability dispatch, hooks, memory, events, and native engine
src/hooks/              crypto/behavior hooks
src/trace/              tracing and event capture
src/session/            sessions, Mach IPC, identity, and resource fences
src/loader.m            static injection Loader
daemon/                 persistent idhjd service and device API
app/                    native Manager app (UIKit / Objective-C)
cli/                    idh CLI, MCP gateway, and 7 AI reverse-engineering Skills
contracts/              idh.device/1 device contract
vendor/                 Dobby / QBDI and other third-party dependencies
repo/                   APT repository and release assets
tools/                  build, signing, dependency, and verification scripts
docs/                   architecture, hooks/tracing, Manager, listener boundary, and progress
```

## Releases and compatibility

- **Device package**: current mainline `v2.0.8`, dual Rootless / RootHide architectures, minimum iOS 15.0, `contractVersion: 4`; updated as one package from `https://ios.decrypthub.com/`.
- **Desktop CLI**: `ios-decrypt-hub 2.1.0`, matching the device `2.x.y` contract; provides `idh doctor`, `idh pull-image`, `idh mcp`, and 10 stable MCP tools.
- **Protocol policy**: evolves on the current contract with no automatic v1 protocol conversion or fallback; phone and desktop components must use matched versions. The TrollStore edition is maintained in a separate repository.
- This repository continues the `IOSDecryptHubJB` development history (2026-11-16), and `decrypthub/idh-cli` was merged into [`cli/`](cli/) on 2026-12-21. See [repository consolidation notes](docs/REPOSITORY_CONSOLIDATION_2026-11-16.md).

## Security and limitations

- Use only on apps and devices you own or are authorized to analyze. `idhjd` listens on `127.0.0.1:8088` by default; LAN must be explicitly enabled in Manager. Current transport uses a Frida-style trust model (no custom Bearer/account authentication); do not expose it to the public internet or untrusted networks.
- In-process Agent resource HTTP (`8089..8108`) is permanently loopback-only and ignores `listen-remote`; external access is only through `idhjd` proxy and origin fences.
- Injection scope is empty by default and enabled per app. Unselected apps only run the lightweight Loader. Disabling injection does not automatically kill the target process; stopping/restarting an app is an explicit operation.
- Only Rootless / RootHide jailbreak builds are supported in this repository. Dev builds, phone MCP, desktop web panels, and floating UI are retired from this product tree. Simulated and unit-test success does not replace real-device package verification.
- Full security boundaries: [docs/LISTENER_BOUNDARY.md](docs/LISTENER_BOUNDARY.md), [docs/NATIVE_DOMAIN_BOUNDARY_2026-11-28.md](docs/NATIVE_DOMAIN_BOUNDARY_2026-11-28.md), and [docs/PROGRESS.md](docs/PROGRESS.md).

## Documentation

| Document | Contents |
|---|---|
| [docs/INDEX.md](docs/INDEX.md) | Documentation index and source entry points |
| [docs/PRODUCT_ARCHITECTURE.md](docs/PRODUCT_ARCHITECTURE.md) | Product architecture, packaging, and delivery boundaries |
| [docs/ARCHITECTURE_DECOUPLING_2026-11-28.md](docs/ARCHITECTURE_DECOUPLING_2026-11-28.md) | Capability decoupling and device-domain contract |
| [contracts/idh-device-v1.json](contracts/idh-device-v1.json) | `idh.device/1` device contract |
| [docs/MANAGER_UI.md](docs/MANAGER_UI.md) | Manager pages and interactions |
| [docs/HOOK_AND_TRACE_DESIGN.md](docs/HOOK_AND_TRACE_DESIGN.md) | Hook / ABI / events / tracing design |
| [docs/LISTENER_BOUNDARY.md](docs/LISTENER_BOUNDARY.md) | Listener ports and LAN boundaries |
| [docs/PROGRESS.md](docs/PROGRESS.md) | Current progress, verification, and open items |
| [cli/README.en.md](cli/README.en.md) · [cli/QUICKSTART.md](cli/QUICKSTART.md) | CLI/MCP guide and 5-minute quick start |
| [AGENTS.md](AGENTS.md) | Development boundaries and collaboration rules |

## DecryptHub ecosystem

- [DecryptHub](https://decrypthub.com/) · [GitHub org](https://github.com/decrypthub)
- [IOSDecryptHub website & signed APT repository](https://ios.decrypthub.com/)
- [IOSDecryptHubTrollStore (TrollStore edition)](https://github.com/decrypthub/IOSDecryptHubTrollStore)
- [AndroidDecryptHub (ADH)](https://github.com/decrypthub/AndroidDecryptHub)
- [WebDecryptHub (WDH)](https://github.com/decrypthub/WebDecryptHub)

## License

Original source is [MIT-licensed](LICENSE); third-party notices are in [NOTICE](NOTICE).

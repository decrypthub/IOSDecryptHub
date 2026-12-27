# IOSDecryptHub (IDH) · Jailbreak Edition

[中文](README.md) | **English**

![Version](https://img.shields.io/badge/version-v2.0.9-1f6feb)
![Platform](https://img.shields.io/badge/platform-iOS%2015%2B%20Rootless%20%7C%20RootHide-3ddc84)
![CLI](https://img.shields.io/badge/CLI-ios--decrypt--hub%202.2.0-8a5cf6)
![License](https://img.shields.io/badge/license-MIT-blue)
[![Telegram](https://img.shields.io/badge/Telegram-%40decrypthubteam-26A5E4?logo=telegram&logoColor=white)](https://t.me/decrypthubteam)

**IOSDecryptHub (IDH)** is an **Agent-first iOS jailbreak runtime forensics and reverse-analysis platform** for **iOS 15+ Rootless (`iphoneos-arm64`) and RootHide (`iphoneos-arm64e`)**.

A single `.deb` package installs and keeps in sync the persistent `idhjd` daemon, native Manager app, injection Loader, and in-process Agent. On the device side, capabilities are exposed through a clean `idh.device/1` domain API. On the desktop side, the in-repo CLI ([`cli/`](cli/README.en.md), PyPI `ios-decrypt-hub`) turns all device capabilities into **standard stdio MCP, scriptable CLI commands, and 7 built-in AI reverse-engineering Skills** ready for Claude Code, Codex, Cursor, and other AI agents.

- **Current release**: device package **v2.0.9** (**82 native capabilities**, `contractVersion: 4`, IPC 3), paired with **`ios-decrypt-hub 2.2.0`** (**12 stable MCP tools**, **7 built-in/auto-updated AI reverse-engineering Skills**).
- **Agent-first positioning**: the desktop web panel is retired; desktop interaction is unified around MCP and CLI. The TrollStore edition ([IOSDecryptHubTrollStore](https://github.com/decrypthub/IOSDecryptHubTrollStore)) is archived and no longer maintained.

Ecosystem: [DecryptHub](https://decrypthub.com/) · [GitHub org](https://github.com/decrypthub) · [Telegram Group](https://t.me/decrypthubteam) · [AndroidDecryptHub (ADH)](https://github.com/decrypthub/AndroidDecryptHub) · [WebDecryptHub (WDH)](https://github.com/decrypthub/WebDecryptHub)

---

## Contents

- [Capabilities and Engineering Safeguards](#capabilities-and-engineering-safeguards)
- [Architecture and Component Responsibilities](#architecture-and-component-responsibilities)
- [Quick Start](#quick-start)
- [Connecting AI Agents: 12 MCP Tools and 7 Built-in Skills](#connecting-ai-agents-12-mcp-tools-and-7-built-in-skills)
- [Common CLI Commands and Data Semantics](#common-cli-commands-and-data-semantics)
- [Building from Source and Testing](#building-from-source-and-testing)
- [Project Layout](#project-layout)
- [Releases, Upgrades and Uninstall Semantics](#releases-upgrades-and-uninstall-semantics)
- [Security Boundaries and Limitations](#security-boundaries-and-limitations)
- [Troubleshooting](#troubleshooting)
- [Documentation](#documentation)
- [License](#license)

---

## Capabilities and Engineering Safeguards

### 1. Coverage Across 82 Native Capabilities

| Area | Capabilities & Representative Operations | Details |
|---|---|---|
| **Hooks & Tracing** | `hook_import` (fishhook, including per-image rebinding), `hook_method` (ObjC), `hook_inline` (Dobby / executable memory), `trace_live_arm` / `trace_live_read` (QBDI live call-site tracing), `trace_function`, control-flow & async causal chains | Supports `capture_memory` (up to 64 KB with explicit truncation reporting), `capture_multi` (`x0`–`x28` windows), live `update_slot` tuning, `capture_callstack` toggle, and GCD / NSOperation / Swift Task cross-thread causal tracking |
| **Runtime Capture & Correlation** | Hash/HMAC, symmetric & asymmetric crypto, Keychain, file I/O, network requests/responses, WebKit active probes, and system activity; `query_events` / `wait_events` / `export_events` / `correlate_request` | Archived payloads up to 4096 B, filtering by integer category `0..8`, context, and native `agentSeq`, plus request-to-crypto correlation with deduplication |
| **Memory, Symbols & Binary Analysis** | `read_memory` (up to 256 KB / base64), memory search & regions, ASLR `module+offset` multi-hop pointer chains, Mach-O metadata, `list_imports` (paged), `symbolicate`, string/selector/function xrefs, `disassemble_function`, bounded ARM64 constant reconstruction | Distinguishes `code`, `stub`, and `data` sections to avoid bogus data symbols; stub disassembly resolves `stub_target` and symbol names automatically |
| **ObjC / Swift Runtime** | ObjC class & method lookup, live instance discovery, ivar dumping, `objc_call` (up to 24 args + handle-pool renewal via `extend_handle`), GPB message building, Swift Task/async inspection | Zero `objc_copyClassList()` calls across the codebase—replaced with `vm_read_overwrite` and `_dyld_image_count()` + `objc_copyClassNamesForImage()` to avoid Swift generic metadata crashes |
| **Dumping, Files & Image Pull** | `list_loaded_images` (filtered & paged), `dump_status` / `start_dump`, sandbox file listing & chunked reads, `idh dump-memory`, `idh pull-file`, `idh pull-image` | Process HTTP resources are strictly fenced by device, bundle ID, `processGeneration`, and PID to prevent cross-process leakage |
| **Device & Agent Control Plane** | `idh.device/1` domain API, 10 stable CLI MCP tools (including `idh_quick_triage`, `idh_read_memory_chain`, `idh_batch_operations`), 7 built-in/auto-updated AI reverse-engineering Skills | State-changing calls enforce explicit confirmation on both CLI and device (`--allow-mutation` / `allow_mutation=true`); single online process auto-binds cleanly and returns `_resolvedProcess` |

### 2. Battle-Tested Stability Safeguards (v2.0.6 – v2.0.8)

- **Pre-Install Safety & ASLR Drift Checks**: `hook_inline` rejects import stubs (`__stubs` / `__auth_stubs` / `__objc_stubs`, guiding you to `hook_import`), disassembles the 16-byte patch window to catch PC-relative/branch hazards before consuming a hook slot, and validates `expected_symbol` / `expected_vmaddr` / `image_uuid` against ASLR drift.
- **VMP-Safe Stack Unwinding**: `arm64_step_frame_safe` validates `sp`/`fp` against thread stack bounds before stepping frames, preventing `libunwind` crashes on obfuscated/VMP functions without standard frame pointers.
- **Dedicated `fast_read` Lane**: splits high-frequency read-only queries (concurrency 4), wait calls (concurrency 1), and ordinary operations (concurrency 1) so heavy calls never block event/status reads.
- **WebKit XPC / AppEx Isolation**: v2.0.8 excludes WebKit XPC and AppEx processes from the Loader and Mach IPC to prevent network loss in third-party browsers.

The live operation catalogue returned by `idh tools` / `idh_list_capabilities` is always authoritative. See [docs/HOOK_AND_TRACE_DESIGN.md](docs/HOOK_AND_TRACE_DESIGN.md) for full hook and trace design details.

---

## Architecture and Component Responsibilities

```text
Desktop PC   AI Agent (Claude Code / Codex / Cursor)
                 │  stdio MCP (10 stable tools + 7 built-in Skills)
             idh CLI (cli/, PyPI ios-decrypt-hub 2.2.0)
                 │  USB (usbmux, recommended) or opt-in LAN HTTP (enabled in Manager)
                 ▼
iOS Device   idhjd LaunchDaemon (fixed port 8088, 127.0.0.1 by default)
                 · Injection scope · Sessions & SQLite store · Bounded analysis · POST /api/device (idh.device/1)
                 ├── Manager App (native UIKit / Objective-C)
                 │     3 tabs (Home / Apps / Connections) + Settings; limited local IPC only
                 ├── Loader (static UIKit Filter, src/loader.m)
                 │     Reads versioned scope snapshot; unselected apps stay in lightweight Loader
                 └── Agent dylib (inside target app)
                       82 native capabilities · Mach IPC · Process resource HTTP (8089..8108 loopback-only)
```

- **Agent (`src/core/capabilities/`, 9 separately compiled domain units)**: runs inside the target app and handles capture, hooks, bounded runtime operations/tracing, and bounded IPC only. Hit threads **never write to disk, send network traffic, or perform full symbolication**. In-process resource HTTP (`8089..8108`) is permanently bound to `127.0.0.1`, ignores LAN settings, and is reachable only through `idhjd`'s generation-fenced proxy.
- **Loader (`src/loader.m`)**: static UIKit Filter that reads the versioned scope snapshot at launch without blocking on synchronous daemon RPC. Unselected apps stay in the lightweight Loader; WebKit XPC / AppEx processes are excluded.
- **`idhjd` (`daemon/`)**: persistent LaunchDaemon and the single source of truth for injection scope, registered process sessions, configuration receipts, and archived events. Listens on `8088` (`127.0.0.1` by default; opt-in LAN via Manager) and serves `idh.device/1`—**never exposes MCP on the phone**.
- **Manager (`app/`, native UIKit / Objective-C)**: Home, Apps (User / System / Enabled filters with core system processes locked), Connections (USB guide and explicit LAN switch), and Settings (one-tap APT source add, diagnostic export). Uses limited local IPC only; never directly edits root files or runs arbitrary shell commands.
- **CLI (`cli/`, Python 3.10+)**: `idh` manages USB (usbmux) and LAN connections, device/process discovery, capability invocation, bounded archive exports, streaming memory/file/image downloads, `idh doctor` checks, and the stdio MCP gateway.

---

## Quick Start

### Requirements

- **iOS device**: Jailbroken iOS 15.0+:
  - **Rootless** (e.g., Dopamine) → install `iphoneos-arm64`
  - **RootHide** → install `iphoneos-arm64e` (**do not mix** architectures)
- **Desktop**: Windows / macOS / Linux with Python 3.10+ and `ios-decrypt-hub 2.2.0`.
- **Transport**: **USB** via usbmux is recommended (no LAN needed); alternatively enable **LAN** explicitly on the Manager **Connections** tab.

### Step 1: Install the Device Package & Enable Target Injection

1. Add the signed APT repository in Sileo or Zebra:
   ```text
   https://ios.decrypthub.com/
   ```
2. Install **`com.iosdecrypthub`** (current release `v2.0.9`). The single `.deb` installs and updates `idhjd`, Manager, Loader, Agent, and resources together—no manual dylib assembly required.
   - You can also download the Rootless or RootHide `.deb` directly from the [v2.0.9 Release](https://github.com/decrypthub/IOSDecryptHub/releases/tag/v2.0.9).
3. Open **IOSDecryptHub** Manager on the phone:
   - Go to **Apps**, toggle injection on for your target app (saving persists scope without auto-killing running apps);
   - **Cold-launch or restart** the target app (explicitly from the app status page or manually).

### Step 2: Install `idh`, Connect & Run Doctor

```bash
# Install or upgrade the CLI (uv recommended; pip also works)
uv tool install ios-decrypt-hub
# or: pip install -U ios-decrypt-hub

# Option A (recommended): USB via usbmux (use idh connect usb:<UDID> with multiple devices)
idh connect usb

# Option B: Direct LAN (after enabling LAN in Manager; never use the phone's 127.0.0.1)
# idh connect <PHONE_IP>:8088

# Inspect saved connection IDs
idh devices --json

# One-command health check: environment, USB/LAN, protocol contract, Skills, and live apps
idh doctor
```

When you see **`IDH Doctor [READY]`**, the full chain is ready. If anything fails, follow the `Next steps` commands printed by `idh doctor`.

### Step 3: Connect Your MCP Client

**Claude Code**:
```bash
claude mcp add ios-decrypt-hub -- idh mcp
```

**Generic MCP JSON (Codex / Cursor / Claude Desktop)**:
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

> When multiple jailbroken devices are online, list IDs via `idh devices` and pass `["mcp", "--target", "<CONNECTION_ID>"]` instead of letting the client guess.

---

## Connecting AI Agents: 12 MCP Tools and 7 Built-in Skills

### Why 12 Fixed MCP Tools + Dynamic Discovery?

Target apps start, restart, and exit continuously. Flattening 82 dynamic process capabilities into top-level MCP tools would stale out client caches whenever an app changes state. Instead, `idh mcp` exposes **12 stable tools**: discovery inspects the live schema of the connected device/process, while invocation, composite, and PC-side trace-analysis tools execute safely without bloating context.

| MCP Tool | Purpose |
|---|---|
| `idh_quick_triage` | **Start here**: one read-only call returning online processes, target stats, active dynamic hooks, app images (ASLR base/UUID), and recommended next steps |
| `idh_list_processes` | Lists live registered processes (`bundleId`, `pid`, `processGeneration`); an empty list means no active injected app, not an offline device |
| `idh_list_capabilities` | Queries the live device/process operation catalogue and input schemas (`names`, `match`, `offset`/`limit`, `detail=full`) |
| `idh_call_operation` | Invokes an exact `operation` with `arguments` (auto-binds a single online process with `_resolvedProcess`; mutations require `allow_mutation=true`) |
| `idh_read_memory_chain` | ASLR-safe multi-hop pointer-chain reader (absolute address or `main+0x...`/`image+0x...`, up to 8 hops, ARM64e PAC stripping) with automatic hex/ASCII/u32/u64/cString decoding |
| `idh_batch_operations` | Executes 1..16 domain operations sequentially in one round-trip, sharing process generation and preserving every per-step `allow_mutation=true` gate |
| `idh_process_snapshot` | Captures process status, diagnostics, and full settings snapshot bound to the process generation |
| `idh_export_events` | Exports archived events across a fixed `seq` boundary into an atomic local JSON file with path, SHA-256, and range metadata |
| `idh_pull_trace` | Drains all pages of a completed live/control QBDI trace (registers + optional `mem[]`) to an atomic local JSONL + `.meta.json` sidecar |
| `idh_analyze_trace` | Pure PC-side VMP trace analyzer (`vmp` dispatcher/handler folding, S-box/white-box LUT & VM state hotspot detection; `slice` memory-aware backward taint slicing across `str→ldr`; `diff` differential trace divergence) |
| `idh_list_skills` | Lists the 7 built-in/auto-updated iOS reverse-engineering Skills (local read-only; never contacts the phone) |
| `idh_get_skill` | Reads the full playbook for a specific Skill by name (local read-only) |

### 7 Built-in AI Reverse-Engineering Skills (Auto-Updated Every 6 Hours)

AI agents load these playbooks on demand via `idh_list_skills` / `idh_get_skill` (or inspect them in your terminal via `idh skills`):

| Skill Name | Use Case |
|---|---|
| `signature-and-token-recovery` | End-to-end API signature and token algorithm recovery |
| `static-linked-crypto` | Recovering keys from statically linked crypto (CryptoSwift / embedded OpenSSL) |
| `dynamic-hook-and-trace` | `hook_import` / `hook_method` / `hook_inline` and QBDI live call-site tracing |
| `async-causal-chain` | Tracing async execution across GCD / NSOperation / Swift Task |
| `decrypt-dump-and-xref` | Mach-O decryption/dumping and paginated complete xref hunting |
| `keychain-and-sandbox-forensics` | Keychain and app sandbox file forensics |
| `webkit-and-network-capture` | Active WebKit probes and network-layer troubleshooting |

### Example AI Agent Prompts

- **Recover a login request signature**:
  > “Run `idh_quick_triage` to confirm the target app is online, then follow the `signature-and-token-recovery` skill to analyze how `X-Sign` in the `/api/v2/login` request I just triggered is computed. Cite event seqs and callstacks, and write an offline Python verification script.”
- **Investigate statically linked crypto**:
  > “I triggered a payment request and can see ciphertext on the network, but crypto categories are empty. Read the `static-linked-crypto` skill, check coverage blind spots and imports, and propose a `hook_import` memory-capture plan for my approval before installing anything.”

See [cli/QUICKSTART.md](cli/QUICKSTART.md) for a full 5-minute walkthrough.

---

## Common CLI Commands and Data Semantics

### Direct CLI Usage

```bash
# Read-only status snapshot (connections, cached update status, online processes)
idh status --json

# Discover exact operation names and schemas before invoking
idh tools --target <CONNECTION_ID> --json

# Read-only call example
idh call <CONNECTION_ID> get_injection_scope --json

# State-changing calls require explicit --allow-mutation (enforced on device; cannot be bypassed)
idh call <CONNECTION_ID> <OPERATION> --arguments '<JSON>' --allow-mutation --json

# Bounded archive export to local JSON
idh export <CONNECTION_ID> --bundle-id <BUNDLE_ID> --output events.json

# Stream large memory buffers, sandbox files, or loaded Mach-O images to disk
idh dump-memory 0x109229d80 85000 --bundle-id <BUNDLE_ID> -o table.bin
idh pull-file tmp/idh-captures/<gen>/blob.bin --bundle-id <BUNDLE_ID> -o blob.bin
idh pull-image <IMAGE_NAME> --bundle-id <BUNDLE_ID> -o image.bin

# Inspect built-in Skills, check health/updates, or upgrade CLI
idh skills
idh doctor --check-update
idh update
```

### Event Category Codes & Counter Semantics

- **Integer `categories` mapping** (`idh_export_events` / `read_app_events` / `query_events`):
  `0` `digest` (MD5/SHA) · `1` `hmac` · `2` `sym` (AES/DES/SM4) · `3` `asym` (RSA/EC) · `4` `file` (File I/O) · `5` `sys` (System/Device info) · `6` `net` (Network req/resp) · `7` `keychain` (Keychain R/W) · `8` `other` (Dynamic hooks & misc).
- **`byCategory` vs `list_hooks.hits`**: `byCategory` counts events currently retained in the in-memory `DHLogStore` window (dynamic hooks land in `other`); `list_hooks.hits` counts cumulative trigger hits per dynamic hook slot. They measure different things.

Full CLI documentation: [cli/README.en.md](cli/README.en.md).

---

## Building from Source and Testing

### Prerequisites

- **Native `.deb` packages**: macOS + Xcode + `dpkg`, `ldid`, `cmake`, `ninja` (native iOS builds cannot run on Windows).
- **Desktop CLI**: Windows / macOS / Linux + Python 3.10+.

### Build Native Dependencies & Dual-Arch Packages (macOS)

```bash
brew install dpkg ldid cmake ninja

# 1. Build local static dependencies (gitignored)
bash tools/build_dobby_ios.sh      # Dobby (arm64 + arm64e)
bash tools/build_qbdi_ios.sh       # QBDI / LLVM (arm64 + arm64e; first build takes a while)

# 2. Run offline/host regression suites
make test-updater                  # version selection & updater boundary tests
make test-hook-runtime test-unwind-runtime test-hook-ios-build
make test-flow-runtime             # exception/longjmp & bounded GCD fixtures

# 3. Build complete Rootless and RootHide .deb packages in one step (no manual dylib copying)
make deb
```

### Run Desktop CLI Tests (Cross-Platform)

```bash
cd cli
python -m pip install -e ".[dev]"
python -m pytest tests -q
```

See `vendor/` for `arm64e` scope and limitations, and [docs/PROGRESS.md](docs/PROGRESS.md) / [AGENTS.md](AGENTS.md) for signing and physical-device verification scope.

---

## Project Layout

```text
src/core/capabilities/  82 native capabilities (9 domain compilation units + schema catalog)
src/core/               Unified capability dispatch, hook thunks, memory, VMP-safe unwind, event engine
src/hooks/              Crypto, network, file, Keychain, and WebKit hooks
src/trace/              QBDI live/replay tracing and async causal chain capture
src/session/            Sessions, Mach IPC, process-generation identity, and HTTP resource fences
src/loader.m            Static UIKit Filter injection Loader
daemon/                 Persistent idhjd LaunchDaemon, SQLite archive, and idh.device/1 API
app/                    Native Manager app (UIKit / Objective-C)
cli/                    idh CLI, stdio MCP gateway, and 7 AI reverse-engineering Skills (PyPI 2.2.0)
contracts/              Authoritative idh.device/1 contract (synced byte-for-byte with CLI)
vendor/                 Dobby / QBDI build scripts and third-party notes
repo/                   Signed APT repository and release metadata
tools/                  Dependency build, signing, packaging, and verification scripts
docs/                   Architecture, decoupling, hooks/tracing, Manager, listener boundaries, progress
```

---

## Releases, Upgrades and Uninstall Semantics

- **Canonical upgrade path**: upgrade as one package via the signed APT repository `https://ios.decrypthub.com/` in Sileo / Zebra. Manager, `idhjd`, Loader, and Agent always stay version-matched.
- **Uninstall behavior**:
  - `remove`: stops daemons, clears icons/caches, and **preserves** `/private/var/db/idhjd-v1` and user injection scope;
  - `purge`: removes all history databases, configuration, and updater state (including `/rootfs` cleanup on RootHide).
- **Contract & compatibility policy**: `v2.0.9` and `ios-decrypt-hub 2.2.0` evolve on the `2.x.y` contract (preferring `contractVersion: 4`) without automatic v1 protocol fallback. GitHub's `releases/latest` intentionally remains pointed at `v1.27.5` for legacy single-engine updater compatibility; always get the latest release from [v2.0.9 Release](https://github.com/decrypthub/IOSDecryptHub/releases/tag/v2.0.9) or the APT repo.
- **Repository history**: this repository succeeded `IOSDecryptHubJB` on 2026-11-16, and `decrypthub/idh-cli` was merged into [`cli/`](cli/) on 2026-12-21. See [repository consolidation notes](docs/REPOSITORY_CONSOLIDATION_2026-11-16.md).

---

## Security Boundaries and Limitations

- **Authorized use only**: use strictly on apps and devices you own or are authorized to analyze.
- **Listener & trust model**: `idhjd` listens on `127.0.0.1:8088` by default; LAN access requires explicit opt-in in Manager. Transport uses a Frida-style trust model (no custom Bearer/account authentication)—**never expose it to the public internet or untrusted networks**. Turning LAN off immediately closes the non-loopback listener and drops remote connections.
- **Loopback-only Agent resource HTTP**: in-process Agent HTTP (`8089..8108`) is permanently bound to `127.0.0.1` and ignores LAN settings. External file/symbol/dump access is proxied exclusively by `idhjd` with `X-IDH-Process-Generation` and `X-IDH-Process-Pid` fences.
- **Injection & process control semantics**: injection scope starts empty and is enabled per app, with core system processes (such as SpringBoard) locked. Disabling an app prevents future loads and stops capture but **does not** auto-kill the running process; stopping/restarting an app is an explicit generation-fenced action, and IDH never falsely claims a dylib was unloaded from a live process.
- **Product & verification boundaries**: only Rootless and RootHide jailbreak builds are supported here; phone MCP, desktop web panels, and floating overlays are retired. Host unit tests and fixtures do not substitute for full dual-device `.deb` verification. See [docs/LISTENER_BOUNDARY.md](docs/LISTENER_BOUNDARY.md) and [docs/NATIVE_DOMAIN_BOUNDARY_2026-11-28.md](docs/NATIVE_DOMAIN_BOUNDARY_2026-11-28.md).

---

## Troubleshooting

| Symptom | Cause & Fix |
|---|---|
| `idh doctor` cannot reach the phone | Prefer USB (`idh connect usb`); for LAN, verify LAN is enabled on Manager's **Connections** tab and connect with the phone's LAN IP (`idh connect <PHONE_IP>:8088`), not `127.0.0.1` |
| `idh_list_processes` returns an empty list | The device is online, but no injected app is active. Verify the app is toggled on in Manager and **cold-restart** it (toggling scope does not hot-inject an already running process) |
| Error `stale_generation` | The target app restarted and has a new PID/generation; IDH rejects stale handles on purpose. Call `idh_list_processes` or `idh_quick_triage` to get the current `processGeneration` |
| Error `mutation_confirmation_required` | Add `--allow-mutation` in CLI commands or `"allow_mutation": true` in MCP tool arguments |
| `.deb` architecture mismatch on install | Rootless requires `iphoneos-arm64`, RootHide requires `iphoneos-arm64e` (never mix); the TrollStore edition ([IOSDecryptHubTrollStore](https://github.com/decrypthub/IOSDecryptHubTrollStore)) is archived and unmaintained |

---

## Documentation

| Document | Contents |
|---|---|
| [docs/INDEX.md](docs/INDEX.md) | Repository source and implementation index |
| [cli/QUICKSTART.md](cli/QUICKSTART.md) | 5-minute AI Agent quick start (`idh doctor` & prompt examples) |
| [cli/README.en.md](cli/README.en.md) | `idh` CLI, 10 MCP tools, archive export, and streaming pulls |
| [docs/PRODUCT_ARCHITECTURE.md](docs/PRODUCT_ARCHITECTURE.md) | Product architecture, single-deb packaging, and delivery boundaries |
| [docs/ARCHITECTURE_DECOUPLING_2026-11-28.md](docs/ARCHITECTURE_DECOUPLING_2026-11-28.md) | Capability decoupling and device-domain service design |
| [contracts/idh-device-v1.json](contracts/idh-device-v1.json) | Authoritative `idh.device/1` contract |
| [docs/MANAGER_UI.md](docs/MANAGER_UI.md) | Native UIKit Manager pages, status semantics, and interactions |
| [docs/HOOK_AND_TRACE_DESIGN.md](docs/HOOK_AND_TRACE_DESIGN.md) | Hook / ABI / event / QBDI trace technical design |
| [docs/LISTENER_BOUNDARY.md](docs/LISTENER_BOUNDARY.md) | Listener ports, loopback Agent guarantee, and LAN boundary gates |
| [docs/PROGRESS.md](docs/PROGRESS.md) | Release milestones, verification evidence, and open items |
| [AGENTS.md](AGENTS.md) | Engineering constraints, architecture red lines, and workflow rules |

---

## DecryptHub Ecosystem

- [DecryptHub](https://decrypthub.com/) · [GitHub org](https://github.com/decrypthub) · [Telegram Group](https://t.me/decrypthubteam)
- [IOSDecryptHub site & signed APT repository](https://ios.decrypthub.com/)
- [IOSDecryptHubTrollStore (TrollStore edition, archived / unmaintained)](https://github.com/decrypthub/IOSDecryptHubTrollStore)
- [AndroidDecryptHub (ADH)](https://github.com/decrypthub/AndroidDecryptHub)
- [WebDecryptHub (WDH)](https://github.com/decrypthub/WebDecryptHub)

## License

Original source code is [MIT-licensed](LICENSE); third-party notices are listed in [NOTICE](NOTICE).

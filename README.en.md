# IOSDecryptHub · Jailbreak edition

[中文](README.md) | **English**

> Current builds are jailbreak-only: rootless / RootHide. `make` builds the internal rootless Agent; `make deb` builds complete packages. The phone exposes the domain device API (`idh.device/1`); standard MCP and CLI live in this repository under [`cli/`](cli/README.en.md) (PyPI `ios-decrypt-hub`). There is no dev/TrollStore product, phone MCP server, embedded full analysis page, or floating UI in this tree. See [native boundaries](docs/NATIVE_DOMAIN_BOUNDARY_2026-11-28.md). Sibling projects: [AndroidDecryptHub (ADH)](https://github.com/decrypthub/AndroidDecryptHub) · [WebDecryptHub (WDH)](https://github.com/decrypthub/WebDecryptHub) · [IOSDecryptHub TrollStore](https://github.com/decrypthub/IOSDecryptHubTrollStore).

An AI-Agent-first jailbreak runtime forensics and reverse-engineering toolkit for rootless / RootHide iOS devices (iOS 15+). The device ships as one complete `.deb` containing the persistent `idhjd` daemon, native Manager app, lightweight injection Loader, and in-process Agent, updated together through the signed APT repository at [ios.decrypthub.com](https://ios.decrypthub.com/).

The [TrollStore edition](https://github.com/decrypthub/IOSDecryptHubTrollStore) is a separate project. Each project maintains its own `main` branch, versions, and releases.

This is the canonical jailbreak repository under the `decrypthub` organization. On 2026-11-16, development from `IOSDecryptHubJB` was consolidated here (see [consolidation notes](./docs/REPOSITORY_CONSOLIDATION_2026-11-16.md)); on 2026-12-21, `decrypthub/idh-cli` was merged into [`cli/`](cli/README.en.md) with full Git history and a single shared `contracts/idh-device-v1.json`.

## Current release & usage

- **Device complete packages ([v2.0.8](https://github.com/decrypthub/IOSDecryptHub/releases/tag/v2.0.8))**: Rootless (`iphoneos-arm64`) and RootHide (`iphoneos-arm64e`), `contractVersion: 4`, available via Sileo / Zebra from `https://ios.decrypthub.com/`.
- **Desktop CLI & MCP gateway ([`ios-decrypt-hub 2.1.0`](https://pypi.org/project/ios-decrypt-hub/2.1.0/))**: install with `uv tool install ios-decrypt-hub` or `pip install -U ios-decrypt-hub`, connect via USB (`idh connect usb`) or opt-in LAN, run `idh doctor`, and attach `idh mcp` to your AI client. See [`cli/QUICKSTART.md`](cli/QUICKSTART.md).
- **Issues & feedback**: [GitHub Issues](https://github.com/decrypthub/IOSDecryptHub/issues). For TrollStore devices, use [IOSDecryptHubTrollStore](https://github.com/decrypthub/IOSDecryptHubTrollStore).

For a fresh macOS checkout, prepare the iOS analysis libraries before building complete packages (Xcode and network access are required):

```bash
brew install dpkg ldid cmake ninja
bash tools/build_dobby_ios.sh
bash tools/build_qbdi_ios.sh
make test-updater
make deb
```

The static libraries are generated locally and are not tracked in Git. QBDI also builds LLVM, so its first build can take a while. CI uses the same dependency preparation and retains the complete rootless/RootHide package checks. Architecture limitations are documented under `vendor/`.

Design documents:

- [Product architecture and delivery](./docs/PRODUCT_ARCHITECTURE.md)
- [Manager UI](./docs/MANAGER_UI.md)
- [Hook and Trace](./docs/HOOK_AND_TRACE_DESIGN.md)
- [Progress](./docs/PROGRESS.md)

## DecryptHub Ecosystem

- [DecryptHub Community](https://decrypthub.com/) · [GitHub Organization](https://github.com/decrypthub)
- [IOSDecryptHub Website & Signed APT Repo](https://ios.decrypthub.com/)
- [IOSDecryptHubTrollStore (TrollStore Edition)](https://github.com/decrypthub/IOSDecryptHubTrollStore)
- [AndroidDecryptHub (ADH)](https://github.com/decrypthub/AndroidDecryptHub)
- [WebDecryptHub (WDH)](https://github.com/decrypthub/WebDecryptHub)

[MIT license](./LICENSE); third-party notices: [NOTICE](./NOTICE).

# IDH 5-Minute Quickstart

[中文](QUICKSTART.md) | **English**

Install the package on your phone and `idh` on your computer to connect iOS runtime analysis to Claude Code, Codex, or Cursor in minutes.

## 1. Install on your iPhone (jailbroken iOS 15+)

1. Add the signed APT repository in Sileo or Zebra: `https://ios.decrypthub.com/`
2. Install **`com.iosdecrypthub`** (`iphoneos-arm64` for Rootless, `iphoneos-arm64e` for RootHide — do not mix architectures).
3. Open **IOSDecryptHub**, enable your target app, and **relaunch it**.

## 2. Install `idh` and run doctor (Python 3.10+)

```bash
pip install -U ios-decrypt-hub

# USB recommended (for LAN, enable it in Manager first and pass <PHONE_IP>:8088)
idh connect usb
idh doctor
```

Once `idh doctor` prints `IDH Doctor [READY]`, you are ready. Follow `Next steps` if anything needs attention.

## 3. Connect your AI client

**Claude Code**

```bash
claude mcp add ios-decrypt-hub -- idh mcp
```

**Codex / Cursor / Claude Desktop**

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

With multiple devices online, run `idh devices` first and change `args` to `["mcp", "--target", "<CONNECTION_ID>"]`.

## 4. Ask in plain language

`idh mcp` exposes **12 stable tools** (backed by **95 live capabilities**) and **7 auto-updated analysis skills** (`idh skills`):

- `signature-and-token-recovery`
- `static-linked-crypto`
- `dynamic-hook-and-trace`
- `async-causal-chain`
- `decrypt-dump-and-xref`
- `keychain-and-sandbox-forensics`
- `webkit-and-network-capture`

Example prompt:

> “Confirm the target app is online, then analyze how `X-Sign` in the `/api/v2/login` request I just triggered is computed. Cite event seqs and call stacks, and write an offline Python verification script.”

## Handy commands

```bash
idh status --json             # Connections & online processes
idh doctor --check-update     # Health check & CLI update check
idh update                    # Upgrade idh
idh skills                    # Inspect built-in analysis skills
```

More info: [IOSDecryptHub](https://github.com/decrypthub/IOSDecryptHub) · [Website & Docs](https://ios.decrypthub.com/docs.html) · [DecryptHub](https://decrypthub.com/)

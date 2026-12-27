# IDH 5 分钟上手指南

**中文** | [English](QUICKSTART.en.md)

手机装插件，电脑装 `idh`，几分钟就能把 iOS 运行时分析能力接进 Claude Code、Codex 或 Cursor。

## 1. 手机端安装（iOS 15+ 越狱）

1. 在 Sileo 或 Zebra 添加签名源：`https://ios.decrypthub.com/`
2. 安装 **`com.iosdecrypthub`**（Rootless 选 `iphoneos-arm64`，RootHide 选 `iphoneos-arm64e`，不要混装）。
3. 打开桌面上的 **IOSDecryptHub**，开启目标 App 后**重启该 App**。

## 2. 电脑端安装并体检（Python 3.10+）

```bash
pip install -U ios-decrypt-hub

# 推荐 USB 直连（走局域网请先在 Manager「连接」页开启 LAN，再用 <手机IP>:8088）
idh connect usb
idh doctor
```

看到 `IDH Doctor [READY]` 就表示已就绪；若有异常，按输出的 `Next steps` 处理即可。

## 3. 接入 AI 客户端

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

多台设备在线时，先运行 `idh devices` 查看连接 ID，再把 `args` 改为 `["mcp", "--target", "<CONNECTION_ID>"]`。

## 4. 直接提问

`idh mcp` 提供 **12 个稳定工具**（底层覆盖 **95 项能力**）和 **7 套自动更新的分析技能**（`idh skills` 可查看）：

- `signature-and-token-recovery`（签名与 Token 还原）
- `static-linked-crypto`（静态链接加密库抓 Key）
- `dynamic-hook-and-trace`（动态 Hook 与 QBDI Trace）
- `async-causal-chain`（异步调用链追踪）
- `decrypt-dump-and-xref`（脱壳与交叉引用）
- `keychain-and-sandbox-forensics`（Keychain 与沙盒取证）
- `webkit-and-network-capture`（WebKit 与网络排查）

示例 Prompt：

> “先确认目标 App 在线，然后分析刚才触发的 `/api/v2/login` 请求里 `X-Sign` 是怎么算的，给出带事件 seq 和调用栈的证据，并写一段可离线复算的 Python 验证脚本。”

## 常用维护命令

```bash
idh status --json             # 查看连接状态与在线进程
idh doctor --check-update     # 体检并检查 CLI 更新
idh update                    # 升级 idh
idh skills                    # 查看内置分析技能
```

更多说明：[IOSDecryptHub](https://github.com/decrypthub/IOSDecryptHub) · [官网与文档](https://ios.decrypthub.com/docs.html) · [DecryptHub](https://decrypthub.com/)

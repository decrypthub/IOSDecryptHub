# IDH 5 分钟上手指南（AI Agent 实战）

IDH 是一把面向 **AI Agent** 的 iOS 运行时取证与逆向分析神器：手机端负责采集、Hook、Trace、反汇编与砸壳，电脑端通过 `idh` 以标准 MCP 直接交给 Claude Code、Codex 等 AI 客户端。

---

## 第 1 步：在越狱 iPhone 上安装 IOSDecryptHub 2.0+

1. 在 Sileo 或 Zebra 添加签名越狱源：
   ```text
   https://ios.decrypthub.com/
   ```
2. 搜索并安装 **`com.iosdecrypthub`**（`2.0.x` 完整包）：
   - Rootless 选 `iphoneos-arm64`
   - RootHide 选 `iphoneos-arm64e`（两种架构不可混装）
3. 在桌面打开 **IOSDecryptHub** Manager，为目标 App 开启注入，然后**冷启动或重启**目标 App。

---

## 第 2 步：在电脑上安装 `idh` 并完成体检

```bash
uv tool install ios-decrypt-hub
# 或
pip install --upgrade ios-decrypt-hub
```

用数据线连接 iPhone（推荐 USB；若走局域网，先在手机 Manager 的「连接」页显式开启 LAN），运行：

```bash
idh connect usb          # 或 idh connect <手机IP>:8088
idh doctor               # 一键检查环境、USB、协议合同、Skill 数量与在线 App
```

看到 `IDH Doctor [READY]` 即表示整条链路已通。若出现异常，直接按 `Next steps` 给出的命令处理即可。

---

## 第 3 步：接入你的 AI Agent（Claude Code / Codex / Cursor）

### Claude Code
```bash
claude mcp add ios-decrypt-hub -- idh mcp
```

### 通用 MCP 配置（Codex / Cursor / Claude Desktop）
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

多台设备同时在线时，将 `args` 改为 `["mcp", "--target", "<CONNECTION_ID>"]`（通过 `idh devices` 查看）。

---

## 第 4 步：直接用自然语言指挥 AI Agent（实战示例）

`idh` 已内置 7 套逆向与取证 Skill（可通过 `idh skills` 查看，AI 也会通过 `idh_list_skills` / `idh_get_skill` 自动读取，且每 6 小时自动热更新）：

- `signature-and-token-recovery`：接口签名与 Token 算法定位闭环
- `static-linked-crypto`：静态链接加密库（CryptoSwift / 自带 OpenSSL）抓 Key
- `dynamic-hook-and-trace`：导入符号 / ObjC / Inline Hook 与 QBDI 原调用现场 Trace
- `async-causal-chain`：GCD / NSOperation / Swift Task 异步调用链追踪
- `decrypt-dump-and-xref`：Mach-O 砸壳与分页完整 Xref 定位
- `keychain-and-sandbox-forensics`：Keychain 与沙盒文件取证
- `webkit-and-network-capture`：WebKit 主动探针与网络层排查

### 示例 1：还原登录接口签名算法
> “先查 `idh_list_processes` 确认目标 App 在线，再按 `signature-and-token-recovery` 技能帮我分析刚才触发的 `/api/v2/login` 请求里的 `X-Sign` 是怎么算的，给出带事件 seq 和调用栈的证据，并写一段可离线复算的 Python 验证脚本。”

### 示例 2：排查静态链接加密库的加密密钥
> “我刚触发了支付请求，网络层能看到密文但加解密分类是空的。请先读 `static-linked-crypto` 技能，检查覆盖盲区和导入表，需要装 `hook_import` 抓内存前先告诉我方案等我确认。”

---

## 常用排障与维护命令

```bash
idh doctor --check-update     # 检查本地环境、设备状态与 PyPI 最新版
idh skills                    # 查看当前内置/热更新的全部逆向 Skill
idh update                    # 手动升级 idh 到最新 PyPI 版本
idh status --json             # 供脚本/Agent 使用的只读设备与缓存更新状态
```

---

## DecryptHub 生态

- [DecryptHub 社区官网](https://decrypthub.com/) · [GitHub 组织](https://github.com/decrypthub)
- [IOSDecryptHub 主仓](https://github.com/decrypthub/IOSDecryptHub) · [官网与签名 APT 源](https://ios.decrypthub.com/)
- [IOSDecryptHubTrollStore（巨魔版）](https://github.com/decrypthub/IOSDecryptHubTrollStore)
- [AndroidDecryptHub（ADH）](https://github.com/decrypthub/AndroidDecryptHub)
- [WebDecryptHub（WDH）](https://github.com/decrypthub/WebDecryptHub)

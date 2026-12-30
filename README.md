# IOSDecryptHub (IDH)

**中文** | [English](README.en.md)

![Version](https://img.shields.io/badge/version-v2.2.0-1f6feb)
![Platform](https://img.shields.io/badge/iOS-15%2B%20Rootless%20%7C%20RootHide-3ddc84)
![CLI](https://img.shields.io/badge/CLI-ios--decrypt--hub%202.4.0-8a5cf6)
![License](https://img.shields.io/badge/license-MIT-blue)
[![Telegram](https://img.shields.io/badge/Telegram-%40decrypthubteam-26A5E4?logo=telegram&logoColor=white)](https://t.me/decrypthubteam)

面向 **AI Agent** 的 iOS 越狱运行时分析工具。手机端装一个 `.deb` 整包，电脑端装 `idh`，就能直接让 Claude Code、Codex 或 Cursor 分析 App 的加解密、网络、文件、调用栈和二进制逻辑。

## 能做什么

- **运行时抓证据**：不需要代理或证书，直接记录常见加解密、网络请求、Keychain 与文件行为，并关联调用栈。
- **动态 Hook 与指令追踪**：支持 `hook_import`、`hook_method`、`hook_inline` 和 QBDI 指令轨迹（含访存记录与检查点过滤）。
- **内存、反汇编与砸壳**：支持 ASLR 安全的多跳指针链读取、符号化、交叉引用、反汇编以及 FairPlay 脱壳。
- **专为 AI 设计**：`idh mcp` 暴露 **24 个稳定工具**（15 个设备/拉取/轨迹/技能工具 + 9 个共享 PC 侧 VMP 静态/反汇编/Unicorn 仿真/Oracle 验真 `vmp_*` 工具；底层覆盖 **101 项能力**：82 项进程内 + 19 项设备级含 6 项 Mode-0 零注入 Mach 观测），内置 **7 套分析技能**。
- **按 App 隔离**：只在手机 Manager 勾选并重启的目标 App 中注入，未勾选应用不受影响；改状态操作必须显式确认。

## 快速开始

### 1. 手机端安装（iOS 15+ 越狱）

在 Sileo 或 Zebra 添加官方签名源，安装 `com.iosdecrypthub`（当前 **v2.2.0**，也可在 [v2.2.0 Release](https://github.com/decrypthub/IOSDecryptHub/releases/tag/v2.2.0) 下载 `.deb`）：

```text
https://ios.decrypthub.com/
```

- Rootless 越狱选 `iphoneos-arm64`
- RootHide 越狱选 `iphoneos-arm64e`（两种架构不要混装）

装好后打开桌面上的 **IOSDecryptHub**，勾选目标 App，再**重启该 App**。

### 2. 电脑端安装并连接（Python 3.10+）

```bash
pip install -U ios-decrypt-hub

# 推荐 USB 直连（也可先在手机 Manager「连接」页开启局域网，改用 <手机IP>:8088）
idh connect usb
idh doctor
```

看到 `IDH Doctor [READY]` 就说明链路已通。

### 3. 接入 AI 客户端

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

> 多台设备同时在线时，先运行 `idh devices` 查连接 ID，再把 `args` 改成 `["mcp", "--target", "<CONNECTION_ID>"]`。

接好后直接用自然语言提问即可，例如：

> “先确认目标 App 在线，再帮我分析刚才触发的登录请求里的 `X-Sign` 是怎么算的，给出带事件编号和调用栈的证据，并写一段能离线复算的 Python 验证脚本。”

## 常用 CLI 命令

```bash
idh status --json                                   # 查看连接与在线进程
idh tools --target <CONNECTION_ID> --json           # 查看当前设备实时能力
idh dump-memory 0x109229d80 85000 -o dump.bin       # 流式拉取内存
idh pull-trace -o trace.jsonl                       # 导出 QBDI 轨迹到电脑
idh analyze-trace --mode vmp trace.jsonl            # 离线分析 VMP 轨迹
idh skills                                          # 查看内置 7 套分析技能
```

## 说明与边界

- **仅限授权目标**：请仅在自有或已获授权的设备与应用上使用，不要将服务暴露到公网。
- **连接信任模型**：手机服务默认仅监听 `127.0.0.1:8088`；局域网模式需手动开启，仅限可信局域网使用（无账号鉴权）。
- **升级与卸载**：推荐在 Sileo / Zebra 整包升级。普通卸载（`remove`）会保留历史数据与勾选列表；`purge` 会彻底清空。
- **版本说明**：本仓 Release 的 `latest` 保留给旧更新器兼容，下载最新版本请直接访问 [v2.2.0 Release](https://github.com/decrypthub/IOSDecryptHub/releases/tag/v2.2.0) 或 APT 源。

## 文档与开发

- [官网与文档](https://ios.decrypthub.com/docs.html) · [5 分钟实战指南](cli/QUICKSTART.md) · [CLI 完整说明](cli/README.md)
- 架构与源码索引：[docs/INDEX.md](docs/INDEX.md) · [产品架构](docs/PRODUCT_ARCHITECTURE.md) · [Hook 与 Trace 设计](docs/HOOK_AND_TRACE_DESIGN.md) · [监听边界](docs/LISTENER_BOUNDARY.md)
- 从源码构建（需 macOS + Xcode + `dpkg`/`ldid`/`cmake`/`ninja`）：先跑 `tools/build_dobby_ios.sh` 与 `tools/build_qbdi_ios.sh`，再执行 `make deb`；CLI 测试：`cd cli && python -m pytest tests -q`。

## DecryptHub 生态

[DecryptHub 官网](https://decrypthub.com/) · [AndroidDecryptHub](https://github.com/decrypthub/AndroidDecryptHub) · [WebDecryptHub](https://github.com/decrypthub/WebDecryptHub)

## 许可证

自有代码采用 [MIT](LICENSE) 许可证，第三方声明见 [NOTICE](NOTICE)。

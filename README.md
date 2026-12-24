# IOSDecryptHub (IDH) · 越狱版

**中文** | [English](README.en.md)

![Version](https://img.shields.io/badge/version-v2.0.8-1f6feb)
![Platform](https://img.shields.io/badge/platform-iOS%2015%2B%20Rootless%20%7C%20RootHide-3ddc84)
![License](https://img.shields.io/badge/license-MIT-blue)
![CLI](https://img.shields.io/badge/CLI-ios--decrypt--hub%202.1.0-8a5cf6)

IOSDecryptHub（IDH）是面向 AI Agent 的 iOS 越狱运行时取证与逆向分析平台，支持 **Rootless / RootHide、iOS 15+**。手机端以一个 `.deb` 整包交付常驻服务 `idhjd`、原生 Manager、注入 Loader 与目标进程内 Agent；电脑端 CLI（仓内 [`cli/`](cli/README.md)，PyPI `ios-decrypt-hub`）把设备能力以标准 MCP 与命令行提供给桌面 Agent。

当前版本 **v2.0.8**（**82 项原生能力**，`contractVersion: 4`，Rootless `arm64` + RootHide `arm64/arm64e`），配套 CLI **`ios-decrypt-hub 2.1.0`**（10 项稳定 MCP 工具、7 套 AI 逆向 Skill）。巨魔版由独立仓库 [IOSDecryptHubTrollStore](https://github.com/decrypthub/IOSDecryptHubTrollStore) 维护。

同家族项目：[DecryptHub 官网](https://decrypthub.com/) · [GitHub 组织](https://github.com/decrypthub) · [AndroidDecryptHub (ADH)](https://github.com/decrypthub/AndroidDecryptHub) · [WebDecryptHub (WDH)](https://github.com/decrypthub/WebDecryptHub)

## 核心能力

| 域 | 能力 |
|---|---|
| **Hook 与 Trace** | `hook_import`（fishhook）、`hook_method`（ObjC）、`hook_inline`（Dobby / 可执行内存）、`trace_live_arm` / `trace_live_read`（QBDI 原调用现场）、控制流 Trace、Swift Task / GCD / NSOperation 异步因果链 |
| **运行时采集** | 哈希/HMAC/对称与非对称加解密、Keychain、文件 I/O、网络请求响应、WebKit 探针与系统行为；事件支持 `query_events` / `wait_events` / `export_events` 与 `correlate_request` 关联 |
| **内存、符号与镜像** | 内存读取/搜索/映射、ASLR `module+offset` 多跳指针链读取、Mach-O 信息、导入表/函数列表、符号解析、字符串/Selector/函数引用、反汇编与函数分析、ARM64 常量重建 |
| **ObjC / Swift 运行时** | ObjC 方法查询、实例查找、ivar 转储、`objc_call`、GPB 消息构造、数据导出；Swift 任务/异步状态读取 |
| **砸壳、文件与 Dump** | 应用镜像、进程/资源 HTTP、`dump_status` / `start_dump`、文件枚举/读取/导出、`idh pull-image`、跨进程代际资源围栏 |
| **Agent 控制面** | 82 项原生能力、设备 API `idh.device/1`、10 项 CLI MCP 工具（含 `idh_quick_triage`、`idh_read_memory_chain`、`idh_batch_operations`）、7 套内置/热更新 AI 逆向 Skill |

完整操作目录以设备 `idh tools` / `idh_list_capabilities` 返回为准；设计与边界见 [docs/HOOK_AND_TRACE_DESIGN.md](docs/HOOK_AND_TRACE_DESIGN.md) 与 [docs/INDEX.md](docs/INDEX.md)。

## 架构

```text
PC      AI Agent / CLI (idh) / MCP gateway
            │  USB (usbmux) or opt-in LAN
            ▼
Phone   idhjd (port 8088)  ──  scope · sessions · storage · bounded analysis · device API
            ├── Manager (UIKit)   injection scope, status, connection, LAN switch
            ├── Loader (static UIKit filter) ──► target app
            └── Agent (in-process)  hooks · capture · trace · dump · bounded IPC
```

- **Agent**：注入目标进程，只做采集、Hook、有限运行时操作/Trace 与有界 IPC；命中线程不写盘、不发网络、不做完整符号化。进程内资源 HTTP（`8089..8108`）永久只绑定 `127.0.0.1`。
- **Loader**：静态 UIKit Filter，按 scope 快照判断是否加载完整 Agent；未选中的应用只进入轻量 Loader，WebKit XPC / AppEx 进程被隔离。
- **`idhjd`**：设备常驻服务，固定监听 `8088`（默认仅 `127.0.0.1`，显式开启 LAN 后放开），管理 scope、会话、存储、有界分析与设备领域 API；不对外提供 MCP。
- **Manager**：原生 UIKit（Objective-C）管理界面，只通过本机接口读写有限业务配置，不直接修改 root 配置或执行任意 shell。
- **CLI**（`cli/`）：`idh` 负责设备连接、能力发现/调用、导出、`doctor` 自检与 stdio MCP 网关（10 个稳定工具）。

## 快速开始

### 环境要求

- 越狱 iOS 15+ 设备：Rootless（`iphoneos-arm64`）或 RootHide（`iphoneos-arm64e`）。
- 电脑安装 Python 3.10+ 与 `ios-decrypt-hub` CLI；USB 连接通过 usbmux，或先在 Manager 中显式开启局域网。
- 从源码构建需要 macOS、Xcode，以及 `dpkg`、`ldid`、`cmake`、`ninja`。

### 1. 安装手机整包

在 Sileo / Zebra 添加签名 APT 源 [https://ios.decrypthub.com/](https://ios.decrypthub.com/)，安装或更新 `IOSDecryptHub`。整包同时更新 `idhjd`、Manager、Loader、Agent 与资源，不需要手工拼装 dylib。也可以从 [v2.0.8 Release](https://github.com/decrypthub/IOSDecryptHub/releases/tag/v2.0.8) 获取 Rootless / RootHide 两种架构的 `.deb`。

在 Manager 中为目标应用开启注入并保存，然后启动或重启目标应用。

### 2. 安装 CLI 并连接

```bash
uv tool install ios-decrypt-hub
# 或：pip install -U ios-decrypt-hub

idh connect usb                  # USB；多台设备用 idh connect usb:<UDID>
# 或：idh connect <HOST>:8088     # Manager 显式开启 LAN 后
idh devices --json
idh doctor                       # 一键检查环境、USB、协议合同、Skill 与在线 App
```

### 3. 接入 MCP 客户端

```bash
claude mcp add ios-decrypt-hub -- idh mcp
```

通用 MCP 配置（Codex / Cursor / Claude Desktop）：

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

多台设备同时在线时，将 `args` 改为 `["mcp", "--target", "<CONNECTION_ID>"]`（连接 ID 通过 `idh devices` 获取）。设备能力目录先通过 `idh tools --target <CONNECTION_ID> --json` 查看，再按精确操作名调用。

### 4. 常用命令

```bash
idh status --json
idh tools --target <CONNECTION_ID> --json
idh call <CONNECTION_ID> get_injection_scope --json
idh call <CONNECTION_ID> <OPERATION> --arguments '<JSON>' --json
idh skills                       # 查看 7 套内置 AI 逆向 Skill
idh mcp --target <CONNECTION_ID>
```

修改设备状态的操作需显式加 `--allow-mutation`；写入确认由设备侧校验，不通过 CLI 绕过。完整 CLI 说明见 [cli/README.md](cli/README.md)，5 分钟上手见 [cli/QUICKSTART.md](cli/QUICKSTART.md)。

### 从源码构建

```bash
brew install dpkg ldid cmake ninja
bash tools/build_dobby_ios.sh    # Dobby 静态库（arm64 + arm64e）
bash tools/build_qbdi_ios.sh     # QBDI/LLVM 静态库（耗时较长）
make test-updater                # 无需网络的版本选择/更新边界回归
make test-hook-runtime test-unwind-runtime test-hook-ios-build
make test-flow-runtime
make deb                         # 生成 Rootless 与 RootHide 完整包
```

Dobby/QBDI 静态库属于本机构建产物，不纳入 Git；QBDI 首次构建会编译 LLVM，耗时较长。arm64e 支持范围与限制见 `vendor/` 下说明。完整构建、签名与真机验收范围见 [docs/PROGRESS.md](docs/PROGRESS.md) 与 [AGENTS.md](AGENTS.md)。

## 项目结构

```text
src/core/capabilities/  82 项原生能力（独立领域编译单元与 schema catalog）
src/core/               能力分发、Hook、内存、事件等原生引擎
src/hooks/              加密/行为 Hook
src/trace/              Trace 与事件采集
src/session/            会话、Mach IPC、身份与资源围栏
src/loader.m            静态注入 Loader
daemon/                 idhjd 常驻服务与设备 API
app/                    Manager（原生 UIKit / Objective-C）
cli/                    idh CLI、MCP 网关、7 套 AI 逆向 Skill
contracts/              idh.device/1 设备合同
vendor/                 Dobby / QBDI 等第三方依赖
repo/                   APT 仓库与发布资源
tools/                  构建、签名、依赖与验收脚本
docs/                   架构、Hook/Trace、Manager、监听边界与进度文档
```

## 版本与兼容性

- **设备整包**：当前主线 `v2.0.8`，Rootless / RootHide 双架构，最低 iOS 15.0，`contractVersion: 4`；通过唯一规范 APT 源 `https://ios.decrypthub.com/` 整包升级。
- **电脑端 CLI**：`ios-decrypt-hub 2.1.0`，匹配设备 `2.x.y` 合同；提供 `idh doctor`、`idh pull-image`、`idh mcp` 与 10 项稳定 MCP 工具。
- **协议策略**：按当前合同演进，不保留旧 v1 协议自动转换或降级；手机与电脑须使用匹配版本。TrollStore 版由独立仓库维护，不复用越狱版版本或分支。
- 2026-11-16 本仓承接原 `IOSDecryptHubJB` 开发历史；2026-12-21 原 `decrypthub/idh-cli` 并入本仓 `cli/`，详见 [仓库整合说明](docs/REPOSITORY_CONSOLIDATION_2026-11-16.md)。

## 安全边界与限制

- 仅在拥有或已获授权的应用/设备上使用。默认 `idhjd` 只监听 `127.0.0.1:8088`，LAN 必须由 Manager 显式开启；当前采用 Frida 式传输信任（无自定义 Bearer/账号认证），不要暴露到公网或不可信网络。
- 目标进程内 Agent 的资源 HTTP 端口 `8089..8108` 永久仅绑定回环，不响应 `listen-remote`，外部访问只经 `idhjd` 代理与来源围栏。
- 注入范围默认为空，按 App 显式授权；未选中 App 仅运行轻量 Loader。关闭注入不会自动杀死目标进程，需通过显式操作停止/重启应用。
- 当前仅支持越狱 Rootless / RootHide；开发版、手机 MCP、桌面 Web 面板与浮窗已从本仓产品树退役。隔离模拟与单元测试通过不等同于真机整包验收。
- 完整安全边界与监听合同见 [docs/LISTENER_BOUNDARY.md](docs/LISTENER_BOUNDARY.md)、[docs/NATIVE_DOMAIN_BOUNDARY_2026-11-28.md](docs/NATIVE_DOMAIN_BOUNDARY_2026-11-28.md) 与 [docs/PROGRESS.md](docs/PROGRESS.md)。

## 文档

| 文档 | 内容 |
|---|---|
| [docs/INDEX.md](docs/INDEX.md) | 文档总索引与源码入口 |
| [docs/PRODUCT_ARCHITECTURE.md](docs/PRODUCT_ARCHITECTURE.md) | 产品架构、整包与交付边界 |
| [docs/ARCHITECTURE_DECOUPLING_2026-11-28.md](docs/ARCHITECTURE_DECOUPLING_2026-11-28.md) | 能力解耦与设备领域合同 |
| [contracts/idh-device-v1.json](contracts/idh-device-v1.json) | `idh.device/1` 设备合同 |
| [docs/MANAGER_UI.md](docs/MANAGER_UI.md) | Manager 页面与交互 |
| [docs/HOOK_AND_TRACE_DESIGN.md](docs/HOOK_AND_TRACE_DESIGN.md) | Hook / ABI / 事件 / Trace 设计 |
| [docs/LISTENER_BOUNDARY.md](docs/LISTENER_BOUNDARY.md) | 监听端口与 LAN 边界 |
| [docs/PROGRESS.md](docs/PROGRESS.md) | 当前进度、验证与待补验项 |
| [cli/README.md](cli/README.md) · [cli/QUICKSTART.md](cli/QUICKSTART.md) | CLI / MCP 指南与 5 分钟上手 |
| [AGENTS.md](AGENTS.md) | 开发边界与协作约束 |

## DecryptHub 生态

- [DecryptHub 官网](https://decrypthub.com/) · [GitHub 组织](https://github.com/decrypthub)
- [IOSDecryptHub 官网与签名 APT 源](https://ios.decrypthub.com/)
- [IOSDecryptHubTrollStore（巨魔版）](https://github.com/decrypthub/IOSDecryptHubTrollStore)
- [AndroidDecryptHub (ADH)](https://github.com/decrypthub/AndroidDecryptHub)
- [WebDecryptHub (WDH)](https://github.com/decrypthub/WebDecryptHub)

## 许可证

本仓库自有代码使用 [MIT](LICENSE)；第三方组件声明见 [NOTICE](NOTICE)。

# IOSDecryptHub (IDH) · 越狱版

**中文** | [English](README.en.md)

![Version](https://img.shields.io/badge/version-v2.0.9-1f6feb)
![Platform](https://img.shields.io/badge/platform-iOS%2015%2B%20Rootless%20%7C%20RootHide-3ddc84)
![CLI](https://img.shields.io/badge/CLI-ios--decrypt--hub%202.2.0-8a5cf6)
![License](https://img.shields.io/badge/license-MIT-blue)
[![Telegram](https://img.shields.io/badge/Telegram-%40decrypthubteam-26A5E4?logo=telegram&logoColor=white)](https://t.me/decrypthubteam)

**IOSDecryptHub（IDH）** 是面向 AI Agent 的 iOS 越狱运行时取证与逆向分析平台，支持 **iOS 15+ Rootless（`iphoneos-arm64`）与 RootHide（`iphoneos-arm64e`）**。

手机端以**单个 `.deb` 整包**交付常驻服务 `idhjd`、原生 Manager App、注入 Loader 与目标进程内 Agent，通过统一的 `idh.device/1` 设备领域接口暴露采集、Hook、Trace、反汇编、内存、符号、文件与砸壳能力；电脑端 CLI（仓内 [`cli/`](cli/README.md)，PyPI 包 `ios-decrypt-hub`）将这些能力封装为**标准 stdio MCP、脚本化命令行与 7 套 AI 逆向 Skill**，直接交给 Claude Code、Codex、Cursor 等 AI Agent 驱动。

- **当前版本**：设备整包 **v2.0.9**（**82 项原生能力**，`contractVersion: 4`，IPC 3），配套 CLI **`ios-decrypt-hub 2.2.0`**（**12 项稳定 MCP 工具**、**7 套内置/热更新 AI 逆向 Skill**）。
- **Agent-First 定位**：电脑端不提供面向人类操作的 Web 面板，所有分析与逆向流程收敛为 MCP 与 CLI；巨魔版 [IOSDecryptHubTrollStore](https://github.com/decrypthub/IOSDecryptHubTrollStore) 已归档停止维护。

同家族项目：[DecryptHub 官网](https://decrypthub.com/) · [GitHub 组织](https://github.com/decrypthub) · [Telegram 交流群](https://t.me/decrypthubteam) · [AndroidDecryptHub (ADH)](https://github.com/decrypthub/AndroidDecryptHub) · [WebDecryptHub (WDH)](https://github.com/decrypthub/WebDecryptHub)

---

## 目录

- [核心能力与工程保障](#核心能力与工程保障)
- [架构与组件职责](#架构与组件职责)
- [快速开始](#快速开始)
- [连接 AI Agent：12 项 MCP 工具与 7 套内置 Skill](#连接-ai-agent12-项-mcp-工具与-7-套内置-skill)
- [常用 CLI 命令与数据口径](#常用-cli-命令与数据口径)
- [从源码构建与测试](#从源码构建与测试)
- [项目结构](#项目结构)
- [版本、升级与卸载行为](#版本升级与卸载行为)
- [安全边界与限制](#安全边界与限制)
- [常见问题排查](#常见问题排查)
- [文档导航](#文档导航)
- [许可证](#许可证)

---

## 核心能力与工程保障

### 1. 82 项原生能力覆盖范围

| 能力域 | 具体能力与代表操作 | 说明 |
|---|---|---|
| **Hook 与 Trace** | `hook_import`（fishhook，支持单镜像重绑定）、`hook_method`（ObjC）、`hook_inline`（Dobby / 可执行内存）、`trace_live_arm` / `trace_live_read`（QBDI 原调用现场）、`trace_function`、控制流与异步因果链 | 支持 `capture_memory`（单次上限 64KB，截断显式回显）、`capture_multi`（`x0`–`x28` 多窗口）、`update_slot` 热调配置、`capture_callstack` 开关，以及 GCD / NSOperation / Swift Task 跨线程因果关联 |
| **运行时采集与关联** | 哈希/HMAC、对称与非对称加解密、Keychain、文件 I/O、网络请求/响应、WebKit 主动探针与系统行为；`query_events` / `wait_events` / `export_events` / `correlate_request` | 归档事件载荷支持至 4096B，支持按分类 `0..8`、上下文与 `agentSeq` 过滤，以及将网络请求与加解密事件做关联去重 |
| **内存、符号与二进制分析** | `read_memory`（单次 256KB / base64）、内存搜索与映射、ASLR `module+offset` 多跳指针链读取、Mach-O 信息、`list_imports`（分页）、`symbolicate`、字符串/Selector/函数 xref、`disassemble_function`、ARM64 常量重建 | 区分 `code` / `stub` / `data` 段避免数据段伪符号；导入桩反汇编自动解析 `stub_target` 与目标符号 |
| **ObjC / Swift 运行时** | ObjC 类与方法查询、活体实例查找、ivar 转储、`objc_call`（最多 24 参数 + 句柄池续期 `extend_handle`）、GPB 消息构造、Swift Task/异步状态读取 | 全仓零 `objc_copyClassList()` 调用，改用 `vm_read_overwrite` 与 `_dyld_image_count()` + `objc_copyClassNamesForImage()`，避免触发 Swift 泛型类元数据崩溃 |
| **砸壳、文件与镜像导出** | `list_loaded_images`（过滤分页）、`dump_status` / `start_dump`、沙盒文件枚举/分片读取、`idh dump-memory`、`idh pull-file`、`idh pull-image` | 进程资源 HTTP 严格绑定设备、App 与 `processGeneration` / PID 围栏，防止跨进程误读 |
| **设备与 Agent 控制面** | `idh.device/1` 统一领域接口、10 项稳定 CLI MCP 工具（含 `idh_quick_triage` / `idh_read_memory_chain` / `idh_batch_operations`）、7 套内置/热更新 AI 逆向 Skill | 写操作由设备侧与 CLI 双重确认门禁保护（`--allow-mutation` / `allow_mutation=true`），单在线进程支持自动绑定并返回 `_resolvedProcess` |

### 2. 面向实战的稳定性硬检（v2.0.6 – v2.0.8）

- **防误 Hook 与防漂移**：`hook_inline` 安装前硬检导入桩（`__stubs`/`__auth_stubs`/`__objc_stubs` 引导改用 `hook_import`）、函数体内 16 字节 PC-relative/分支指令预检，以及 `expected_symbol`/`expected_vmaddr`/`image_uuid` 校验，未通过前不占用 Hook 槽位。
- **VMP 安全栈展开**：引入 `arm64_step_frame_safe` 校验 `sp`/`fp` 合法性，防止无标准帧指针或 VMP 混淆函数触发 `libunwind` 崩溃。
- **独立 `fast_read` 读通道**：将高频只读（并发 4）、等待（并发 1）与普通调用（并发 1）分道处理，避免重调用阻塞事件与状态查询。
- **WebKit XPC / AppEx 隔离**：v2.0.8 将 WebKit XPC 与 AppEx 进程彻底排除在 Loader 与 Mach IPC 之外，避免第三方浏览器断网或异常。

完整操作目录以在线设备返回的 `idh tools` / `idh_list_capabilities` 为准；Hook 与 Trace 设计细节见 [docs/HOOK_AND_TRACE_DESIGN.md](docs/HOOK_AND_TRACE_DESIGN.md)。

---

## 架构与组件职责

```text
电脑 PC    AI Agent (Claude Code / Codex / Cursor)
               │  stdio MCP (10 项稳定工具 + 7 套内置 Skill)
           idh CLI (cli/, PyPI ios-decrypt-hub 2.2.0)
               │  USB (usbmux，推荐) 或 局域网 HTTP (Manager 显式开启)
               ▼
手机 iOS   idhjd LaunchDaemon (固定端口 8088，默认仅监听 127.0.0.1)
               · 注入范围 scope · 会话与 SQLite 存储 · 有界分析 · POST /api/device (idh.device/1)
               ├── Manager App (原生 UIKit / Objective-C)
               │     3 Tab（首页 / 应用 / 连接）+ 设置；仅经本机 IPC 调用有限业务接口
               ├── Loader (静态 UIKit Filter, src/loader.m)
               │     按 scope 快照决定是否加载完整 Agent；未选中 App 停留在轻量 Loader
               └── Agent dylib (目标 App 进程内)
                     82 项原生能力 · Mach IPC · 进程资源 HTTP (8089..8108 永久仅绑定 127.0.0.1)
```

- **Agent（`src/core/capabilities/`，9 个独立领域编译单元）**：运行在目标进程内，只负责采集、Hook、有限运行时操作/Trace 与有界 IPC。命中线程**不写盘、不发网络、不做完整符号化**。进程内资源 HTTP 端口 `8089..8108` 永久仅绑定 `127.0.0.1`，不响应 LAN 开关，外部只能经 `idhjd` 校验证书/代际后代理访问。
- **Loader（`src/loader.m`）**：静态 UIKit Filter，启动路径直接读取版本化 scope 快照，不等待 daemon 同步 RPC；未授权 App 仅停留轻量 Loader，WebKit XPC / AppEx 进程被直接屏蔽。
- **`idhjd`（`daemon/`）**：常驻 LaunchDaemon，是注入范围、运行进程登记、配置回执与原始事件归档的唯一真源。固定监听 `8088`（默认仅回环，Manager 显式开启 LAN 后才放开），提供 `idh.device/1` 领域 API，**不在手机端暴露 MCP**。
- **Manager（`app/`，原生 UIKit / Objective-C）**：包含首页、应用（个人 / 系统 / 已启用三档筛选，核心系统进程锁定保护）、连接（USB 指引与显式 LAN 开关）与设置（越狱源一键添加、状态诊断导出）。仅通过本机 IPC 发有限业务请求，不直接写 root 文件或执行任意 shell。
- **CLI（`cli/`，Python 3.10+）**：`idh` 负责 USB（usbmux）/ LAN 连接、设备与进程发现、能力调用、固定边界事件导出、大块内存/文件/镜像流式拉取、`idh doctor` 体检与标准 stdio MCP 网关。

---

## 快速开始

### 环境要求

- **手机端**：越狱 iOS 15.0+ 设备：
  - **Rootless** 越狱（如 Dopamine）→ 安装 `iphoneos-arm64` 包
  - **RootHide** 越狱 → 安装 `iphoneos-arm64e` 包（两种架构**不可混装**）
- **电脑端**：Windows / macOS / Linux，安装 Python 3.10+ 与 `ios-decrypt-hub 2.2.0`。
- **连接方式**：推荐数据线 **USB**（由 `idh` 通过 usbmux 转发，无需开启 LAN）；或先在手机 Manager 的 **连接** 页显式开启 **局域网**。

### 第 1 步：在越狱 iPhone 上安装整包并开启注入

1. 在 Sileo 或 Zebra 中添加官方签名 APT 源：
   ```text
   https://ios.decrypthub.com/
   ```
2. 搜索并安装 **`com.iosdecrypthub`**（当前版本 `v2.0.9`）。整包会一次性安装并同步 `idhjd`、Manager、Loader、Agent 与配套资源，无需手工拼装 dylib。
   - 也可直接从 [v2.0.9 Release](https://github.com/decrypthub/IOSDecryptHub/releases/tag/v2.0.9) 下载对应架构的 `.deb` 手动安装。
3. 打开桌面上的 **IOSDecryptHub** Manager：
   - 切到 **应用** 页，打开目标 App 的注入开关（保存即持久化，不会自动杀掉正在运行的应用）；
   - **冷启动或重启**目标 App（可在应用详情页显式点击重启，或手动划掉重开）。

### 第 2 步：在电脑安装 `idh` 并完成连接与体检

```bash
# 安装或升级 CLI（推荐 uv，也可用 pip）
uv tool install ios-decrypt-hub
# 或：pip install -U ios-decrypt-hub

# 方式一（推荐）：USB 连接（多台设备用 idh connect usb:<UDID>）
idh connect usb

# 方式二：局域网连接（需先在手机 Manager「连接」页开启 LAN，切勿填手机上的 127.0.0.1）
# idh connect <手机IP>:8088

# 查看已保存设备连接 ID
idh devices --json

# 一键体检：验证环境、USB/LAN 连通性、协议合同、Skill 数量与在线 App
idh doctor
```

终端显示 **`IDH Doctor [READY]`** 即表示手机端、协议合同与在线进程链路全部就绪；若某项未就绪，直接按输出末尾的 `Next steps` 指引处理即可。

### 第 3 步：接入 MCP 客户端

**Claude Code**：
```bash
claude mcp add ios-decrypt-hub -- idh mcp
```

**Codex / Cursor / Claude Desktop 通用 JSON 配置**：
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

> 多台越狱设备同时在线时，不要让客户端猜测设备，请先用 `idh devices` 获取精确 `<CONNECTION_ID>`，并将 `args` 改为 `["mcp", "--target", "<CONNECTION_ID>"]`。

---

## 连接 AI Agent：12 项 MCP 工具与 7 套内置 Skill

### 为什么对外暴露 12 项固定 MCP 工具？

目标 App 可能随时启动、重启或离线。如果把 82 项进程级能力直接铺成动态 MCP 工具，AI 客户端缓存的工具列表很容易失效。因此 IDH 通过 `idh mcp` 对外提供 **12 项长期稳定的工具**：由发现工具读取当前设备的实时能力 schema，再由调用/组合/离线轨迹分析工具按精确操作名执行，既不污染模型上下文，又能感知任意在线进程的真实能力。

| MCP 工具 | 用途 |
|---|---|
| `idh_quick_triage` | **推荐起点**：一键只读侦察，单次返回在线进程、聚焦目标统计、动态 Hook 列表、App 镜像（ASLR 基址/UUID）与推荐下一步 |
| `idh_list_processes` | 列出真实在线的已登记进程（含 `bundleId` / `pid` / `processGeneration`）；空列表仅表示当前无在线目标，不等于设备离线 |
| `idh_list_capabilities` | 查询当前设备/进程的真实能力目录与参数 schema（支持 `names` 精确查、`match`、`offset`/`limit` 分页与 `detail=full`） |
| `idh_call_operation` | 按精确 `operation` 与 `arguments` 调用任意设备/进程能力（单在线进程省略代际时自动绑定并返回 `_resolvedProcess`；写操作需 `allow_mutation=true`） |
| `idh_read_memory_chain` | ASLR 安全指针链多跳读取（支持绝对地址或 `main+0x...`/`image+0x...` + 最多 8 跳偏移 + ARM64e PAC 剥离），自动解码 hex/ASCII/u32/u64/cString |
| `idh_batch_operations` | 单次往返顺序执行 1..16 个领域操作，共享进程代际并严格保留每步 `allow_mutation=true` 写门禁 |
| `idh_process_snapshot` | 拉取目标进程状态、诊断与完整设置快照（绑定进程代际） |
| `idh_export_events` | 按固定 `seq` 边界分页归档事件并原子落盘为本地 JSON 文件，返回路径、SHA-256 与导出范围 |
| `idh_pull_trace` | 分页拉取完整 `trace_live_read` QBDI 轨迹（含寄存器与可选 `mem[]` 访存记录）并原子落盘为本地 JSONL + `.meta.json` |
| `idh_analyze_trace` | 纯 PC 侧 VMP 轨迹离线分析引擎：`vmp`（识别间接跳转 Dispatcher、折叠 Handler、发现 S-box/白盒查表 LUT、VM 状态区与加密密度窗口）、`slice`（跨 `str→ldr` 内存感知反向污点切片）与 `diff`（差异轨迹首分叉定位） |
| `idh_list_skills` | 列出内置/热更新的 7 套 iOS 逆向取证 Skill（纯本机只读，不触达手机） |
| `idh_get_skill` | 按名称读取指定逆向 Skill 的完整 Playbook（纯本机只读） |

### 内置 7 套 AI 逆向取证 Skill（每 6 小时自动热更新）

AI Agent 可通过 `idh_list_skills` / `idh_get_skill` 按场景加载实战规程（也可在终端运行 `idh skills` 查看）：

| Skill 名称 | 适用场景 |
|---|---|
| `signature-and-token-recovery` | 接口签名与 Token 算法定位闭环 |
| `static-linked-crypto` | 静态链接加密库（CryptoSwift / 内置 OpenSSL 等）抓 Key 与绕开盲区 |
| `dynamic-hook-and-trace` | `hook_import` / `hook_method` / `hook_inline` 与 QBDI 原调用现场 Trace |
| `async-causal-chain` | GCD / NSOperation / Swift Task 跨线程异步调用链追踪 |
| `decrypt-dump-and-xref` | Mach-O 砸壳与分页完整 Xref 定位 |
| `keychain-and-sandbox-forensics` | Keychain 与 App 沙盒文件取证 |
| `webkit-and-network-capture` | WebKit 主动探针与网络层排查 |

### 自然语言实战 Prompt 示例

- **还原登录接口签名算法**：
  > “先调 `idh_quick_triage` 确认目标 App 在线，再按 `signature-and-token-recovery` 技能帮我分析刚才触发的 `/api/v2/login` 请求里 `X-Sign` 是怎么算的，给出带事件 seq 和调用栈的证据，并写一段可离线复算的 Python 验证脚本。”
- **排查静态链接加密库的密钥**：
  > “我刚触发了支付请求，网络层能看到密文但加解密分类是空的。请先读 `static-linked-crypto` 技能，检查覆盖盲区和导入表，需要装 `hook_import` 抓内存前先告诉我方案等我确认。”

更多 5 分钟实战演示见 [cli/QUICKSTART.md](cli/QUICKSTART.md)。

---

## 常用 CLI 命令与数据口径

### 命令行直接操作

```bash
# 查看设备连接状态、缓存更新状态与在线进程
idh status --json

# 发现当前设备可用的精确操作名与参数 schema（先查再调，不猜参数）
idh tools --target <CONNECTION_ID> --json

# 只读调用示例
idh call <CONNECTION_ID> get_injection_scope --json

# 写操作必须显式传 --allow-mutation（设备侧同步校验，CLI 不可绕过）
idh call <CONNECTION_ID> <OPERATION> --arguments '<JSON>' --allow-mutation --json

# 固定 seq 边界归档导出事件到本地文件
idh export <CONNECTION_ID> --bundle-id <BUNDLE_ID> --output events.json

# 大块内存、沙盒文件与已加载 Mach-O 镜像流式拉取到本地
idh dump-memory 0x109229d80 85000 --bundle-id <BUNDLE_ID> -o table.bin
idh pull-file tmp/idh-captures/<gen>/blob.bin --bundle-id <BUNDLE_ID> -o blob.bin
idh pull-image <IMAGE_NAME> --bundle-id <BUNDLE_ID> -o image.bin

# 查看内置 Skill / 检查体检与升级 CLI
idh skills
idh doctor --check-update
idh update
```

### 事件分类编号与计数口径

- **`categories` 整数映射**（用于 `idh_export_events` / `read_app_events` / `query_events`）：
  `0` `digest`（MD5/SHA 等） · `1` `hmac` · `2` `sym`（AES/DES/SM4 等） · `3` `asym`（RSA/EC 等） · `4` `file`（文件 I/O） · `5` `sys`（系统/设备信息） · `6` `net`（网络请求响应） · `7` `keychain`（Keychain 读写） · `8` `other`（动态 Hook 与其他事件）。
- **`byCategory` 与 `list_hooks.hits` 区分**：`byCategory` 统计的是当前内存 `DHLogStore` 保留窗口内各分类的事件条数（动态 Hook 归入 `other`）；`list_hooks` 的 `hits` 仅统计各动态 Hook 槽位的累计命中次数，两者口径不同。

完整 CLI 参考见 [cli/README.md](cli/README.md)。

---

## 从源码构建与测试

### 前置条件

- **原生设备整包**：macOS + Xcode + `dpkg`、`ldid`、`cmake`、`ninja`（Windows 本机无法编译 iOS 原生 `.deb`）。
- **电脑端 CLI**：Windows / macOS / Linux + Python 3.10+。

### 编译原生依赖与双架构整包（macOS）

```bash
brew install dpkg ldid cmake ninja

# 1. 首次构建本地原生静态库（产物不纳入 Git）
bash tools/build_dobby_ios.sh      # Dobby（arm64 + arm64e）
bash tools/build_qbdi_ios.sh       # QBDI / LLVM（arm64 + arm64e，首次编译较耗时）

# 2. 运行离线/宿主核心回归测试
make test-updater                  # 版本选择与更新边界回归
make test-hook-runtime test-unwind-runtime test-hook-ios-build
make test-flow-runtime             # 异常/longjmp 与 GCD 夹具

# 3. 一次性构建 Rootless 与 RootHide 完整 .deb（自动编译并打包全部组件，无需从巨魔仓复制 dylib）
make deb
```

### 运行电脑端 CLI 测试（全平台）

```bash
cd cli
python -m pip install -e ".[dev]"
python -m pytest tests -q
```

arm64e 支持范围与限制见 `vendor/` 下说明；完整构建、签名与真机验收记录见 [docs/PROGRESS.md](docs/PROGRESS.md) 与 [AGENTS.md](AGENTS.md)。

---

## 项目结构

```text
src/core/capabilities/  82 项原生能力（9 个独立领域编译单元与 schema catalog）
src/core/               统一能力分发、Hook 跳板、内存读取、VMP 安全栈展开与事件引擎
src/hooks/              加解密、网络、文件、Keychain 与 WebKit 行为 Hook
src/trace/              QBDI Live/Replay Trace 与异步因果链采集
src/session/            会话管理、Mach IPC、进程代际身份与资源 HTTP 围栏
src/loader.m            静态 UIKit Filter 注入 Loader
daemon/                 idhjd LaunchDaemon 常驻服务、SQLite 归档与 idh.device/1 API
app/                    Manager 原生管理客户端（UIKit / Objective-C）
cli/                    idh CLI、stdio MCP 网关与 7 套 AI 逆向 Skill（PyPI ios-decrypt-hub 2.2.0）
contracts/              idh.device/1 权威设备领域合同（与 CLI 逐字节同步）
vendor/                 Dobby / QBDI 等第三方依赖构建脚本与说明
repo/                   签名 APT 仓库与发布元数据
tools/                  依赖构建、签名、整包与验证脚本
docs/                   产品架构、解耦设计、Hook/Trace、Manager、监听边界与进度文档
```

---

## 版本、升级与卸载行为

- **唯一规范升级通道**：通过 Sileo / Zebra 订阅签名 APT 源 `https://ios.decrypthub.com/` 整包升级。`Manager`、`idhjd`、Loader、Agent 随同一 `.deb` 同步更新，不拆分成互不匹配的独立组件。
- **卸载与清理语义**：
  - `remove`（普通卸载）：停止服务、清理桌面图标与缓存，**保留** `/private/var/db/idhjd-v1` 历史库与用户注入 scope，重装后无缝衔接；
  - `purge`（彻底清除）：连同历史数据库、配置与更新状态全部清空（RootHide 同步清理 `/rootfs` 维护残留）。
- **协议与兼容策略**：当前主线 `v2.0.9` 与 `ios-decrypt-hub 2.2.0` 按 `2.x.y` 合同（首选 `contractVersion: 4`）演进，不保留旧 v1 协议自动降级。GitHub 的 `releases/latest` 仍刻意保留指向 `v1.27.5` 以兼容旧单引擎更新器，最新版请直接查看 [v2.0.9 Release](https://github.com/decrypthub/IOSDecryptHub/releases/tag/v2.0.9) 或 APT 源。
- **仓属历史**：2026-11-16 本仓承接原 `IOSDecryptHubJB` 越狱主线；2026-12-21 原 `decrypthub/idh-cli` 并入本仓 [`cli/`](cli/)，详见 [仓库整合说明](docs/REPOSITORY_CONSOLIDATION_2026-11-16.md)。

---

## 安全边界与限制

- **仅限授权目标**：仅在自有或已获明确授权的设备与应用上使用。
- **监听与信任模型**：`idhjd` 默认只监听 `127.0.0.1:8088`，仅在 Manager 中显式开启 LAN 后放开同网段访问。当前采用 Frida 式传输信任（无额外 Bearer/账户认证），**切勿暴露到公网或不可信网络**；关闭 LAN 开关会立刻停止非回环监听并断开已有远端连接。
- **Agent 资源端口隔离**：目标进程内 Agent 的资源 HTTP（`8089..8108`）永久仅绑定 `127.0.0.1`，忽略 LAN 标记，所有外部文件/符号/Dump 请求均经 `idhjd` 按实际 `X-IDH-Process-Generation` 与 `X-IDH-Process-Pid` 围栏代理。
- **注入与进程控制语义**：注入范围默认为空、按 App 显式授权，核心系统进程（如 SpringBoard）锁定保护。关闭某 App 注入只禁止后续启动加载并停止当前采集，**不会**自动杀死进程；停止或重启 App 均为带代际围栏的显式操作，不会伪称已从活进程卸载 dylib。
- **产品与验证边界**：本仓仅维护越狱 Rootless / RootHide；手机 MCP、电脑 Web 面板与浮窗已退役。宿主单元测试或模拟夹具通过不等同于双架构真机整包验收。详见 [docs/LISTENER_BOUNDARY.md](docs/LISTENER_BOUNDARY.md) 与 [docs/NATIVE_DOMAIN_BOUNDARY_2026-11-28.md](docs/NATIVE_DOMAIN_BOUNDARY_2026-11-28.md)。

---

## 常见问题排查

| 现象 | 原因与处理方式 |
|---|---|
| `idh doctor` 提示未发现设备或连接失败 | 优先使用 USB（`idh connect usb`）；若走 LAN，确认手机 Manager「连接」页已开启局域网，并用手机显示的局域网 IP（而非 `127.0.0.1`）执行 `idh connect <手机IP>:8088` |
| `idh_list_processes` 返回空列表 | 这不代表设备离线。确认在手机 Manager 已为目标 App 打开注入开关，并且**重启**了目标 App（开启开关不会热注入已运行进程） |
| 报错 `stale_generation` | 目标 App 已重启、PID/代际已更新，IDH 主动拒绝旧句柄以防误操作。重新调 `idh_list_processes` 或 `idh_quick_triage` 获取新 `processGeneration` 即可 |
| 写操作报错 `mutation_confirmation_required` | CLI 命令追加 `--allow-mutation`，MCP 调用参数传入 `"allow_mutation": true` |
| 安装 `.deb` 报架构不匹配 | Rootless 越狱必须安装 `iphoneos-arm64`，RootHide 必须安装 `iphoneos-arm64e`，两种包不可混装；巨魔版 [IOSDecryptHubTrollStore](https://github.com/decrypthub/IOSDecryptHubTrollStore) 已归档停止维护（仅留历史版本） |

---

## 文档导航

| 文档 | 说明 |
|---|---|
| [docs/INDEX.md](docs/INDEX.md) | 仓内源码与实现索引 |
| [cli/QUICKSTART.md](cli/QUICKSTART.md) | 5 分钟实战上手（含 `idh doctor` 与 AI Prompt 示例） |
| [cli/README.md](cli/README.md) | `idh` CLI、10 项 MCP 工具、导出与大块拉取详解 |
| [docs/PRODUCT_ARCHITECTURE.md](docs/PRODUCT_ARCHITECTURE.md) | 产品架构、整包组成与交付边界 |
| [docs/ARCHITECTURE_DECOUPLING_2026-11-28.md](docs/ARCHITECTURE_DECOUPLING_2026-11-28.md) | 能力解耦与设备领域服务设计 |
| [contracts/idh-device-v1.json](contracts/idh-device-v1.json) | `idh.device/1` 权威协议合同 |
| [docs/MANAGER_UI.md](docs/MANAGER_UI.md) | Manager 原生 UIKit 页面、状态语义与交互 |
| [docs/HOOK_AND_TRACE_DESIGN.md](docs/HOOK_AND_TRACE_DESIGN.md) | Hook / ABI / 事件 / QBDI Trace 技术设计 |
| [docs/LISTENER_BOUNDARY.md](docs/LISTENER_BOUNDARY.md) | 监听端口、Agent 回环与 LAN 门禁 |
| [docs/PROGRESS.md](docs/PROGRESS.md) | 各版本迭代内容、验证状态与待补验项 |
| [AGENTS.md](AGENTS.md) | 开发约束、架构红线与协作流程 |

---

## DecryptHub 生态

- [DecryptHub 官网](https://decrypthub.com/) · [GitHub 组织](https://github.com/decrypthub) · [Telegram 交流群](https://t.me/decrypthubteam)
- [IOSDecryptHub 官网与签名 APT 源](https://ios.decrypthub.com/)
- [IOSDecryptHubTrollStore（巨魔版，已归档停止维护）](https://github.com/decrypthub/IOSDecryptHubTrollStore)
- [AndroidDecryptHub (ADH)](https://github.com/decrypthub/AndroidDecryptHub)
- [WebDecryptHub (WDH)](https://github.com/decrypthub/WebDecryptHub)

## 许可证

本仓库自有代码采用 [MIT](LICENSE) 许可证；第三方组件声明见 [NOTICE](NOTICE)。

# idh

**中文** | [English](README.en.md)

IDH 是面向 **AI Agent** 的 iOS 运行时取证利器与逆向分析神器。手机端通过独立的 `idh.device/1` 领域能力接口暴露加解密拦截、Hook、Trace、反汇编、文件、符号与砸壳能力，CLI 将全部逆向与分析能力收敛为标准 MCP 与脚本化命令行直接交给桌面 Agent / AI Agent，不再提供面向人类操作和阅读的电脑 Web 面板。

## 产品定位

IDH 专供桌面 Agent / AI Agent 设计和调用：把全部 iOS 运行时取证、逆向与分析能力直接交给 AI Agent（这里的 Agent 指电脑侧自动化/AI 客户端，不是注入在 iOS App 内的运行 Agent）。设备能力、连接、导出与 MCP 全部保留，电脑侧交互面收敛为标准 MCP 与命令行。

## 正式版本（2.4.0）

CLI **2.4.0** 匹配越狱完整包 **[v2.2.0](https://github.com/decrypthub/IOSDecryptHub/releases/tag/v2.2.0)**（及同协议 `2.x.y`，iOS 15+，首选产品合同 4 并平滑兼容 2.0.4 的合同 3；IPC 3、设备 API 1、完整设置 schema 2）；内置 **24 个稳定 MCP 工具**（含 `idh_pull_file`/`idh_pull_image`/`idh_dump_memory` 与 9 个共享 PC 侧 VMP 静态/反汇编/Unicorn 仿真/Oracle 验真 `vmp_*` 工具，依赖 `decrypthub-vmp-core>=0.2.0`）、HTTP/1.1 Keep-Alive `IDHSession` SDK（含 6 项 Mode-0 零注入 `oop_*` 封装，新增 `oop_list_images`/`oop_vm_regions`）与强类型 `objc_call` 防崩守卫。每次设备操作核对实际协议合同（同协议 `2.x.y` 手机端小版本平滑兼容，不再锁死补丁号），不支持旧版 v1 协议自动转换或降级。

- **5 分钟实战上手**：见 [QUICKSTART.md](QUICKSTART.md)（含一键自检 `idh doctor`、Claude Code / Codex MCP 配置与 AI 逆向 Prompt 示例）
- **内置 7 套 AI 逆向与取证 Skill**：`idh skills` 或 MCP `idh_list_skills` / `idh_get_skill`（自动 6 小时热更新）
- **CLI 安装与更新**：[PyPI（`ios-decrypt-hub` 2.4.0）](https://pypi.org/project/ios-decrypt-hub/2.4.0/) 与 [GitHub Releases](https://github.com/decrypthub/IOSDecryptHub/releases)（桌面端组件包）
- **手机端安装与更新**：签名 APT 源 [ios.decrypthub.com](https://ios.decrypthub.com/)（Sileo / Zebra）或 [IOSDecryptHub v2.2.0 Release](https://github.com/decrypthub/IOSDecryptHub/releases/tag/v2.2.0)

设备仍是注入许可、运行进程、配置回执和原始记录的真源。Manager 通过本机接口使用同一设备服务，不依赖电脑 CLI。范围和验证边界见[架构/验收记录](docs/ARCHITECTURE_DECOUPLING_2026-11-28.md)。

```text
命令行 ────────┐
大模型 ─ MCP ──┼─ CLI ApplicationService ─ DeviceClient ─ 设备API ─ idhjd / Agent
未来其他客户端 ┘                                         ↑
                                                Manager本机调用
```

## 安装与更新

推荐直接通过 `uv` 或 `pip` 从 PyPI 安装：

```bash
uv tool install ios-decrypt-hub
# 或
pip install --upgrade ios-decrypt-hub
```

后续可通过 `idh doctor --check-update` 一键自检连接与版本、`idh skills` 查看内置逆向技能、`idh update` 手动检查并升级，或在默认策略下自动检测 PyPI 新版；`idh status --json` 也会输出本地缓存的更新状态（不阻塞请求）。开发调试时可在源码目录使用独立虚拟环境（`python -m venv .venv && .venv/bin/python -m pip install -e ".[dev]"`）。

## 连接设备

USB是推荐连接方式，CLI负责usbmux传输；不能把手机上的127.0.0.1地址直接当电脑地址。多台USB设备使用实际UDID选择：

```text
idh connect usb
idh connect usb:<UDID>
idh devices --json
```

局域网需先在Manager显式允许，再用设备服务地址连接：

```text
idh connect <HOST>:8088
idh reconnect <CONNECTION_ID>
```

默认设备服务绑定loopback；LAN放开等同信任同网段客户端，没有额外Bearer/账户认证，不应暴露公网。CLI 只打印设备连接和命令行结果，不启动电脑浏览器面板。

设备选择必须明确。多台设备同时在线时通过`--target`或`--endpoint`选定，不按App显示名猜设备。保留持久连接ID原值及显示规则归属；opaque ID中即使含历史URL字样，也不是实际手机MCP请求地址，设备真实传输始终使用`device_url`。

## 命令行调用设备能力

先发现实际目录与进程身份，再按目录schema调用，不猜工具名/参数：

```text
idh status --json
idh tools --target <CONNECTION_ID> --json
idh call <CONNECTION_ID> get_injection_scope --json
idh call <CONNECTION_ID> <OPERATION> --arguments <JSON> --json
```

进程能力携带实际`bundleId`和`processGeneration`，多进程不以旧PID/旧地址代替。修改设备状态须加`--allow-mutation`；确认不会被转发成设备权限，也不能绕过设备侧校验。应用重启/停止是显式操作，不是保存配置的副作用。

当前目录保留原90个设备/进程操作，另将已有会话限额读写及停止App业务收敛为3个领域入口。实际可用目录取决于设备与所选进程，目录存在不是所有后端已安装/命中的证明。

## CLI 对外 MCP

```text
idh mcp --target <CONNECTION_ID>
```

或用一个明确设备入口启动：

```text
idh mcp --endpoint http://<HOST>:8088 --no-saved
```

MCP仅由CLI对外提供。标准客户端读取到固定十个稳定工具（基础设备/工作流 + 高阶探索组合 + 内置 Skill）；动态设备能力通过发现接口获取，因此App从离线到上线不依赖客户端刷新缓存的工具清单。

| MCP工具 | 用途 |
|---|---|
| `idh_quick_triage` | 一键只读侦察：一次返回在线进程、聚焦目标统计、当前动态 Hook、App 镜像（ASLR 基址/UUID）与推荐下一步 |
| `idh_read_memory_chain` | 指针链多跳读取（支持绝对地址或 ASLR `main+0x...`/`image+0x...` + 最多 8 跳偏移 + ARM64e PAC 剥离），自动解码 hex/ASCII/u32/u64/cString |
| `idh_batch_operations` | 单次往返顺序执行 1..16 个 IDH 领域操作，共享进程代并严格保留每步 `allow_mutation=true` 写门禁 |
| `idh_list_processes` | 真实在线进程身份；空列表不等同设备离线 |
| `idh_list_capabilities` | 当前设备/进程能力目录（仅 CLI/MCP 侧提供；直调设备 `/api/device` 请用 `capabilities.list`）；支持 `names` 精确查、`match`、`offset`/`limit` 分页与 `detail=full` |
| `idh_call_operation` | 按精确operation和arguments调用（单进程省略代际时自动绑定并返回 `_resolvedProcess`，报错内联 `expectedSchema`/`similarOperations`）；写操作需`allow_mutation=true` |
| `idh_process_snapshot` | 进程/诊断/完整设置快照（单进程可省略 `bundleId`/`processGeneration`），绑定进程代，不声称运行时原子快照 |
| `idh_export_events` | 共用固定边界归档流程，原子发布本地文件并返回路径/SHA/范围 |
| `idh_list_skills` / `idh_get_skill` | 读取内置/热更新的 7 套 iOS 逆向取证 Playbook（纯本机只读） |

### 口径与分类对照

- **`idh_process_snapshot.byCategory`（`get_stats`）与 `list_hooks` 命中数**：`byCategory` 统计的是当前内存 `DHLogStore` 中保留的按分类事件条数（内置密码/网络/文件 Hook 与动态 Hook 均计入，其中动态 Hook 统一落入 `other`，受保留窗口/过滤/清空影响）；`list_hooks` 的 `hits` 仅统计各动态 Hook 槽位累计触发次数，两者不是同一口径。
- **`idh_export_events.categories` / `read_app_events.categories` 整数映射**：

| 数值 | `categoryName` | 说明 |
|---|---|---|
| `0` | `digest` | 哈希摘要（MD5/SHA 等） |
| `1` | `hmac` | HMAC |
| `2` | `sym` | 对称加解密（AES/DES/SM4 等） |
| `3` | `asym` | 非对称加解密/签名（RSA/EC 等） |
| `4` | `file` | 文件 I/O |
| `5` | `sys` | 系统/设备信息 |
| `6` | `net` | 网络请求与响应 |
| `7` | `keychain` | Keychain 读写 |
| `8` | `other` | 动态 Hook 与其他事件 |

### 大块内存与沙盒文件拉取

- MCP 内直接调 `read_memory`（单次上限 256KB，支持 `encoding="base64"`、`include_hexdump=false`）或 `read_file`（支持 `offset` + `encoding="base64"`）。
- CLI 流式落盘到本机：

```text
idh dump-memory 0x109229d80 85000 --bundle-id <BUNDLE_ID> -o pwdTable.bin
idh pull-file tmp/idh-captures/<gen>/blob.bin --bundle-id <BUNDLE_ID> -o blob.bin
```

调用示例（MCP工具参数，不是手机协议）：

```json
{"operation":"get_injection_scope","arguments":{}}
```

进程调用使用`idh_list_capabilities`实际返回的schema；不能把未公布的旧MCP工具名作为隐藏fallback。协议错误与设备业务失败分开，业务错误保留结构化code/message/details。

## 导出与原始记录

```text
idh export <CONNECTION_ID> --bundle-id <BUNDLE_ID> --output <OUTPUT_JSON>
```

命令行和MCP共用ApplicationService的固定seq边界、分页、字节/记录预算、取消和失败处理。输出保留原始字段，按统一seq顺序组织；设备留存窗口以外的数据不会被凭空补出。高密度单页过大时同游标有界缩页，不重置总预算。失败/取消不将部分文件发布为完整导出。

暂停列表/显示筛选/清空当前显示与采集策略、删除设备归档是不同操作。文件浏览、符号、Dump分别是实际设备能力，不以事件导出替代。Dump状态/产物必须绑定设备、App和进程代；不确认来源的结果不能用当前设备拼下载地址。

## 独立 TrollStore 客户端路径

CLI仍有独立TrollStore按App连接的MCP路径，目标App退出时能力不可用；它不是越狱旧协议降级层，不改变TrollStore独立产品。越狱kind=device或服务自报idhjd时，MCPHTTPClient明确拒绝手机MCP，不作猜测回退。

## 开发与责任

```text
PYTHONPATH=src python -m pytest tests -q
```

Windows需用相应的环境变量设置方式。本仓不再包含 Vue/Vite 面板源码或 `panel.html` 打包资源。

架构与团队计划：[docs/ARCHITECTURE_DECOUPLING_2026-11-28.md](docs/ARCHITECTURE_DECOUPLING_2026-11-28.md)。权威领域契约：[../contracts/idh-device-v1.json](../contracts/idh-device-v1.json)（主仓唯一真源，与手机端 `idhjd` 共用）。设备核心/CLI应用服务/MCP适配分别承担职责，不共享可写依赖。每个提交附责任、测试层级和未验证项；主机fixture不能当作实机结果。

## 自我更新与发布

CLI自更新只更新CLI本身，不绕过系统包管理器安装手机组件。手机与电脑需按匹配合同交付；开发验收使用`--no-auto-update`防止外部版本干扰。默认不自动推 main、发 PyPI/APT/Release 或修改全局安装；对外发布需用户明确授权。

## 当前格式，不做旧产品兼容

越狱设备连接ID为`http://HOST:8088/api/device`，通过`idh connect http://HOST:8088`添加当前设备。旧JB MCP伪ID、旧工具参数别名、旧未归属显示规则及旧台账格式不转换、不降级。PC台账仅schema2；旧数据只保留离线证据，不自动导入。详见 [docs/CURRENT_FORMAT_ONLY_2026-11-28.md](docs/CURRENT_FORMAT_ONLY_2026-11-28.md)。

## DecryptHub 生态

- [DecryptHub 社区官网](https://decrypthub.com/) · [GitHub 组织](https://github.com/decrypthub)
- [IOSDecryptHub 主仓](https://github.com/decrypthub/IOSDecryptHub)（`cli/` 目录，原 `idh-cli` 已并入主仓）· [官网与 APT 源](https://ios.decrypthub.com/)
- [IOSDecryptHubTrollStore（巨魔版）](https://github.com/decrypthub/IOSDecryptHubTrollStore)
- [AndroidDecryptHub（ADH）](https://github.com/decrypthub/AndroidDecryptHub)
- [WebDecryptHub（WDH）](https://github.com/decrypthub/WebDecryptHub)

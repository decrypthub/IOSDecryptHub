# 2026-11-28 LAN 原生领域与越狱构建边界

## 当前实现

本仓仅构建越狱 rootless / RootHide，默认 `make` 是 rootless 内部 Agent；用户交付仍是完整 deb。
`DH_VARIANT` 保持原数值 ABI（rootless=2、RootHide=3）；0、1、未知值或漏传构建身份不再回退为开发变体。
`make deb` / `make deb-rootless` / `make deb-roothide` 的整包组件、目标架构、签名与配置保全要求不变。
独立 `IOSDecryptHubTrollStore` 仓不参与此构建，也未随此清理修改。

已从此 JB 仓删除旧 `app-trollstore/` 副本、手机 MCP server/result 信封、进程浮窗、完整 `web/` 页面及其生成器。
这不是关闭当前运行时能力：进程文件、符号、Dump、诊断 HTTP 资源适配与实际来源 G/PID 回执仍保留，`idhjd` 是设备入口。
HTTP 默认回环，LAN 仍需显式 `listen-remote`；没有 dev/TrollStore 无条件开放回退。
标准 MCP 在电脑 `idh-cli` 的适配层提供，不在手机重新实现。

## 真正领域编译单元

`src/core/dh_capability_dispatch.m` 只负责公开 schema 校验、操作路由、进程代写围栏、真实执行线程 TLS、异常结果与重活串行预算。
`src/core/capabilities/` 每个 `.m` 是独立编译单元，互不文本包含：

| 单元 | 领域职责 |
|---|---|
| `dh_capability_catalog.m` | 80 个进程操作的原始 schema 与描述；无执行/传输依赖 |
| `dh_capability_analysis.m` | 指令操作数/常量流、反汇编、函数分析、引用扫描 |
| `dh_capability_symbols.m` | 镜像/导入/符号、地址符号化与 Mach-O 信息 |
| `dh_capability_memory.m` | 有界内存读取、搜索与 VM 映射 |
| `dh_capability_objc.m` | ObjC 类型/方法查询、受限调用与安全数据导出 |
| `dh_capability_events.m` | 事件/调用关联、等待/分页导出、暂停/内存清空、噪声 |
| `dh_capability_hooks.m` | Hook、真实 ABI 声明、QBDI/live/native-control 执行 |
| `dh_capability_flow.m` | async/Swift/operation/dispatch/unwind 配置和自检 |
| `dh_capability_state.m` | 能力/采集覆盖/统计/诊断、轻量存活、WebKit 状态 |
| `dh_capability_resources.m` | 文件、Dump 与当前进程权限内的 Keychain 枚举 |

共同结果只有 `ok/data/error`，仍使用 `src/session/idh_capability_result.h`。
领域没有 Manager、电脑 UI、CLI 或 MCP 信封依赖；新增客户端不能要求领域生成自己的协议响应。
设备目录仍是 13 个设备 + 80 个进程 = 93 个操作，操作 ID、schema、错误文本、权限、调用 ABI 与时限未删减。

## 可复核验证

- `python3 -B tests/capability_domains_test.py`：80 操作/路由双射、9 领域独立编译、schema 前置校验、TLS/重活/G 围栏、JB-only 与资源来源边界。
- `bash tests/verify_architecture.sh`：原有实际能力/服务/源身份/顺序规则继续执行，另接入新领域门禁。
- 原 host 夹具通过 `tests/capability_source.py` 定位各真实生产函数；仅测试提取使用拼接，不是 Agent 的编译实现。既有输入/错误/行为断言不删减。
- 原“保留 dev 手机 MCP”和“巨魔/dev 默认 LAN”两条产品范围断言与用户本轮明确决定相反，现分别替换为拒绝手机 MCP 与拒绝非 JB 回退；不是放宽安全/能力门禁。
- 旧手机 MCP 信封/完整网页专属夹具随其已退役实现删除；session 合同改执行现行 `capability_result_contract_test.m`，其严格布尔/序列化/领域错误检查保留。
- 活跃的旧手机 MCP 设备测试已迁到显式身份的当前 deviceAPI：47 个原 test 方法、343 处原 assertion 与大 shell 166 个位点逐条保留/映射；无旧路径 alias、隐式 App/SSH/killall。详见 [当前设备测试入口](DEVICE_TEST_ENTRYPOINTS_2026-11-28.md)。
- daemon 对外仅保留 health、POST deviceAPI、当前实际 App icon 与有实际 G/PID 来源校验的 process resource proxy；无消费者的旧配置/会话/应用 REST 已删除，原领域能力不删。

Windows 的结构/等价性/C 身份检查不等于 iOS 编译或设备通过。rootless/RootHide 完整整包、双机 LAN 与最终独立验收由集成者执行；USB 本轮暂缓。

## 编译依赖收口补证

本次首个实际 iOS 整包编译暴露了 dispatcher 的 TLS/诊断声明、state 的噪声 board enum，以及误随浮窗删除的合法进程图标资源实现。修复为导入真实声明 owner（dh_health.h / dh_noise.h），并把原 JB 图标 PNG 函数逐字节迁到独立资源编译单元 `src/server/dh_host_app_icon.m`；不恢复浮窗、手机网页或 MCP。
实际后续包装门禁另发现 Windows text-mode 写 Makefile 的 CRLF 导致严格 15.0 读取失败，以及资源 proxy 仍需通用 sendResult formatter；分别按 LF 交付 Makefile、仅恢复原通用资源错误成型函数，不放宽最小系统检查或恢复旧业务路由。
在独占 Mac 的全新 native-02 只读副本中，修正后的 `make deb-rootless` 与 `make deb-roothide` 均实际 exit0，含完整组件/架构/签名/包内验证；首轮与两轮修正前错误原件保留。该私有编译副本不是最终集成设备部署：集成者最新 IPC/网络与完整候选仍须按其最终同版整包验收，不能把本次编译当成双机运行通过。

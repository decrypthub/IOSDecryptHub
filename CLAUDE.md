# CLAUDE.md — IOSDecryptHub 越狱主仓

Always respond in Chinese-simplified.

## 2026-11-28 用户授权的能力解耦与 Agent-First 主线

本仓以 `docs/ARCHITECTURE_DECOUPLING_2026-11-28.md` 及 `contracts/idh-device-v1.json` 为准：设备核心独立于 UI / CLI / MCP，电脑端 CLI（`cli/`）对外提供标准 MCP 与 AI 逆向 Skill，Manager 是精简本机客户端；未来手机 UI / AI 可复用同一能力接口，当前不提前实现。2026-12-08 起电脑端已移除人类 Web 面板，定位为专供桌面 Agent / AI Agent 的插件。保留设备状态真源、已有能力、真实记录与 Frida 式传输信任，不做旧合同兼容。

## 2026-11-27 用户裁定：当前越狱版不做旧版本兼容

- 用户明确没有遗留用户/版本；统一演进 Agent、`idhjd`、Manager 与电脑端 CLI 的协议和配置，匹配版本同批构建、部署、验收。禁止为旧 IDH 协议、旧配置形态保留回退、双栈或自动转换层。
- 不把“取消兼容”扩成删真实记录、丢已有功能或丢安全备份。标准 MCP 互通与应急源码/整包回滚不是旧产品版本兼容层。TrollStore 独立产品边界不变，不把无关产品迁移卷入本仓。
- 旧历史描述只作追溯证据，不能驱动新版本自动降级或假称成功。

## 开始工作先读（与文档索引闭环一致）

1. **聚合工作区**：先读 [IDH 文档总索引](../docs/INDEX.md) 与 [当前源码身份](../docs/active-work.json)，确认 `workspace-main` 或 `candidate`，再按任务只读 1–2 个相关模块页；**独立检出**：先读 [本仓索引](docs/INDEX.md)。
2. 涉及进度核对读 `docs/PROGRESS.md` 顶部最新条目；涉及 Manager UI 读 `docs/MANAGER_UI.md`，涉及 Hook / Trace 读 `docs/HOOK_AND_TRACE_DESIGN.md`，涉及电脑端 CLI / MCP 读 `cli/AGENTS.md` 与 `cli/docs/INDEX.md`。
3. 核对本仓记忆指针 `MEMORY.md`（指向工作区记忆仓库 `memory/repos/ios/MEMORY.md`），并以当前源码和现场证据核真。
4. 仓属历史：本仓 `https://github.com/decrypthub/IOSDecryptHub` 自 2026-11-16 承接原 IOSDecryptHubJB 越狱主线（见 `docs/REPOSITORY_CONSOLIDATION_2026-11-16.md`），原 `IDH/idh-cli` 已于 2026-12-21 并入本仓 `cli/`。

## 产品定位

- 本仓库是 IOSDecryptHub，只维护越狱版（含电脑端 `cli/`）；巨魔版位于独立 `IOSDecryptHubTrollStore` 仓库。越狱版统一在本仓 `main` 开发，不再创建或使用并列 `IOSDecryptHubJB` 目录。
- 所有本产品仓库均在 `decrypthub` 组织公开维护；使用自己的 `main`、版本和发布，不把巨魔仓分支作为开发入口。
- 对用户只交付双架构整包 deb（Rootless `arm64` + RootHide `arm64/arm64e`），包含 `idhjd` daemon + Manager + Loader + Agent + 必需资源。内部 dylib 由整包任务自动编译，不需要从其他仓库手工构建或复制。
- 手机常驻 `idhjd`（8088）是设备服务中心，PC 可选。Manager 能按应用开关注入，并区分已保存策略与实际加载状态。
- 系统包管理器通过唯一规范 APT 源（`https://ios.decrypthub.com/`）统一更新整包；不在宿主内自行覆盖 dylib，不拆成互不匹配的组件版本。`releases/latest` 仍保留指向 `v1.27.5` 以兼容旧单引擎更新器。

## 架构边界

- **Agent**：目标进程内只做采集、Hook、有限运行时操作/Trace、有界 IPC；命中线程不写盘、不发网络、不做完整符号化。进程内资源 HTTP（8089..8108）**永久仅绑定 `127.0.0.1` 回环**。
- **Loader**：静态 UIKit Filter，按 scope 快照判断与加载，启动路径不等待 daemon 同步 RPC；未选中 App 仅停留轻量 Loader，WebKit XPC / AppEx 进程被屏蔽在 Loader 与 Mach IPC 之外。
- **Daemon（`idhjd`）**：独立常驻，负责 scope、会话、存储、有界分析与设备领域 HTTP/API（固定 8088，默认回环、仅显式 `listen-remote` 放开 LAN）；**对外 MCP 由电脑端 CLI（`cli/`）提供，不在手机 daemon 暴露 MCP**。
- **Manager**：SwiftUI 原生管理界面，只发有限业务请求，不自行改 root 配置或执行任意 shell。
- **新 Agent 能力边界**：允许 Inline / 可执行内存 / 可选 QBDI DBI，通过 `src/core/capabilities/` 统一注册表与独立编译单元管理，不受旧巨魔核心禁令限制。
- **已退役目录**：旧 `app-trollstore/`、完整 `web/`、手机 MCP 信封与浮窗源码已从本仓当前产品树退役；独立巨魔仓不变，Git 历史仅用于追溯，不要将巨魔仓整分支回合本仓。

## 真实状态与稳定性

- scope 原子持久化，读写带 revision；保存失败或并发冲突不能显示成功。
- 关闭注入禁止后续加载；在线引擎停采集与完全从进程卸载分别报告，不能假称 dylib 已消失。
- 用户开关不自动结束目标；停止/重启应用须来自明确的对应操作。
- 应用目录、PID、`processGeneration` 和版本现场核对，不用进程名或旧地址猜目标。
- Hook 安装、命中、过滤、预算、事件丢失分别计数。先预算后复制，错误有具体原因，不静默换后端。
- 不操作未被用户授权用于测试的手机，不把编译/模拟器通过当成真机通过。

## 开发和发布

- 每个实施切片具备确定性输入/输出与失败路径；改什么验证什么，不无故全量跑设备脚本。
- 维护 `docs/PROGRESS.md`，明确设计、已实现、已验证、未验证。
- rootless / RootHide 分别校验架构、路径（含 RootHide `/rootfs` 维护脚本清理）、签名、依赖、加载、配置保留与升级行为。
- 正式包全部组件与 schema / 协议 manifest 同步版本；缺组件直接失败，不以裸 dylib 或空 UI 冒充整包。
- APT 发布先上传/校验 deb 再提交索引，维护脚本幂等；不自动重启用户目标 App。
- 提交格式 `type: 中文描述`。不提交构建产物、生成头、签名工具、私钥、凭据或捕获数据。
- 远程 Mac 连接参数只在本机 memory，不写仓库。

## 当前基线（2026-12-30）

- **原生越狱主线：`v2.2.0`**（`Makefile` `VERSION := 2.2.0`，最低系统 `iOS 15.0`，**101 项设备总能力**：82 项进程内 + 19 项设备级含 6 项 Mode-0 零注入 Mach 观测 `oop_memory_read`/`oop_scan_crypto`/`oop_sample_threads`/`oop_hw_watch`/`oop_list_images`/`oop_vm_regions`，Rootless `arm64` + RootHide `arm64/arm64e`）：
  - `v2.2.0` 完整落盘 17 项深度 OLLVM/VMP 逆向能力审计修复（`IDH-01`..`IDH-17`）：`fishhook.c` 磁盘原始 `LC_DYLD_CHAINED_FIXUPS` 解析（修复 ARM64e 误判覆写与 4B/8B stride）、ARM64e `T0SZ=25` 39-bit PAC 剥离、`IDHOopHwWatch` 单步重装/队列排空/全寄存器+内存预览、HTTP/1.1 Keep-Alive、容器 `NSHomeDirectory()/tmp` 砸壳与干净还原 Dobby 跳板、QBDI 回调即时卸载/`compact`/`edges` 512K 轨迹/`extra_modules`/`extra_ranges`/`x16..x30+nzcv`/`MAX_MEM=8`、`dh_thunk` C 字符串描述/`arg_contains` 后置过滤/`capture_full_regs`/`capture_simd`/512 独立控制检查点槽池/声明式 `override_return`+`override_args`、`analysis.m` `__cfstring` 交叉引用+尾调用 `B`/PAC 分支/`.word` 跳转表恢复、`hook_dyld` `dh_in_hook` 防自钩与 `hook_env` `syscall`/`task_get_exception_ports`/`opendir` 反调试、RootHide 可写 `ipc-bootstrap.conf` + MRU PID 快路径及 Schema 驱动同义词归一。
- **仓内电脑端 CLI：`cli/` `2.4.0`（`ios-decrypt-hub 2.4.0`）**：升级至 `decrypthub-vmp-core>=0.2.0`，暴露 **24 项 CLI MCP 工具**（含 `idh_pull_file`/`idh_pull_image`/`idh_dump_memory` 与修复后的注入/Mode-0 双路 `vmp_*` 实机桥接），修复 MCP 紧凑 JSON + 48 KiB 预算落盘守卫、30s 能力表缓存、动态 RPC 超时对齐、全段 `pull_image(full_macho=True)` 与 `idh_batch_operations` 错误 Schema 提示。
- 详细迭代与验证边界以 `docs/PROGRESS.md` 顶部和 `../docs/active-work.json` 为准。

## 2026-11-28 LAN 原生收口补充（持久结构约束）

- 当前 JB 产品仅 rootless / RootHide；`make` 默认 rootless，既有数值 ABI 2/3 不变，拒绝 dev / TrollStore 及无身份构建。
- 领域实现位于 `src/core/capabilities/` 独立编译单元，禁止用 `.m` textual include 冒充分层；统一 dispatcher 保留 schema、代围栏、真实线程 TLS、异常与重活预算。
- 保留文件 / 符号 / Dump / 诊断进程资源 HTTP 与实际来源围栏；不能将它们误删为旧版本兼容。
- 新结构门禁与现有运行时夹具一起验证，见 `docs/NATIVE_DOMAIN_BOUNDARY_2026-11-28.md` 与 `docs/LISTENER_BOUNDARY.md`；host / 静态绿灯不得替代完整整包与真机验收。

## 文档索引闭环（用户明确要求，2026-11-30）

<!-- IDH-DOCS-FIRST -->
聚合工作区先读 [IDH文档总索引](../docs/INDEX.md)，选择正确源码profile，再读对应实现模块页；查找和排障也适用。独立检出时先读 [本仓索引](docs/INDEX.md)。不得把私有候选的实现当成main。

改实现后同步更新模块文档、入口/合同/验证状态和代码映射，跑 IDH/docs/tools/check_idh_docs.py --check。先按索引点读，只有证据不足才扩大搜索；文档任务不无故触发构建/真机全回归。默认不新开子Agent。

## 独立 Agent 专职维护边界（2026-12-29 用户确立）

- **单仓自治**：负责本仓的 Agent 仅在 `IDH/IOSDecryptHub`（及配套索引 `../docs/`）范围内开发与验证。共享 18 模块 PC 侧 VMP 核心已拆为独立仓/包 `decrypthub-vmp-core`（`decrypthub_vmp_core`，本仓 `cli/pyproject.toml` 按依赖引入），`tests/vmp_benchmark/` 继续在本仓自包含，不得重新拷贝 `vmp_core/` 副本，且**严禁**跨目录读写 `ADH/`。
- **同机 `8088` 端口与设备隔离（重要红线）**：同机宿主机 `127.0.0.1:8088` 固定归 Android `Host ADH Daemon`（`adhd`）使用——**严禁在宿主机执行 `iproxy 8088 8088` 抢占宿主机 8088，严禁杀宿主机 8088 进程！** iPhone 设备侧 `idhjd` 虽监听手机 `8088`，电脑端连接一律使用 `idh connect usb`（内置 usbmux 直通，不占宿主机 8088）或 `idh connect <iPhone局域网IP>:8088`（若确需手工转发须映射到 `18088:8088` 等非 8088 本机端口）；严禁运行 `adb` 触碰 Android 设备。
- **记忆隔离**：仅读写 `memory/repos/ios/MEMORY.md`、`memory/module-memory/idh.md` 及 `memory/FACTS.md` 的 `IDH` 小节，不修改其他产品账本。

## 本仓记忆（开工先读）

在本工作区（聚合工作区根目录）开发时，开工前先读仓根 `MEMORY.md`（本机指针，指向工作区记忆仓库 `memory/repos/ios/MEMORY.md`）；本仓可复用结论写回该账本，不写进本文件。记忆读写规则见工作区 `.cursor/rules/agent-learning.mdc`。

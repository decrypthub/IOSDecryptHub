# AGENTS.md — IOSDecryptHub 越狱主仓

## 2026-11-28 用户授权的能力解耦主线

本轮以docs/ARCHITECTURE_DECOUPLING_2026-11-28.md及contracts/idh-device-v1.json为准：设备核心独立于UI/CLI/MCP，CLI对外提供MCP，Manager是精简本机客户端；未来手机UI/AI可复用同一能力接口，但本轮不提前实现。本文旧“手机提供MCP/完整手机分析UI”描述为历史定位，已被该新决策取代。保留设备状态真源、已有能力、真实记录与Frida式信任，不做旧合同兼容。ADH当前UI只读参考，用于电脑面板一致性。


## 2026-11-27 用户裁定：当前越狱版不做旧版本兼容

- 用户明确没有遗留用户/版本；本轮统一重做 Agent、idhjd、Manager 与电脑端的协议和配置，匹配版本同批构建、部署、验收。禁止为旧 IDH 协议、旧配置形态保留回退、双栈或自动转换层；不再等待旧 schema1 客户端兼容审批。
- 不把“取消兼容”扩成删真实记录、丢已有功能或丢安全备份。标准 MCP 互通与应急源码/整包回滚不是旧产品版本兼容层。TrollStore 独立产品边界不变，不把无关产品迁移卷入本轮。
- 新合同未全部通过前不单独上线手机或电脑一侧；旧历史描述只作历史证据，不能驱动新版本自动降级或假称成功。


Always respond in Chinese-simplified.

## 开始工作先读

1. `docs/PRODUCT_ARCHITECTURE.md`：唯一产品架构和阶段路线。
2. `docs/PROGRESS.md`：当前实现/验证状态。
3. 涉及 UI 读 `docs/MANAGER_UI.md`，涉及 Hook / Trace 读 `docs/HOOK_AND_TRACE_DESIGN.md`。
4. 按用户要求先读本机该项目 Claude memory 索引，再用代码和现场状态核对记忆。
5. 本仓 `https://github.com/decrypthub/IOSDecryptHub` 自 2026-11-16 承接原 IOSDecryptHubJB 越狱主线。既有 v1 源码和发布历史保留；历史文档中的 `legacy-public/main` 指本仓整合前的 `a94a396`，不再是另一个活动产品仓。见 `docs/REPOSITORY_CONSOLIDATION_2026-11-16.md`。
6. `docs/BASELINE_AUDIT_2026-10-26.md`：已校正的正式基线、完整组件、线上哈希与验证范围。不能仅凭 VERSION 一样就认为与正式代码一致。

## 产品定位

- 本仓库是 IOSDecryptHub，只维护越狱版；巨魔版位于独立 IOSDecryptHubTrollStore 仓库。越狱版以后统一在本仓 main 开发，不再创建或使用并列 IOSDecryptHubJB 工作目录；旧项目只保留在迁移备份区用于恢复，不作为开发或发布入口。
- 所有本产品仓库均在 decrypthub 组织公开维护；不另建个人私有工作仓作为版本真相。
- 使用自己的 main、版本和发布，不把巨魔仓的 jailbreak 分支作为开发入口。
- 对用户只交付整包 deb，包含 daemon + Manager + Loader + Agent + 必需资源。内部 dylib 由整包任务自动编译，不需要从另一个项目手工构建或复制。
- 手机常驻 daemon 是服务中心，PC 可选。Manager 能按应用开关注入，并区分已保存策略与实际加载状态。
- 系统包管理器通过唯一规范 APT 源统一更新整包；不在宿主内自行覆盖 dylib，不拆成互不匹配的组件版本。

## 架构边界

- Agent：目标进程内只做采集、Hook、有限运行时操作/Trace、有界 IPC；命中线程不写盘、不发网络、不做完整符号化。
- Loader：scope 快照判断与加载，启动路径不等待 daemon 同步 RPC。
- Daemon：独立常驻，负责 scope、会话、存储、有界分析、HTTP / MCP；一处业务实现服务 UI / REST / MCP。
- Manager：SwiftUI 原生管理界面，只发有限业务请求，不自行改 root 配置或执行任意 shell。
- 新 Agent 允许 Inline / 可执行内存 / 可选 DBI，通过统一注册表和后端接口管理，不受旧巨魔核心禁令限制。
- 旧 `src/`、`app-trollstore/`、跨仓打包脚本保留作迁移基线；不要将其存在当作新版功能已完成，也不要在巨魔项目整分支回合本项目。

## 真实状态与稳定性

- scope 原子持久化，读写带 revision；保存失败或并发冲突不能显示成功。
- 关闭注入禁止后续加载；在线引擎停采集与完全从进程卸载分别报告，不能假称 dylib 已消失。
- 用户开关不自动结束目标；停止/重启应用须来自明确的对应操作。
- 应用目录、PID、session generation 和版本现场核对，不用进程名或旧地址猜目标。
- Hook 安装、命中、过滤、预算、事件丢失分别计数。先预算后复制，错误有具体原因，不静默换后端。
- 不操作未被用户授权用于测试的手机，不把编译/模拟器通过当成真机通过。

## 开发和发布

- 每个实施切片具备确定性输入/输出与失败路径；改什么验证什么，不无故全量跑设备脚本。
- 维护 `docs/PROGRESS.md`，明确设计、已实现、已验证、未验证。
- rootless / RootHide 分别校验架构、路径、签名、依赖、加载、配置保留与升级行为。
- 正式包全部组件与 schema / 协议 manifest 同步版本；缺组件直接失败，不以裸 dylib 或空 UI 冒充整包。
- APT 发布先上传/校验 deb 再提交索引，维护脚本幂等；不自动重启用户目标 App。
- 提交格式 `type: 中文描述`。不提交构建产物、生成头、签名工具、私钥、凭据或捕获数据。
- 远程 Mac 连接参数只在本机 memory，不写仓库。

## 当前验证状态（2026-11-16）

2026-11-17 后续：1.28.40 已补根队列定向窗口、公开 dispatch-block 构造/执行关联与 direct/async 校准，RootHide 已核对统计队列 dispatch_after → HTTP 队列 sig3 的实际任务链；重复/直接执行歧义标 unresolved。最新 17 组自检和实测范围以 docs/PROGRESS.md 顶部、docs/FLOW_STATE_AND_GCD.md 为准，下面 1.28.37 的特殊 block 放行说明是旧快照。

同日 1.28.37 后续：普通 post 增加非局部退出的状态保护，GCD 增加显式开启、有界任务表和提交/执行关联；状态不足时抑制不确定关联，不能将 unwind 提前停止当作异常退出。异步边与同步 parent/native 栈分开。当前协议见 `docs/FLOW_STATE_AND_GCD.md`；QBDI 内仍不支持异常/longjmp 透明执行，实际验收范围以 `docs/PROGRESS.md` 为准。

同日 1.28.36 后续：补齐原 App 线程/栈/寄存器的 QBDI live-next-call、Dobby context 入口和公共桥 CFI，系统 libunwind 同步 native 栈在命中时只采 PC/SP、读取时符号化。两台真实快手 CRC/HMAC/白盒调用已通过，同步栈逐条报告完整/截断/错误；不能把正常返回约束、256 帧上限与模块内覆盖推广为任意异常/异步控制流支持。当前操作协议见 `docs/LIVE_CONTEXT_TRACE.md`，原有 post ABI 和 Inline 硬卸载限制继续生效。

同日 1.28.35 后续：RootHide 胖包已链接真实 arm64 / arm64e Inline 与 QBDI，双机 3 个独立进程代与快手真实原语采集/离线复算、复制输入的 SDK 指令回放通过。动态跳板仅保留直接 caller 与结构化同步关联，完整 unwind 不支持。最新验证与边界见 `docs/PROGRESS.md` 顶部；以下无后端说明为旧版快照。

同日 1.28.32 后续：两台已验证按 Darwin ABI 读取方法栈参数和命中时直接调用者；不支持透明转发的 ObjC post 请求在安装前拒绝。当前研发包与离线算法验证的具体范围继续以 `docs/PROGRESS.md` 顶部为准。

同日后续验证更新：1.28.31 研发包已按用户授权安装并核对两台测试手机，完成自定义 Mach-O 段识别、分支目标、方法参数证据和能力报告修复；验证范围与未完成的密码原语分析见 `docs/PROGRESS.md` 顶部。未发布到 Release / APT。下段 1.28.28 说明保留为迁仓时点快照。

main 为 1.28.28 开发代码，包含 Inline Hook、QBDI Trace 与后续运行时操作；实现范围、架构限制和真机证据按 docs/PROGRESS.md 核对，不把规划中的常驻分析服务或新 Manager 视为已完成。旧 IOSDecryptHubJB GitHub 仓已按用户明确授权删除，本机旧目录已从工作区根移入迁移备份区。

新签出源码先按 README 构建 Dobby/QBDI 依赖；CI 已补依赖准备并使用静态 Config.h。[CI 43802304063](https://github.com/decrypthub/IOSDecryptHub/actions/runs/43802304063) 已在 4e59e48 通过更新策略与 rootless / RootHide 完整包构建，产物仅用于验证。迁仓不发布 1.28.x 正式包、不更新 APT、不操作手机。

## v1.27.6 实现快照（历史）

已恢复组织正式 a94a396 的完整 v1。v1.27.6 按安装包架构检查 APT 源，安装与回退由包管理器负责；daemon 拒绝旧单引擎安装/回滚，updated.sh 不再应用旧 staging。Mac 本地回归和 make deb 双环境验证通过。当前管理 daemon 仍是一次性进程；常驻分析服务、新 Manager、scope IPC、Inline / Trace 未实现。未在手机验收安装、升级与包管理器跳转。


## 2026-11-28 LAN 原生收口补充（追加，不改旧规则）

- 当前 JB 产品仅 rootless / RootHide；`make` 默认 rootless，既有数值 ABI 2/3 不变，拒绝 dev/TrollStore 及无身份构建。
- 旧 `app-trollstore/`、完整 `web/`、手机 MCP 信封与浮窗源码已从本仓当前产品树退役；独立巨魔仓不变，Git 历史只用于追溯。
- 领域实现位于 `src/core/capabilities/` 独立编译单元，禁止用 `.m` textual include 冒充分层；统一 dispatcher 保留 schema、代围栏、真实线程 TLS、异常与重活预算。
- 保留文件/符号/Dump/诊断进程资源 HTTP 与实际来源围栏；不能将它们误删为旧版本兼容。
- 新结构门禁与现有运行时夹具一起验证，见 `docs/NATIVE_DOMAIN_BOUNDARY_2026-11-28.md`；host/静态绿灯不得替代完整整包与真机验收。

## 文档索引闭环（用户明确要求，2026-11-30）

<!-- IDH-DOCS-FIRST -->
聚合工作区先读 [IDH文档总索引](../docs/INDEX.md)，选择正确源码profile，再读对应实现模块页；查找和排障也适用。独立检出时先读 [本仓索引](docs/INDEX.md)。不得把私有候选的实现当成main。

改实现后同步更新模块文档、入口/合同/验证状态和代码映射，跑 IDH/docs/tools/check_idh_docs.py --check。先按索引点读，只有证据不足才扩大搜索；文档任务不无故触发构建/真机全回归。默认不新开子Agent。

## 本仓记忆（开工先读）

在本工作区（`X:/Project/github/DecryptHub-all`）开发时，开工前先读仓根 `MEMORY.md`（本机指针，指向工作区记忆仓库 `memory/repos/ios/MEMORY.md`）；本仓可复用结论写回该账本，不写进本文件。记忆读写规则见工作区 `.cursor/rules/agent-learning.mdc`。

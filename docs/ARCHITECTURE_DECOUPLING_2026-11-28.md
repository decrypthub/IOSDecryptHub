# IDH 能力解耦与 ADH 界面对齐

## 2026-11-28 LAN 原生最终收口（本工作树）

已把能力执行实现拆为 9 个真实领域编译单元与独立 schema catalog，统一 dispatcher 只保留路由/校验/执行策略。
JB 构建只接受 rootless / RootHide；删除本仓内非产品 dev/TrollStore/手机 MCP/完整网页与浮窗源码，独立 TrollStore 仓不变。
保留全部 93 当前设备/进程操作及资源 HTTP 的实际来源 G/PID 围栏。结构与原始函数等价检查不冒充整包/设备验收。
详见 [原生领域与越狱构建边界](NATIVE_DOMAIN_BOUNDARY_2026-11-28.md)。

## 2026-11-28 本轮实现与候选验收结果

以下原计划保留为追溯基线，不代表当前仍停留在开发前状态。已完成的产品代码基准：native `aae26f28`、CLI `77593664`；手机2.0.0 / CLI1.0.0，非公开发布。最终文档提交不改变这两个代码树对应的可执行内容。

```text
电脑面板 ─┐
命令行 ───┼─ CLI ApplicationService ─ DeviceClient ─ HTTP /api/device ─┐
大模型 ─ MCP适配器 ┘                                                  │
Manager ─ DHDeviceClient ─ 已认证本机 device_request ──────────────────┼─ idhjd领域服务 ─ 进程Agent能力核心
未来本机UI/AI（未开发） ─ 同一受限本机能力边界 ────────────────────────┘
```

- 能力核心不依赖UI、CLI、MCP。原90个ID保留，加3个领域入口，共13设备/80进程操作；目录描述可用性，不能用目录存在代替执行成功。MCP由CLI提供5个稳定编排入口，运行时目录另行发现，不在手机重建MCP。
- `DHDeviceClient`只依赖Foundation，本机与HTTP复用同一领域执行器；当前仍只允许已有认证Manager调用，未来接入者须单独设计授权，不开放任意App。
- `health.apps`是有时效的Agent登记，不是OS进程表。App的OS运行状态另查；显式`processGenerations=[]`确认“没有在线Agent”后，App级停止/重启按精确App可执行身份操作，**不**解释成OS PID集合为空。非空集合继续精确代/PID围栏；状态变化拒绝，不自动重试写入。
- Files、Symbols、Dump共用源回执：实际接收Agent在每个成功/错误/二进制响应上回传真实代与PID；daemon/CLI在读响应体前核对。不能把请求期望值回贴成来源。异步UI同时绑定设备/App/代/PID与请求序号，切换或卸载会取消旧请求。
- 等待Agent回执不阻塞登记心跳队列；4个全局非阻塞领域执行槽，为心跳/结果读取保留处理能力。仅`device_request`本机IPC/SDK使用18秒预算；普通IPC2秒、启动探测20毫秒未扩大。超时返回类型化“执行结果未确认”，不是保证没执行。
- 完整设置仍为schema2四段，revision CAS、父功能→方法组二级开关与真实绑定回执。MD5叶子控制CC_MD5整组，不宣称逐个CC_MD5_Update原函数都有独立开关。保存、展示隐藏、当前页清空、永久设备清除是不同语义。
- 面板/CLI/MCP归档共用有界遍历，保留原存储字段；200页/40000条/128MiB/120秒硬预算。导出描述为留存范围内、非原子归档，不承诺恢复未落盘或已淘汰数据。真实192摘要23条三入口逐字段完全一致。
- Manager仅连接/许可/真实状态/显式恢复与诊断。旧专业Hook与历史分析控制器删除，但设备历史、文件、符号、Dump、诊断和运行时能力保留。越狱产物无手机MCP/完整进程网页；TrollStore独立实现保留，不作旧JB兼容层。
- RootHide实测归因到mobile不能写优先Documents目录（EACCES），不是“daemon历史为空”。进程按真实I/O选择持久Application Support并保留失败来源；已有fallback历史继续同一路径，不回到tmp、不chmod。日志/事件/清除标记三面分开报告；重启后实际恢复537条，rootless沿用Documents并恢复1000条。非root真实I/O测试29项通过。

候选证据：Python326项、当前UI149项；93项生产schema/793个非法输入、真实慢调用/并发快速读取、8Agent饱和保活、资源跨设备源围栏；双机各38有效只读、各9种原生自测。两机新bin Dump及192新IPA任务完成并下载校验ZIP/Mach-O。原无上下文报告发现真实后台恢复P1及四P2，修复后由不同Agent独立实测同一前提通过；原失败报告保留，不重写。已有草稿跨断连/重连与真实MD5开关有实际正反对照。

整包完成实际1.29.3回滚→2.0.0再应用：两机完整配置/revision/许可/会话设置/固定200条记录一致。旧安装时RootHide会重写Mach-O非代码元数据/签名；21文件中20个整文件相同，余下文件各架构UUID与全部文件支撑节相同；rootless21/21整文件相同。再应用后各8组件全部UUID/节与已审计候选包一致。首次验证器漏import struct导致假红，原错误保留，补充校正报告不覆盖原失败。

限制：真实首次USB接通未执行（当前USB硬件不是授权两机）；危险/缺少有效对象或生命周期输入的操作不在其它App强行调用，逐项覆盖表区分schema、夹具与实机。PC像素视觉由集成者实际截图核对过；独立体验Agent截图工具超时，因此其像素项仍SKIP。未来手机AI/通用框架、正式Release/APT/PyPI/官网/main发布均未执行。

详细责任、命令、原始输出、盲测原报告、恢复记录及同一套四角色入口在本机phase29验收账本；可迁移接口语义见本仓contract与本节，不能把本机临时端口/设备状态当产品规则。


日期：2026-11-28。用户已授权计划落盘、团队开发和必要跨端契约修改。以当前已冻结提交为基线，不回退到主仓旧main，不覆盖任何并行工作。

## 目标与非目标
设备能力核心独立于UI、CLI、MCP；idhjd负责真实配置/进程代/存储/路由，Agent负责受限运行时执行。CLI是可替换调用方和应用编排层，对外提供MCP；Manager是本机客户端。未来手机UI/AI可以通过相同本机能力接口接入，但本轮不开发手机AI、插件市场、通用工作流框架或恢复旧兼容层。
电脑面板以当前ADH最新实际源码和服务画面为参考，保留iOS真实差异；不复制Android后端/假数据，不修改ADH。

## 已确认基线与约束
CLI e57285e / native3937137均已提交且工作树干净。先前源码四角色和恢复包保留，继续扩展同一套角色，不新建替代角色。根status已运行，ADH存在独立未提交daemon/public/index.html，只读保护。正式发布/推main不在本轮授权内。
RootHide进程本地落盘errno2是已知未解决风险；daemon历史保全与Agent本地落盘分开判断。原始20000留存策略不改，真实记录不删。现有90个设备/进程操作按原ID保留、形成能力对账，不能删API来让测试变绿。
传输仍为用户确认的Frida式模型：默认loopback，无新增Bearer/账户/配对层，LAN须显式开启。CLI写操作确认不能替代设备侧参数/身份/预算校验。

## 架构与契约
权威契约为contracts/idh-device-v1.json。设备POST /api/device为非MCP领域RPC，普通REST大文件下载仍由设备服务提供；Agent内部结果不使用MCP content/structuredContent/isError。设备能力目录不依赖前端组件或MCP描述。CLI负责把领域操作映射为标准MCP。
本机Manager与远程RPC调用同一服务逻辑，保留现有本机身份验证；不为未来客户端放开任意App。新本机调用方应能通过独立客户端接口接入，不需要在核心创建新的UI分支。
当前越狱产物去除MCP外部路由、进程内完整Web/浮窗分析界面；保留文件/符号/Dump/诊断实际能力与受限二进制路径。TrollStore独立产品不改。
匹配候选：手机2.0.0 / CLI1.0.0 / product contract3 / IPC3 / settings schema2 / device API1；所有组件同批构建，客户端拒绝旧合同，不自动降级。

## 团队分工与所有权
| 任务 | 责任人 | 独占范围 | 验收产物 |
|---|---|---|---|
| T01 设备能力核心与设备API | native_capabilities | 独立native工作树src/core、src/server、src/session、daemon、tests、Makefile及版本/构建；不碰app | 原操作对账、非MCP本机/HTTP同输入、严格边界、构建提交 |
| T02 CLI统一应用服务与MCP | cli_application | 独立CLI工作树Python src/idh（不含panel.html）、Python tests、版本；不碰panel | 面板/CLI/MCP同一领域调用、完整能力发现、确认/身份/错误/导出测试 |
| T03 电脑UI与ADH对齐 | desktop_ui | 独立CLI工作树panel、生成panel.html、UI tests；不碰Python/设备 | ADH参考commit/脏文件SHA/实际画面、视觉映射、可用交互、build提交 |
| T04 Manager与集成/设备验收 | root | 集成工作树app、文档/契约、合并与真机操作 | 轻量Manager、双机同版本、保全/恢复/独立体验、最终交接 |
所有子Agent开工和收工各贴git status --porcelain，提交前校验归属。子工作树不复用主目录node_modules，不改共享主工作树；任何冲突先报告。只有root操作/装包两台iOS手机。ADH仅只读，不控制其手机或服务。

## 里程碑与执行顺序
M0：落盘并提交计划/权威契约、安全基线；完成本轮，才开始子Agent产品代码。
M1：T01/T02并行实现协议两端，T03审计/实现ADH视觉对齐，root收敛Manager。每项提交附实际命令/exit/stdout与未验证点。
M2：按T01→T02→T03合入同一已确认工作树，解决跨端契约，禁止只上线一侧。
M3：针对改动路径测试一次；当前完整包只在集成稳定后构建一轮，不能每改一个按钮全量重跑。
M4：两机授权Demo真实使用、CLI关闭后的Manager本机调用、同边界面板/MCP/设备记录、断连与身份/冲突/任务失败，保全原配置及固定记录；定位RootHide风险。
M5：无上下文独立产品体验→修正真实P0/P1→不同Agent针对最终候选复核；非阻断审美建议登记，不无限循环。
M6：旧逻辑清理仅做有证据的必要项，完整源码和整包恢复/再应用，最终报告和验收表；不能用历史结果冒充当前通过。

## 验收标准
A01 核心/IPC领域结果不包含MCP信封依赖，能力模块不导入UI/CLI。
A02 越狱设备/api/mcp、进程MCP/完整页面不再对外提供；能力仍可调用。
A03 设备级和进程级原操作逐项对账，目录来源与可用性真实。
A04 同一设置经本机Manager、CLI应用服务、MCP调用规则一致；完整schema2四段保留、CAS与进程代围栏不丢。
A05 电脑关闭/CLI不运行时，本机Manager仍能读取/控制真实scope、状态和紧急停采；不依赖电脑端口。
A06 CLI只在MCP适配层处理协议，面板与命令行/MCP复用应用服务，不调用手机MCP。
A07 文件/符号/Dump/诊断/Hook/Trace/Flow等原能力不因拆层退化，危险操作只在自有受控夹具测试。
A08 USB/LAN多设备、同bundle、多进程、迟到/重连、过期代、版本不匹配和写确认。
A09 ADH实际参考与IDH在布局、控件、间距、配色、工具栏/详情/空错误态一致；不承诺平台能力一模一样。
A10 Manager只留连接指引/设备身份、应用scope与真实状态、显式重启/紧急停止、折叠版本/存储/诊断；移除专业Hook/日志分析入口但不删引擎能力。
A11 无设备/离线/空/错误/保存冲突/草稿/导入导出/暂停与清空视图语义，与原V01–V28适用项一并测试。
A12 rootless/RootHide整包路径/签名/8组件来源/合同/配置及固定事件保全；最新整包回滚再应用。
A13 RootHide持久化错误有当前基线归因与处理或明确阻断，不静默掩盖、不改变越狱环境凑绿。
A14 独立无上下文体验与不同Agent复核，原始报告不可改写。
A15 同一套四角色绝对路径重新打开；源码BASELINE/MODIFIED/ROLLBACK同输入、SHA恢复、补丁精确重建。
A16 最终交接入口/版本/手机、功能矩阵、责任提交、清理决定、恢复与缺项，PASS/FAIL/SKIP/NOT_RUN严格区分。

## 记录与防失控
任务状态与接口变更写本轮STATUS.json/TEAM_LEDGER.json，不把每次截图归档当进度。每个失败保留原error/exit，修正命令后继续。未变化的真实证据按源码等价性复用，不重跑只为刷新时间。Root负责最终整合，不将所有子任务绿灯直接当全项目通过。

## 已冻结的协作补充

设备目录保留原90项，并新增既有业务的3个领域入口：get_session_settings、set_session_settings、stop_app，不当兼容别名。本机已认证Manager使用action=device_request/request=完整idh.device/1信封，与HTTP复用同一请求执行器；不能在stateQueue上阻塞等待Agent回执。registrations使用apiStatus且真实驻留不因scope关闭而隐藏。
CLI多页固定边界归档读取进入共享ApplicationService，面板POST /api/apps/<bundle>/export接NDJSON page/complete/error流；断开后停止后续读取，不产生冒充完整的部分文件。当前页/选择/展示筛选仍归UI，不改变原始归档。
Manager专业Hook/历史控制器退役，设备历史/完整配置/运行时能力保留。新版仅应用许可/状态/显式进程恢复及连接诊断，新增DHDeviceClient不依赖CLI/MCP。旧manager_history UI夹具由执行真实本机client/model的manager_surface测试替代，设备历史仍须独立API验收。

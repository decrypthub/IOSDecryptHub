# IDH 能力解耦与 ADH 界面对齐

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

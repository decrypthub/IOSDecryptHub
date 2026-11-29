# 2026-11-29 LAN 原生收口边界

## 本批实际变更

- `IDHSessionClientSocketPath`：容器形态HOME不再等同于root已发布端点。只有root0755目录和root socket才优先选择`.idh3/s`；否则尝试同一IPC3全局端点。普通沙盒OS拒绝仍保留，不加权限、不改签、不切旧协议。
- `IDHSessionRequestWithTimeout`的root-peer校验、完整预算、帧格式与业务/PID/audit/scope判定未变；没有peer/业务失败后的重试。
- `idh_spawn_mobile`按Darwin签名分别使用int与gid_t数组；移除HTTP死queryValue；打包stage改为mktemp独占目录，避免并行构建互删固定临时目录。
- 合入冻结正常fixture归档/安装3文件，新增2个先前隔离的transport补充测试；它们不链接进产品，不给正常App额外权限。

## 明确保留的进程HTTP适配器（架构债保留原因与影响）

文件预览/下载、符号、Dump与诊断由进程资源HTTP适配执行，idhjd只代理当前实际PID/G，并在转发任何响应字节前验证Agent真实来源头。它不是MCP或UI依赖。
文件读取必须遵从目标进程沙盒；Dump必须读取当前映像/内存并流式输送可能超IPC4MiB上限的产物。直接搬到root daemon会改变文件权限语义；把流装进当前有界JSON IPC会截断或扩大预算。因此本批不伪装完成迁移，不新增无界二进制IPC，也不砍原能力。影响是Agent仍有受围栏保护的HTTP资源端点，不能宣称Agent零HTTP。未来迁移需独立设计有界流协议、取消/背压与同一目标身份围栏。

## 验证分级

- `tests/session_endpoint_selection_test.py`编译实际IPC源码，只有HOME/lstat元数据是显式测试缝；12案例验证选择逻辑，不证明手机沙盒与root身份。
- `tests/package_staging_isolation_test.py`只在自己mkdtemp树里执行真实stage分配片段；不触碰共享/tmp目录。
- `tests/sandbox_transport_runtime_v2_test.m`真实UID501/POSIX权限与竞态；`sandbox_transport_refresh_fault_test.m`真实生产refresh、合成容器元数据与明确叶子故障。都不等于正常App sandbox通过。
- 正常App UID501、scope OFF/ON、全局mode OFF/ON、冷启动、late-daemon与startup sentinels必须由最终整包在手机执行。无需再让App读取全局marker；Loader/Agent从认证root bootstrap读取真实scope/mode/settings。
- `scripts/install_deb_only.sh`是新的纯整包本机入口；必须传精确上一整包、全新备份目录、每个真实数据路径并显式`--install`。它拒绝活动idhjd以避免live SQLite/WAL非一致归档，停止仅该产品服务由操作者完成。安装/回滚不触碰测试App，不重签；回滚装上一整包、保留新历史，旧数据tar仅供用户明确恢复。脚本语法/拒绝路径已测，手机实装由最终验收记录另证。

## 39个既有删除逐条去向

删除是上一阶段候选既有成果，不是本worker再次删除原件。下表按当前Git diff逐条核对，无无法解释项；未操作独立巨魔仓。

| 已退役路径 | 原因/保留去向 |
|---|---|
| `app-trollstore/IOSDecryptHubTS/App.swift` | JB仓内TrollStore非产品输入退役；独立IDH/IOSDecryptHubTrollStore仓未改，不删除其能力。 |
| `app-trollstore/IOSDecryptHubTS/BridgingHeader.h` | JB仓内TrollStore非产品输入退役；独立IDH/IOSDecryptHubTrollStore仓未改，不删除其能力。 |
| `app-trollstore/IOSDecryptHubTS/DHInjector.h` | JB仓内TrollStore非产品输入退役；独立IDH/IOSDecryptHubTrollStore仓未改，不删除其能力。 |
| `app-trollstore/IOSDecryptHubTS/DHInjector.m` | JB仓内TrollStore非产品输入退役；独立IDH/IOSDecryptHubTrollStore仓未改，不删除其能力。 |
| `app-trollstore/IOSDecryptHubTS/Info.plist` | JB仓内TrollStore非产品输入退役；独立IDH/IOSDecryptHubTrollStore仓未改，不删除其能力。 |
| `app-trollstore/IOSDecryptHubTS/LSApplicationWorkspace.h` | JB仓内TrollStore非产品输入退役；独立IDH/IOSDecryptHubTrollStore仓未改，不删除其能力。 |
| `app-trollstore/IOSDecryptHubTS/entitlements.plist` | JB仓内TrollStore非产品输入退役；独立IDH/IOSDecryptHubTrollStore仓未改，不删除其能力。 |
| `app-trollstore/IOSDecryptHubTS/macho_patch.c` | JB仓内TrollStore非产品输入退役；独立IDH/IOSDecryptHubTrollStore仓未改，不删除其能力。 |
| `app-trollstore/IOSDecryptHubTS/macho_patch.h` | JB仓内TrollStore非产品输入退役；独立IDH/IOSDecryptHubTrollStore仓未改，不删除其能力。 |
| `app-trollstore/README.en.md` | JB仓内TrollStore非产品输入退役；独立IDH/IOSDecryptHubTrollStore仓未改，不删除其能力。 |
| `app-trollstore/README.md` | JB仓内TrollStore非产品输入退役；独立IDH/IOSDecryptHubTrollStore仓未改，不删除其能力。 |
| `app-trollstore/build_ipa.sh` | JB仓内TrollStore非产品输入退役；独立IDH/IOSDecryptHubTrollStore仓未改，不删除其能力。 |
| `app-trollstore/tools/README.md` | JB仓内TrollStore非产品输入退役；独立IDH/IOSDecryptHubTrollStore仓未改，不删除其能力。 |
| `src/server/mcp_server.h` | 手机MCP信封定义退役；领域结果改由src/session/idh_capability_result.h负责，CLI独占MCP适配。 |
| `src/server/mcp_server.m` | 手机MCP解析/路由退役；idhjd /api/device和Agent领域dispatcher保留所有当前能力。 |
| `src/session/idh_mcp_result.h` | MCP结果信封退役；src/session/idh_capability_result.h保持ok/data/error领域结果。 |
| `src/ui/ui_float.h` | 浮窗分析UI退役；host图标迁至src/server/dh_host_app_icon.{h,m}，能力与历史不删除。 |
| `src/ui/ui_float.m` | 浮窗分析UI退役；host图标独立真实编译，精简Manager走本机领域接口。 |
| `tests/analysis_mcp_test.py` | 同一真实测试迁至tests/analysis_device_test.py；47方法/343原断言加2 HTTP预算断言由迁移门禁核对。 |
| `tests/dispatch_entry_mcp_test.py` | 同一真实测试迁至tests/dispatch_entry_device_test.py；47方法/343原断言加2 HTTP预算断言由迁移门禁核对。 |
| `tests/flow_diagnostics_mcp_test.py` | 同一真实测试迁至tests/flow_diagnostics_device_test.py；47方法/343原断言加2 HTTP预算断言由迁移门禁核对。 |
| `tests/flow_mcp_test.py` | 同一真实测试迁至tests/flow_device_test.py；47方法/343原断言加2 HTTP预算断言由迁移门禁核对。 |
| `tests/hook_mcp_test.py` | 同一真实测试迁至tests/hook_device_test.py；47方法/343原断言加2 HTTP预算断言由迁移门禁核对。 |
| `tests/live_trace_mcp_test.py` | 同一真实测试迁至tests/live_trace_device_test.py；47方法/343原断言加2 HTTP预算断言由迁移门禁核对。 |
| `tests/mcp_execution_scope_test.py` | 测试同一生产执行作用域迁至tests/capability_execution_scope_test.py，不保留手机MCP调用。 |
| `tests/mcp_result_contract_test.m` | 测试领域结果迁至tests/capability_result_contract_test.m；不再验证已退役手机MCP信封。 |
| `tests/mcp_test.sh` | 原166处shell断言映射在device_shell_assertion_contract.json；入口迁至device_integration_test.sh，显式设备/进程参数。 |
| `tests/native_backend_mcp_test.py` | 同一真实测试迁至tests/native_backend_device_test.py；47方法/343原断言加2 HTTP预算断言由迁移门禁核对。 |
| `tests/operation_flow_mcp_test.py` | 同一真实测试迁至tests/operation_flow_device_test.py；47方法/343原断言加2 HTTP预算断言由迁移门禁核对。 |
| `tests/source_flow_mcp_test.py` | 同一真实测试迁至tests/source_flow_device_test.py；47方法/343原断言加2 HTTP预算断言由迁移门禁核对。 |
| `tests/swift_flow_mcp_test.py` | 同一真实测试迁至tests/swift_flow_device_test.py；47方法/343原断言加2 HTTP预算断言由迁移门禁核对。 |
| `tests/timer_flow_mcp_test.py` | 同一真实测试迁至tests/timer_flow_device_test.py；47方法/343原断言加2 HTTP预算断言由迁移门禁核对。 |
| `tests/unwind_recipe_mcp_test.py` | 同一真实测试迁至tests/unwind_recipe_device_test.py；47方法/343原断言加2 HTTP预算断言由迁移门禁核对。 |
| `tests/vm_mapping_mcp_test.py` | 同一真实测试迁至tests/vm_mapping_device_test.py；47方法/343原断言加2 HTTP预算断言由迁移门禁核对。 |
| `tests/web_app_settings_test.mjs` | 已退役手机完整Web设置页的JS测试；当前Manager/CLI设置走同一设备schema2，schema与CLI测试独立保留。 |
| `tools/gen_web.py` | JB不生成手机网页；电脑面板由CLI内嵌提供，Makefile无web生成依赖。 |
| `web/daemon-panel.html` | 手机完整Web UI/随页资源退役；手机仅提供设备领域/进程资源适配，电脑UI在CLI。 |
| `web/index.html` | 手机完整Web UI/随页资源退役；手机仅提供设备领域/进程资源适配，电脑UI在CLI。 |
| `web/wechat-follow.png` | 手机完整Web UI/随页资源退役；手机仅提供设备领域/进程资源适配，电脑UI在CLI。 |

# 2027-01-02 Loader `Filter.plist` 兼容延迟加载 `UIKit` 应用（Unity `UnityFramework` 等）与离线诊断路径补全

- **问题背景**：以《藏武》（Unity 2019.3+ `ProductName` + 动态 `UnityFramework`）为代表的薄壳 iOS App，主二进制仅静态链接 5 个基础库（含 `Foundation`，不含 `UIKit`），在 `main()` 之后才通过 `dlopen` 加载 `UnityFramework` 拉起 `UIKit`；而 ElleKit 在 spawn 最早期评估 `TweakInject/*.plist` filter，导致仅声明 `com.apple.UIKit` 的 `IOSDecryptHubLoader.plist` 被整体跳过。
- **核心改动**：
  - `Filter.plist`：`Filter.Bundles` 由 `["com.apple.UIKit"]` 扩展为 `["com.apple.UIKit", "com.apple.Foundation"]`。`IOSDecryptHubLoader.dylib` 本身仅链接 `-framework Foundation`、无 ObjC 类/`+load`，且 `src/loader.m` constructor 第一行即通过零系统调用的 `dh_loader_process_allowed()` 拦截 `.xpc/`、`.appex/` 与非 `.app` 系统进程；真正引擎 `decrypt_helper.dylib` 经 `dispatch_async(dispatch_get_main_queue(), ...)` 投递，天然在 `main()` 完成 `UnityFramework` 加载并进入 `UIApplicationMain` 后再 `dlopen`。
  - `daemon/idh_oop_observer.inc.m`：`IDHOopCheckChoicyPrefs` 补齐 Rootless `/var/jb/var/mobile/Library/Preferences/com.opa334.choicyprefs.plist` 候选路径；`idh_diag_detect_hiding_tweaks` 补扫 `<jbroot>/usr/lib/TweakInject` 与 `/var/jb/usr/lib/TweakInject`；`injected_env_present_agent_unregistered` 提示补充旧版 Loader 在延迟加载 `UIKit/UnityFramework` 场景的排查指引。
  - `tests/scope_single_truth_test.py`、`tests/offline_injection_diagnosis_test.py`：同步 `Filter.plist` 断言并新增 `loader.m` 首行零系统调用 `.app` 门禁与无 ObjC 类守卫。
- **待验证项**：Mac 编译双架构 deb + 双真机（RootHide `.148` 与 Rootless `.192`）userspace reboot / Safari / 系统稳定性及《藏武》实机复测（Windows 本机无 iOS 编译链，本轮标记 `SKIP`）。

# 2027-01-01 零侵入离线注入诊断提示（不触碰 `task_for_pid` / 不破坏越狱隐藏）

- **问题背景**：部分 App 在 palera1n / 越狱隐藏（Choicy / Shadow / RootHide 黑名单）/ `__RESTRICT` 环境下，上游越狱框架未向进程注入 `DYLD_INSERT_LIBRARIES=systemhook.dylib`，导致目标 App 虽在 `enabledBundles` 且正在运行，IDH 仍仅报含糊的 `not_online: No matching registered process`，容易让用户或 AI Agent 误判为 IDH 自身 Bug；同时不应引入强制远程注入兜底以免破坏越狱隐藏。
- **Daemon 零侵入只读诊断（`daemon/idh_oop_observer.{h,inc.m}`、`daemon/idh_session_service.m`）**：
  - 新增纯只读 `IDHOopDiagnoseOfflineBundle()`（仅使用 `sysctl(KERN_PROC_ALL)`、`sysctl(KERN_PROCARGS2)` 环境变量标志、磁盘 Mach-O 头 `__RESTRICT` 检测及 Choicy 偏好/屏蔽插件检查，**严禁调用 `task_for_pid` 或写入/修改目标进程**，且仅提取注入标志与 dylib basename，不泄露无关环境变量）。
  - 区分输出 `protected_core_bundle`、`mode_disabled`、`scope_disabled`、`app_not_running`、`safe_mode_or_tweak_disabled`、`choicy_loader_blocked`、`app_prewarm_or_not_injected`、`jailbreak_injection_missing`、`injected_env_present_agent_unregistered`，附带 `likelyNotIdhBug`、中英文 `hint`/`hintZh` 与 Mode-0 `oop_*` 建议；接入 `processIdentity:` 的 `not_online` 错误详情与 `appSettingsForBundle:`（离线但进程运行时附带 `diagnosis`）。
- **手机 Manager & CLI / MCP / Prompts 全链路提示**：
  - `app/DHAppStatusViewController.m`：当 `processes.count == 0` 且 `diagnosis.osRunning == YES` 时，在「运行进程」卡片下渲染 `DHInlineNoticeView` 提示真实原因。
  - `cli/src/idh/application.py`、`device_mcp.py`、`doctor.py`、`prompts/instructions.md`：`select_process`、`wait_for_process`、`quick_triage`（新增 `runningUnregisteredScopedApps`）与 MCP `not_online` 错误自动透出 Daemon 诊断，并在旧版 Daemon（如 `v2.2.0`）上自动回退 `list_installed_apps` 识别 `running_unregistered_in_scope`。
- **验证状态（2027-01-01）**：
  - PASS：本机 CLI `pytest` 全量 **265/265** 通过（含新增 `cli/tests/test_offline_injection_diagnosis.py` 7 项）。
  - PASS：本机 `tests/verify_architecture.sh` **47/47** 通过；`tests/offline_injection_diagnosis_test.py` 源码门禁通过。
  - PASS：Mac (`192.168.200.137`, Xcode `iPhoneOS27.3.sdk`) 实跑 macOS 原生 Objective-C 夹具（`offline_injection_diagnosis_test.py`、`device_api_contract_test.m`、`device_service_test.py`、`process_control_test.py` + `offline_app_recovery_test.py`）全部通过，且 `idhjd` 与 `DHAppStatusViewController.m` 双架构 `arm64 + arm64e` `-Wall -Wextra -Werror` 零告警编译通过。
  - SKIP：未重新打包发布 deb / 未触碰真机安装状态（按本次仅改代码与提示范围）。

# 2026-12-30 IDH 深度 OLLVM/VMP 逆向能力审计 17 项系统性修复与全链路升级（`v2.2.0` / `cli 2.4.0` / `decrypthub-vmp-core>=0.2.0`）

- **CLI & MCP 层修复（`IDH-01`, `IDH-03`, `IDH-05`, `IDH-06`, `IDH-13`, `IDH-17`）**：
  - `cli/src/idh/device_mcp.py`：修复 `_build_vmp_live_bridge` 注入路径传 `"addr"`→`"address"` 并为 iOS `vmp_*` 工具注入可选 `pid` 参数，彻底恢复注入/Mode-0 双路实机仿真桥接；修复反转的 `indent=2` 缩进为紧凑 JSON 并新增 48 KiB 响应预算自动落盘守卫；新增暴露 `idh_pull_file`/`idh_pull_image`/`idh_dump_memory`（MCP 工具 21→24）；为 `idh_batch_operations` 失败步骤接入 `_enrich_call_error` 返回 `expectedSchema`。
  - `cli/src/idh/application.py` & `cli/src/idh/device_api.py`：新增 30s TTL `_catalogue_cache`（遇 `stale_generation`/`process_changed`/`not_online`/`pid_reused` 立即失效）、连接级 `_conn_contract_verified` 避免 Keep-Alive 重复 `/health`、`_dynamic_rpc_timeout()` 对齐 Daemon 35–45s 重活预算；`read_memory_chain` 改用 iOS ARM64e `T0SZ=25` 39-bit PAC 掩码 `0x0000007FFFFFFFFF`；`pull_image` 新增 `full_macho=True` 完整重建全部可读 `LC_SEGMENT_64` 段并将 `cryptid` 置 0；`IDHSession` 新增 `oop_list_images`/`oop_vm_regions` 封装。
- **Daemon & Transport 层修复（`IDH-04`, `IDH-05`, `IDH-07`, `IDH-12`, `IDH-16`, `IDH-17`）**：
  - `daemon/idh_session_http.m`：实现有界 HTTP/1.1 Keep-Alive（64 req / 15s idle `poll()`）。
  - `daemon/idh_device_apps.m`：`idh_spawn_mobile` 通过 `idh_data_container_for_bundle` 优先绑定目标 App 真实容器 `HOME`/`TMPDIR`。
  - `daemon/idh_oop_observer.{h,inc.m}` & `daemon/idh_device_api.m` & `daemon/idh_session_service.m`：`IDHOopHwWatch` 实现每线程 ARM64 单步（`MDSCR_EL1.SS`）重装、不匹配断点返回 `KERN_FAILURE` 避免活锁、退出前 `MACH_RCV_TIMEOUT=0` 排空队列防 `EXC_CRASH` 并支持 `full_regs` + `mem_size`；新增免注入 `oop_list_images` 与 `oop_vm_regions`（设备操作 17→19，总能力 99→101）并在 `oop_sample_threads` 附注 `image+rva`；`IDHOopScanCrypto` 支持 `scan_mode:"all"|"keys"|"luts"`、分块扫描 >16 MiB 大段、50% RO 预算预留防堆密钥饿死并新增 `AES_INV_SBOX`/`AES_TE0`/`SM4_SBOX`/`CHACHA20_SIGMA`；`idh_session_service.m` 增加 Schema 驱动同义词归一。
  - `src/session/idh_mach_transport.c`：RootHide `ipc-bootstrap.conf` 迁至可写 `<jbroot>/var/db/idhjd-v1/ipc-bootstrap.conf` 并增加 32-PID MRU 缓存快路径降低 `KERN_PROC_ALL` 扫描开销。
- **Native Agent Core & Trace/Hook 修复（`IDH-02`, `IDH-03`, `IDH-07`–`IDH-11`, `IDH-13`–`IDH-15`, `IDH-17`）**：
  - `src/core/fishhook.c`：禁止从运行期已被 `dyld` 覆写的 VM 读取 `LC_DYLD_CHAINED_FIXUPS`，改为 `open`+`pread` 读取磁盘原始 Mach-O（含 FAT slice 与 4B/8B `arm64e_stride` 修正），不可读时安全回退 `LC_DYSYMTAB`。
  - `src/core/analysis.m`：`strip_pac` 在 ARM64e 改用硬件 `ptrauth_strip`（非 arm64e iOS 用 39-bit 掩码）；`find_string_refs` 独立处理 `__cfstring`（`ADRP+ADD`/`ADR` `+0x10` ASCII/UTF-16LE）；`disassemble`/`disassemble_func` 遇跳转表字输出 `.word` 并结合 `LC_FUNCTION_STARTS` 防早 `ret` 截断；`find_xrefs`/`find_function_refs`/`find_selector_refs` 补齐尾调用 `B`、`ADR`/`ADRP+ADD` 与 ARM64e PAC `BLRAA*`/`BRAA*`。
  - `src/core/dump_manager.m` & `src/core/macho_dump.m`：砸壳临时目录与产物统一切换至 App 容器 `NSHomeDirectory()/tmp`；`dh_dump_list_images` 纳入容器 `Documents/`/`Library/` 动态库；脱壳写出前调用 `dh_thunk_restore_patched_bytes_in_buffer` 还原激活的 Dobby Inline Hook 跳板字节。
  - `src/trace/qbdi_live.{h,m}` & `src/trace/qbdi_trace.{h,m}`：满容/超时即刻卸载 QBDI 回调并返回 `QBDI_BREAK_TO_VM`；`DH_LIVE_MAX_MEM` / `DH_TRACE_MAX_MEM` 提至 8；新增 `trace_mode:"compact"|"edges"`（最高 524,288 条）、`extra_modules`/`extra_ranges`；`trace_function` 补全 `x16_x30` + `nzcv`。
  - `src/core/dh_thunk.{h,m}` & `src/trace/qbdi_control.m`：接入 `dh_describe_cstr`；`arg_contains` 后移至内存捕获后且仅命中计入 `max_hits`；新增 `capture_full_regs`/`capture_simd`；补齐 `capture_multi` ARM64 seqlock acquire fence；将 `DH_CONTROL_CHECKPOINT` 解耦至独立 512 槽控制池（`256..767`）；新增 `allow_mutation` 门控声明式 `override_return`/`override_args`（保持 `dh_capability_hooks.m` < 900 行）。
  - `src/hooks/behavior/hook_dyld.m` & `src/hooks/behavior/hook_env.m`：`hooked_dyld_get_image_name` 补 `if (dh_in_hook) return real;`；补齐 `syscall(SYS_ptrace/SYS_sysctl)`、`task_get_exception_ports` 与 `opendir` 反调试/隐藏钩子。

# 2026-12-29 IDH 发版前深度代码审计修复、palera1n Rootless IPC 修复（#29）与 `decrypthub-vmp-core` 独立包收敛（`v2.1.1` / `cli 2.3.1`）

- **palera1n Rootless 两级沙箱兼容 IPC 修复（Issue #29，`src/session/idh_mach_transport.{h,c}`、`src/session/idh_session_ipc.m`、`src/loader.m`、`daemon/idhjd.m`、`build_deb.sh`）**：
  - **问题根因**：Dopamine / RootHide 通过 `launchdhook` 放行 `cy:`/`lh:` 前缀 `mach-lookup`，而 palera1n Rootless 未 hook `launchd` 放行 `cy:`，导致目标 App 连接 `cy:com.decrypthub.idhjd.ipc.v4` 被 Seatbelt 沙箱拦截（`stage=mach_open errno=5`），所有 App 均无法完成 `loader_bootstrap` 与登记引擎。
  - **两级渐进式传输**：第 0 级维持 `cy:` 直连零回归；第 1 级由 `idhjd` 启动时签发 per-boot Mach Sandbox Extension（`com.apple.app-sandbox.mach` + `com.apple.security.exception.mach-lookup.global-name`）并以 `fchmod(0644)` 原子写入 `${PREFIX}/usr/lib/IOSDecryptHub/ipc-bootstrap.conf`，客户端按需校验 root 属主/非软链/不可写后 `sandbox_extension_consume` 重试；第 2 级在自定义 SBPL 仍拒 Mach 时回退 `127.0.0.1` 特权端口（`900..1020`，完全独立于 8088 HTTP）的纯 C11 HMAC-SHA256 双向认证 + XNU `sysctl`/`proc_pidinfo`/`proc_pidfdinfo` 四元组唯一 UID 501 PID 核验，`connect()` 前标记 `dh_net_mark_internal_fd`；`prerm`/`postrm` 移除时清理 `ipc-bootstrap.conf`。新增 `tests/palera1n_ipc_fallback_test.{c,py}` 并接入 `verify_architecture.sh`、`run_pathless_host_tests.py`、`Makefile` 与 `.github/workflows/build.yml`。
- **Native Agent & Daemon 核心修复**：
  - `src/core/dh_thunk.m` & `src/core/dh_flow.{h,m}`：恢复 `b7e6fa1` 误删的 `const dh_hook_options *o = &g_slot_options[slot];` 消除 19 处编译阻断；新增零开销 `DHFlowHasActiveScope()` + `dh_thunk_early_post_guard()`，彻底修复暂停/过滤/禁用早退路径下 `longjmp`/异常逃逸导致的 `paused bridge accounting leaked`；`dh_thunk_list` 读取线程过滤快照改走 `thread_filter_seq` seqlock；同步修复 `src/core/dh_flow_selftest.m` `CFBridgingRetain` 限定符告警。
  - `src/trace/qbdi_live.m`：新增 `disarm_if_matches()`（终态/淘汰时 CAS 清除 `armedSession`）与 64 槽延迟释放环 `retiredSessions[64]`，淘汰时立即释放大缓冲、延迟回收会话头，消除与无锁 `dh_live_claim`/`dh_live_control_claim` 的 UAF 竞态。
  - `src/core/analysis.m`：修正 `arm64_is_adjacent_prologue` 位掩码（`0xFFC07FFFU == 0xA9807BFDU` + `0xFFE003E0U == 0xA9A003E0U`），消除漏判负偏移 `stp x29, x30, [sp, #-16]!` 序言；修正 `arm64_is_branch_island_veneer` `ADD` 掩码并补齐 ARM64e `BRAAZ`/`BRABZ`/`BRAA`/`BRAB` 判定。
  - `daemon/idhjd.m`、`daemon/idh_http_listener.inc.m`、`daemon/idh_session_service.m`：将 `serveMach`/`serve`/`IDHHTTPListener` 工作并发由 `8` 提升至 `16`（`listen` backlog 同步提至 `16`），根治 `_domainRequests` 提至 `8` 后并发 8 个长请求饿死 Agent 心跳与 `agent_result` 的潜在死锁。
  - `daemon/idh_oop_observer.inc.m`：`IDHOopScanCrypto` 增加 240B 跨 64KB 块重叠扫描缓冲防漏扫跨页 AES 密钥表/常量；`IDHOopHwWatch` 在 `oldCount == 0` 时显式调用 `task_set_exception_ports(..., MACH_PORT_NULL, ...)` 兜底解绑。
  - `src/core/capabilities/dh_capability_events.m` & `src/core/dh_objc_ext.m`：`dh_normalize_pool_label` 通过 `dispatch_once` 缓存正则；`{type:"pointer"|"ptr"}` 拒绝负 `NSNumber`。
- **PC 侧 `decrypthub-vmp-core` 独立包收敛、Prompts 与测试夹具修复**：
  - VMP 18 模块核心已拆出并发布至独立共享包 `decrypthub-vmp-core 0.1.0`（纳入本次全部 iOS Mach-O `LC_DYLD_CHAINED_FIXUPS`、Darwin `svc #0x80`、Darwin 栈变参 ABI、`UC_CPU_ARM64_MAX` LSE、非 SVC 停机、Stack-VM `ldp`/`stp`、`x30` `sxtw`/`ldrsw` 及 ADH 侧瞬态 AES-128/256、DAG 防爆与加权 TraceDB 修复），IDH CLI 通过 `decrypthub-vmp-core>=0.1.0` 依赖引入并移除仓内 `cli/src/idh/vmp_core/` 副本。
  - `cli/src/idh/prompts/` & `.gitattributes`：修正 `dynamic-hook-and-trace.md` 错误的 `objc_call` 描述符示例，强制 `cli/src/idh/prompts/**` LF 换行并重算 `index.json` 全部 LF SHA-256 摘要，消除 `PromptStore.update()` 校验失败。
  - `tests/` & `tests/vmp_benchmark/`：`vmp_cc.py` 增加零依赖纯 Python FIPS-197 `_PureAES128ECB` 回退使无 `pycryptodome` 的 Mac/CI 可直接构建真机基准；同步更新 `agent_heartbeat_transport_test.py`、`agent_saturation_fixture.inc.m`、`dump_source_fence_test.py`、`objc_export_path_fixture.m`、`scope_writer_boundary_test.py` 并扩充 `tests/audit_fixes_20261229_test.py` 与 `cli/tests/test_audit_fixes_20261229.py`。

# 2026-12-29 IDH 架构去债与线程/GCD 队列池可观测性加固（零 unwind 前置线程池过滤 + 安全 UTF-8 线程/队列元数据 + 三端强类型参数 SSOT 契约测试；待 Mac 编译与真机复测）

- **Native Agent 线程与 GCD 队列池可观测性及前置过滤（`src/core/dh_event.m`、`src/core/dh_thunk.{h,m}`、`src/core/capabilities/dh_capability_{hooks,events,catalog}.m`）**：
  - `DHStampEvent`（`dh_event.m`）：自动补齐 `event.threadId`（`pthread_threadid_np`），并通过防非法 UTF-8 崩溃的 `dh_safe_utf8_cstr()`（回退 Latin-1 / 空串，杜绝 `NSDictionary` 插入 `nil` 触发 `NSInvalidArgumentException`）统一写入 `threadId`、`isMainThread`（`pthread_main_np() == 1`）、`threadName`（`pthread_getname_np`）与 `dispatchQueue`（`dispatch_queue_get_label(DISPATCH_CURRENT_QUEUE_LABEL)`）。
  - 零 `libunwind` 开销的命中级线程/队列池过滤（`dh_thunk.{h,m}`、`dh_capability_hooks.m`）：为 `hook_import` / `hook_method` / `hook_inline` 新增 `exclude_main_thread`、`thread_name` 与 `exclude_thread_name`（同时不区分大小写匹配 pthread 线程名与当前 GCD 队列标签），在 `dh_thunk_handler` 进入 `dh_unwind_capture` 与消耗 `max_hits` 预算**之前**纯 C 零分配过滤并累计 `filtered_hits`（在 `list_hooks` 回显，且保持 `dh_capability_hooks.m` 893 行 `<= 900` 行域上限）。
  - `query_events` / `wait_events` 线程池筛选与聚合（`dh_capability_events.m`）：支持 `exclude_main_thread`、`thread_name`、`dispatch_queue` 过滤，并为 `query_events` 新增 `group_by_thread:true` 输出 `thread_pools` 聚合摘要。
- **跨语言单一真源（SSOT）契约测试（`tests/audit_fixes_20261229_test.py`）**：
  - 通过 AST + 正则自动提取并校验 `src/core/dh_objc_ext.m` `argType` 分支、`src/core/capabilities/dh_capability_catalog.m` Schema 与 `cli/src/idh/application.py` `_OBJC_ALLOWED_TYPED_ARG_KINDS` 三端集合严格相等，以及 `dh_hit_passes_thread_filter` 位于 `dh_unwind_capture` 之前的调用顺序不变量。

# 2026-12-29 IDH 实战日志缺陷集中修复（Claude Code 逆向会话复盘驱动；PC 侧 CLI 与原生契约测试全绿，待 Mac 编译与真机复测）

- **Native Agent（`src/core/dh_objc_ext.m`、`src/core/dh_files.m`、`src/core/analysis.m`、`src/core/capabilities/dh_capability_catalog.m`）**：
  - **`objc_call` 参数编组统一与防崩修复（`dh_objc_ext.m`、`dh_capability_catalog.m`）**：对齐 CLI 校验与原生编组支持的全部强类型描述（`string`/`nsstring`、`cstr`、`data`/`nsdata`/`nsdata_b64`、`pointer`/`ptr`、`object`、`handle`、`int`/`i32`/`i64`、`uint`/`u32`/`u64`、`float`/`double`、`bool`、`sel`/`selector`、`class`、`block`/`noop_block`、`null`/`nil`），消除 `nsstring`/`cstr`/`nsdata_b64`/`ptr`/`class` 在原生端报 `unsupported arg type` 或 `string`/`data`/`pointer`/`object`/`float`/`sel` 在 CLI 端被拒的割裂；同时修复裸 `NSString` 落入 `const char*`（`*`，如 `+[NSString stringWithUTF8String:]`）直接传 `NSString*` 致崩问题（改为安全 NUL 结尾 UTF-8 缓冲）、`#`（`Class`）走 `objc_getClass`、标量整/浮/布尔与强类型 `int`/`uint`/`float`/`double`/`bool`/`pointer`/`hex` 全部走严格解析 fail-loud（拒绝非法串静默归零），以及落入裸指针（`^`，如 `+[NSData dataWithBytes:length:]`）时硬拒并给出 `{type:'data'|'cstr'|'pointer'|'null'}` 指导（`data`/`nsdata`/`nsdata_b64` 传入 `^`/`*` 参数时自动安全传 `d.bytes`）。
  - **沙盒绝对路径支持（`dh_files.m`）**：新增 `dh_files_strip_container_prefix()`，识别并剥离当前 App 容器前缀（同时兼容 `/var/...` 与 `/private/var/...` 软链路径），使 `dump_status` 等工具返回的容器内绝对路径可直接喂给 `read_file` / `list_files` / `idh pull-file`，同时保持 `..`、NUL 与容器外路径严格 400/403 拒绝并收紧根目录前缀边界判断。
  - **VMP 入口内联字面量与 `x30` 分发器预检升级（`analysis.m`）**：在 `analysis_check_vmp_dispatcher_hazard()` 中新增 16B 内联补丁窗口内 `udf`/数据字（`(w & 0xFFFF0000U) == 0`）与目标落入 `[addr, addr+16)` 的 PC-relative `ldr` 字面量池检测（覆盖入口 `stp; ldr w0, #+8; b #+8; udf #0xd; bl dispatcher` 崩溃模式），并扩展 `is_x30_inline_dispatcher_words()` 识别 `sxtw` / `add x30, x30, xN` / `ldrsw` 及 `bl` 后紧随双 `udf` 偏移表，同时保持 `dh_capability_hooks.m` 满足 `<900` 行编译域上限。
- **CLI & Python SDK（`cli/src/idh/application.py`、`cli/src/idh/cli.py`、`cli/src/idh/device_api.py`）**：
  - `application.py`：同步扩充 `_OBJC_ALLOWED_TYPED_ARG_KINDS` 与 `_guard_objc_call_args()`；将流式写盘的 `dump_memory_to_file()` 上限由 `64 MiB` 放宽至 `512 MiB`（支持 140 MiB+ 大型商业 Mach-O `__TEXT`），并为 `pull_image()` 新增 `offset` 分段拉取参数。
  - `cli.py` & `device_api.py`：`idh pull-image` 新增 `--offset`；`idh status` 新增 `--target` 过滤单设备；`idh call` 新增 `--timeout` 并在 `--wait` 且 `--wait-timeout > 18` 时自动抬升 RPC 超时防 `relaunch_app --wait --wait-timeout 30` 在 18s 提前超时；`IDHSession` 新增 `list_processes()` 便捷方法（由 `/health` 派生）。
- **验证状态与边界**：
  - 本机 Windows 全量 CLI `pytest`（含新增 `cli/tests/test_audit_fixes_20261229.py`）、主仓原生源码/契约测试（含新增 `tests/audit_fixes_20261229_test.py`、`vmp_hazard_guard_20261227_test.py`、`capability_domains_test.py`、`audit_fixes_20261227_test.py`、`device_rest_boundary_test.py`）与 `IDH/docs/tools/check_idh_docs.py --check` 全部通过；
  - **未在本机验证**：`src/core/dh_objc_ext.m`、`src/core/dh_files.m`、`src/core/analysis.m`、`src/core/capabilities/dh_capability_catalog.m` 需在 macOS Xcode iOS SDK 下编译并做越狱真机复测，本次未冒充原生编译或真机验收。

# 2026-12-27 IDH VMP 架构重构与 Mac + 双越狱真机全链路闭环验证（Rootless iPhone X + RootHide iPhone 11 全绿）

- **M1 统一 PC 侧 VMP 引擎与 MCP 闭环（`cli/src/idh/vmp_core/`、`cli/src/idh/device_mcp.py`）**：
  - 将 PC 侧 VMP 分析与仿真核心收敛为 8 模块包 `cli/src/idh/vmp_core/`（含离线 `stdio_server.py`），经 `ADH/AndroidDecryptHub/cli/scripts/sync_vmp_core.py --check` 保持与 ADH 逐字节一致（`PARITY_OK files=8`），原顶层模块保留兼容重导出；原生暴露全部 9 个 `vmp_*` MCP 工具（CLI-local MCP 工具 12→21，含 Claude Code / ACP 黑盒闭环自测驱动补齐的 `vmp_disasm`、`.data.rel.ro` `R_AARCH64_RELATIVE` 重定位表静态还原、ARM64/Darwin syscall 符号名、`hook_pcs` 零开销断点+指针解引用、`memoryMap`/密钥区域标注、`handlerDisasm` 与 `vmp_probe_crypto` 多参/反调试敏感性探测），支持传 `pid` 走 Mode-0 `oop_memory_read` 回退。
  - **实测真 Mach-O 修复**：在 Xcode 实编 `libidhvmp_bench.dylib` 上发现 Mach-O `__TEXT,__const` 继承 `__TEXT` 段 `initprot` 执行位导致 `ro_sections()` 漏扫白盒表；已修正 `_load_macho()` 严格按 `S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS` 判定代码节并纳入 `__DATA_CONST`，实测精确检出 `x30`（4 states/4 blocks）、151,552B 白盒 LUT、`br`、ARMv8 加密页与 3 程序聚类。
- **M4 `idhjd` Mode-0 零注入 Mach 观测 + Keep-Alive SDK + 强类型 `objc_call`（`daemon/idhjd-entitlements.plist`、`daemon/idh_oop_observer.{h,inc.m}`、`daemon/idh_device_api.m`、`daemon/idh_session_service.m`、`cli/src/idh/device_api.py`、`cli/src/idh/application.py`）**：
  - `idhjd-entitlements.plist` 增补 `task_for_pid-allow` 与 `com.apple.system-task-ports`；`idh_oop_observer.{h,inc.m}` 实现 4 项零注入根级只读观测（`oop_memory_read`/`oop_scan_crypto`/`oop_sample_threads`/`oop_hw_watch`），在 `idh_session_service.m` 置于 `stateQueue` 外执行，设备操作 13→17（总能力 95→99）。
  - **Mac 编译与双真机实测发现并根治的 5 项真实问题**：
    1. `dh_thunk.m`：补回前次审计误删的 `g_pending_options` 声明，并将 `dh_self_image_init` 限定为 `mh->filetype == MH_DYLIB` 消除 `hook_runtime_test` 自过滤失败；
    2. `tests/capability_validation_test.py`：补齐 `dh_diag_dump_copy` 测试桩消除 `-Werror,-Wunused-function`；
    3. `idh_oop_observer.inc.m`：改用现代 `mach_port_mod_refs` 替代已废弃 `mach_port_destroy`（`-Wall -Wextra -Werror` 零警告），放开非共享缓存 `__TEXT,__const`（`< 0x180000000`）扫描使活体 `oop_scan_crypto` 检出 151KB 白盒表，并在 ARM64e 改用硬件 `xpaci`（`__builtin_ptrauth_strip`）修复 iOS `T0SZ=25` `[63:39]` PAC 位截断；
    4. `tests/vmp_benchmark/src/vmp_l2_x30_wb.c` & `vmp_l3_vm.c`：适配 ARM64e `blraaz` 与 `__builtin_ptrauth_strip`，消除 iPhone 11 `arm64e` PAC `SIGSEGV`；
    5. `tests/device_service_test.py` / `device_api_contract_test.m` / `capability_validation_test.py` 同步 17/99 能力数。
  - `device_api.py` 为 `DeviceClient` 升级线程安全 HTTP/1.1 Keep-Alive 连接池并公开 `IDHSession` SDK；`application.py` 扩展 `_guard_objc_call_args()` 强类型参数校验。
- **Mac + 双越狱真机全量验证证据（隔离目录编译与 `/tmp` 测试，测试完已清理，未替换线上系统 `idhjd`/未发版）**：
  - **Mac（远程 macOS 构建机, Xcode `iPhoneOS27.3.sdk`）**：
    - 编译通过：`decrypt_helper.dylib`（Rootless `arm64` + RootHide `arm64/arm64e`）、`idhjd`（Rootless `arm64` + RootHide `arm64/arm64e`，含新 entitlements 签名）、`idh_oop_selftest`（`-Wall -Wextra -Werror`）、`libidhvmp_bench.dylib`、`idh_vmp_bench_cli`（`arm64` & `arm64+arm64e`）。
    - 原生测试全绿：`test-device-api`（含 `device_api_contract_test` 17 ops、`capability_validation_test` 99 schemas 1,188 例、`device_service_test`、`process_control_test`、`capability_transport_test`）、`test-capability-contract`、`test-session-contract`、`test-product-contract`、`test-app-settings`、`test-dlsym-redirect`、`test-capture-policy`、`test-capture-operations`、`test-capture-bindings`、`test-startup-policy`、`test-hook-runtime`、`test-unwind-runtime`、`test-operation-runtime`。
  - **双越狱真机实测（`tests/vmp_benchmark/tools/run_ios_device_e2e.py`）**：
    - **iPhone X Rootless（`iPhone10,3`, `arm64`）**：L1/L2(`x30`+151KB 白盒)/L3/L3t/L4 100% Oracle 一致且 `tamper=0`；`oop_memory_read` 32B 活体令牌逐字节一致；`oop_scan_crypto` 零注入检出活体 AES-128 密钥 `7a448dc9...` + 151,552B 白盒 LUT（熵 `7.989`）+ 3 常量；`oop_sample_threads` 10 次采样；`oop_hw_watch` 在 `vmp_l3_sign` 触发真实 `ARM_DEBUG_STATE64` 硬件执行断点（0 `__TEXT` 补丁、完整现场寄存器、解绑后进程 `ALIVE`）。
    - **iPhone 11 RootHide（`iPhone12,1`, `arm64e` PAC）**：L1–L4 100% Oracle 一致且 `tamper=0`；`oop_memory_read` 32B 一致；`oop_scan_crypto` 检出活体 AES-128 密钥 + 151,552B 白盒 LUT（熵 `7.992`）+ 3 常量；`oop_sample_threads` 10 次采样；`oop_hw_watch` 接收原始 ARM64e PAC 指针 `0x7b452e8102c8db74` 经硬件 `xpaci` 去标签为 `0x102c8db74` 命中硬件断点且解绑后进程 `ALIVE`。
  - **Windows CLI 与文档门禁**：全量 CLI `pytest` **231 passed / 0 failed**、`oop_observer_m4_20261227_test.py`、`device_rest_boundary_test.py`、`vmp_hazard_guard_20261227_test.py`、`audit_fixes_20261227_test.py`、`sync_vmp_core.py --check` 与 `IDH/docs/tools/check_idh_docs.py --check` 全绿。
  - **未执行范围**：本次未打 `.deb` 安装包、未覆盖替换两台测试机上已安装的正式系统 `idhjd`/`decrypt_helper.dylib`、未发布 APT/PyPI。

# 2026-12-27 IDH 复杂 VMP 能力升级与跨平台编译型基准镜像（PC 侧全绿 + 原生源码契约全绿，待 Mac 编译与真机复测）

- **PC 侧离线静态 VMP 反虚拟化与 Unicorn 仿真工作台（`cli/src/idh/binary_vmp.py`、`cli/src/idh/emu_workbench.py`、`cli/src/idh/cli.py`、`cli/src/idh/application.py`）**：
  - 新增 `binary_vmp.py`：统一 Mach-O 64 / ELF64 ARM64 静态分析器，自动解码 Mach-O `__cfstring` 与 chained fixups、识别 `x30`-相对内联跳转表分发器（含 1 跳 `__stubs`/`.plt` 解析）并做 BFS 块反虚拟化、扫描 `br xN` 间接分支分发器 / 直接 `svc #0` / ARMv8 加密指令、常见加解密常量以及滑动窗口高熵白盒 LUT 候选区（自动检出 151KB 级白盒 AES 表）。
  - 新增 `emu_workbench.py`（`Arm64EmuWorkbench`）：内置 Unicorn ARM64 仿真工作台，支持空闲链表堆分配、TLS 栈金丝雀（`tpidr_el0+0x28`）、完整常用 libc/fortify 与 AAPCS64 `va_list` `vsnprintf` 桩、真实 `HWCAP`、无双步进 `svc #0` 模拟、`emu_bundle/` 快照加载、指令/访存轨迹录制，以及运行时堆+栈+清零前自动捕获 FIPS-197 44-word AES-128 密钥调度表。
  - CLI 接入 `idh analyze-binary`（静态 VMP 体检与 `x30` 反虚拟化）与 `idh emu-run`（离线 Unicorn 仿真、轨迹导出与 `--scan-aes` 密钥自动提取）。
- **PC 侧轨迹分析增强与 `objc_call` 裸句柄防崩守卫（`cli/src/idh/trace_analysis.py`、`cli/src/idh/application.py`）**：
  - `trace_analysis.py` 新增 `x30`-改写 `ret` 分发器识别（`kind: "x30-ret-table"`），将白盒 LUT 连续页合并上限由 `64 KiB` 提至 `512 KiB`（覆盖 151KB–192KB 白盒 AES 表），将 `vmStateRegionCandidates` 唯一偏移上限由 `256` 提至 `1024`，并新增可选 `track_simd=True`（CLI `--track-simd`）追踪 `v0..v31`/`q0..q31`、`ldp/stp q` 与 `aese`/`aesmc`/`sha256h` 污点（默认保持兼容既有 non-GPR store barrier）。
  - `application.py` 新增 `_guard_objc_call_args()`：在向设备发送 `objc_call` 前拦截直接塞进 `args` 的裸 `h_<gen>_<hex>` 句柄字符串（避免被按 `NSString*` 编组致崩），明确提示包装为 `{"type":"handle","value":...}`（支持 `allow_bare_handle_string:true` 显式放行）。
- **原生端 VMP `x30` 危险预检与 iOS 编译型基准镜像（`src/core/analysis.{h,m}`、`src/core/capabilities/dh_capability_hooks.m`、`dh_capability_catalog.m`、`tests/vmp_benchmark/`）**：
  - 新增 `analysis_check_vmp_dispatcher_hazard()`，在 `hook_inline`、`trace_live_arm`、`trace_function` 执行前识别 `x30`-相对内联跳转表分发器及其直接 `bl` 调用方并默认拦截（防 QBDI 重写 `x30` 触发目标 App 崩溃，提供 `allow_vmp_hazard:true` 覆写），保持 `dh_capability_hooks.m` 满足编译域 `<900` 行约束。
  - 新增 `tests/vmp_benchmark/`（共享 L1/L2/L3 C99+ARM64 核心、Python Oracle `vmp_cc.py`、`IDHVmpBenchmark.m` 与 `Makefile.ios`），用于后续 Mac/真机实测与 AI Agent 黑盒评分。
- **验证状态与边界**：
  - 本机 Windows 全量 CLI `pytest` **228 passed / 0 failed**（含新增 `cli/tests/test_vmp_upgrades_20261227.py`，覆盖 `libadhvmp_bench.so` 实编 ELF 的静态检测 + Unicorn 15 向量与 Oracle 逐字节对齐 + AES 双密钥自动提取 + `x30-ret-table`/512KB LUT/`track_simd` + `objc_call` 裸句柄守卫）；
  - 主仓源码/契约测试全绿：`tests/vmp_hazard_guard_20261227_test.py`（2/2）、`tests/vmp_batch2_20261225_test.py`（4/4）、`tests/capability_domains_test.py`（43/43）、`tests/audit_fixes_20261227_test.py`（5/5）；
  - 文档索引门禁 `IDH/docs/tools/check_idh_docs.py --check` 通过；
  - **未在本机验证**：原生 ObjC/C 修改与 `tests/vmp_benchmark/Makefile.ios` 需在 macOS Xcode iOS SDK 下编译并做真机验证，本次不冒充原生编译或真机验收。

# 2026-12-27 IDH 全栈缺陷深度审计与集中修复（本地源码修复 + CLI/源码测试验证，待 Mac 编译与真机复测）

- **Native Agent & Daemon（`src/core/*`、`src/trace/qbdi_trace.m`、`src/hooks/behavior/*`、`src/server/http_server.m`、`daemon/*`）**：
  - `dh_thunk.m`：将自身 `__TEXT` 范围初始化前移至 constructor 消除 `hook_import("dladdr")` 的 `dispatch_once` 自死锁；补齐 `dh_thunk_install_method`/`dh_thunk_uninstall` 的 ARM64e PAC 签名（`dh_slot_imp`）与 `ptrauth_strip` 比对；修复 `capture_multi` seqlock、`dh_thunk_post_handler` 非原子读与 `s->name` 发布前格式化。
  - `dh_objc_ext.m`：修复 `init` 家族 ARC 引用计数失衡（限定对象返回、裸地址亦平衡 `CFRetain`）；在 `dh_set_invocation_arg` 拒绝结构体/聚合类型防 `NSInvocation setArgument:` 栈越界读。
  - `dh_session_agent.m`：修复 `announcePresence()` 排空后多拉第 5 条调用并静默丢弃导致 `agent_timeout`；将 `normalizeForwardedArguments()` 自动填充 `process_generation` 限定为仅 `required`（不再过滤 `query_events`/`wait_events` 历史事件）；用 `os_unfair_lock` 修复 `setTimerBurstMode()` 跨队列竞态。
  - `analysis.m` / `dh_capability_hooks.m` / `qbdi_trace.m`：为 4 个二进制扫描函数命中 `max_results` 时补齐 `has_more`/`scan_end`/`next_scan_offset`；`thread_id` 改为 base-0 解析支持十进制；`qbdi_trace.m` 超时检查提前至入队前、修正 `next_skip_insns` 为 `ctx.skipped + ctx.count` 并上调 `response-budget` 字节估算防 4 MiB `too_large`。
  - `hook_file.m` / `hook_network.m` / `hook_keychain.m` / `dh_files.m` / `dh_health.c` / `http_server.m` / `idh_device_apps.m` / `idh_session_store.m`：修复 `hook_file.m` 初始化竞态与 `unlink`/`rename` `errno` 破坏、`hook_network.m` SNI 43 字节越界读、`hook_keychain.m` `_Thread_local g_kc_internal` / `CFRelease` 泄漏 / `kSecMatchLimitAll` 全条目提取、`dh_files.m` UTF-8 截断回退与符号链接大小、`dh_health.c` 线程安全 `dh_diag_dump_copy()`、`http_server.m` 头部隔离解码与负 `Content-Length` 拒绝、`idh_device_apps.m` 非 UTF-8 `p_comm` 判空回退与 `idh_uiopen` `char tool[PATH_MAX]`、`idh_session_store.m` `categories` 去重与 `seq_field="agent"` 空结果回落 `@0`。
- **CLI & PC 侧 VMP 轨迹分析器（`cli/src/idh/*`）**：
  - 修复 `cli.py` `idh call quick_triage`/`read_memory_chain` 传参不匹配必抛 `TypeError` 与 `batch_operations` `allow_mutation` 严格布尔门禁。
  - 修复 `trace_analysis.py` 多行美化 JSON/BOM 加载崩溃、`_HARMLESS_RE` 补充 `br`/`braa*`/`brab*`/`retaa`/`retab`/`bti` 使反向切片可跨 VMP 分发器、SIMD 存储输出 barrier、追踪 `cset`/`csel`/`adc`/`sbc` NZCV 标志与 `bfm` 依赖、`_parse_int_addr` 十进制解析、`normalize_trace_row` null/整型 `sp` 处理、`analyze_vmp_rows` 非反转窗口与跨 4KB 页白盒 LUT 合并。
  - 修复 `archive_export.py` / `application.py` Windows 受限环境/非 NTFS 卷 `os.link` 失败问题（回退原子无覆写 `os.rename`）、统一包装 `OSError`/`FileExistsError` 为 `DeviceError`、`pull_live_trace` `resolve_unique_process=False` 死分支与空路径校验；修复 `prompts.py` 路径穿越防护、`doctor.py` USB 提示判定及 `usbmux.py` 按 `(udid, device_port)` 复用转发端口。
- **验证状态**：本机 Windows 全量 CLI `pytest`（含新增 `cli/tests/test_audit_fixes_20261227.py`）、12 项主仓源码/契约测试（含新增 `tests/audit_fixes_20261227_test.py`）与 `IDH/docs/tools/check_idh_docs.py --check` 全部通过；原生 ObjC/C 改动需在 Mac 上编译与双机验证，本次不以主机源码检查冒充原生编译或真机验收。

# 2026-12-22 v2.0.7 & idh-cli 2.0.5 实战复盘集中修复与发布

- **P0-1 VMP / 无标准帧指针防崩与 `capture_callstack` 开关**：`dh_unwind.m` 在 `walk_cursor` 调用 `stepCursor` 前增加 `arm64_step_frame_safe`（校验 `sp`/`fp` 处于线程栈范围且可读，DWARF 显式 CFI 帧保持放行，FRAME/无压缩展开帧严格拦截 `fp==0` 触发 `libunwind` 读 `0xfffffffffffffff8` 崩溃），新增 `DH_UNWIND_UNSAFE_FRAME` / `DH_UNWIND_SKIPPED` 停止原因；`dh_thunk.m` 将 `s->enabled`/`max_hits`/`sample_every` 检查提前至 `dh_unwind_capture` 之前，并为 inline/import/method Hook 与 `trace_live_arm` 接入 `capture_callstack:false` 开关。
- **P0-2 全仓清零 `objc_copyClassList()`**：彻底移除 `dh_thunk.m`、`dh_capability_objc.m`（2 处）与 `dh_objc_ext.m`（2 处）的全部 `objc_copyClassList()` 调用（规避 `realizeAllClasses` 触发 Swift 泛型类元数据崩溃），分别替换为 `vm_read_overwrite` O(1) `metaclass->isa` 校验及 `_dyld_image_count()` + `objc_copyClassNamesForImage()`（跳过 `_TtGC`/`_TtG` 泛型桩）。
- **P0-3 CLI/MCP Windows UTF-8 编码、大 JSON 排版、导出纠偏与 `pull-image`**：`cli.py` 与 `gateway.py` 将 `stdin`/`stdout`/`stderr` 重配为 UTF-8，`_run_export` 统一经 `_print_json` 输出；`device_mcp.py` 细化参数校验报错定位并对 >4096B 的大响应自动多行缩进；`archive_export.py` / `application.py` / `device_mcp.py` 增补 `seqField`（`archive`/`agent`）及 0 命中时命中 `agentSeq` 的 `hint`；新增 `idh pull-image` 与 `ApplicationService.pull_image()` 流式拉取已加载 Mach-O `__TEXT` 镜像段。
- **P0-4 归档事件载荷扩容与 SQLite 原生 `agentSeq` 过滤**：`dh_session_agent.m` 将归档事件 `inputHex`/`outputHex` 上限由 256B 提至 4096B；`daemon/idh_session_store.m` 与 `idh_device_api.m` 为 `read_app_events` 新增 `seq_field="agent"` 原生过滤。
- **P0-5 QBDI Live / Replay 跟踪增强**：`qbdi_live.m` / `qbdi_trace.m` 将 `max_insns` 提至 65536、`max_ms` 提至 30000，新增 `skip_insns`（0..1000000）、`start_pc`、`pc_ranges`（最多 16 区间）、`record_simd`（>16384 自动关闭防 OOM）、`trace_live_read` 单页上限 1024、`trace_function` 的 `sret_size`（`x8` 间接返回缓冲）与 `record_regs`（`x0_x15`/`sp`）。
- **P1 / P2 易用性、Daemon 防假绿与防护收口**：`daemon/idh_device_apps.m` 的 `relaunch_app` 改按精确可执行路径检测并做 250ms 存活确认防假绿、回传 `launchedPids`；`daemon/idh_session_service.m` 兼容 `bundle_id`/`bundleId`、`process_generation`/`processGeneration` 等大小写别名；`dh_objc_ext.m` 将 `objc_call` 参数上限从 6 提至 24，句柄池返回 `handle_expires_at_ms`、支持 `extend_handle` 续期并区分过期/旧代际/未找到错误；`dh_capability_events.m` 使 `wait_events` 支持上下文过滤、`category` 接受 `0..8` 整型、`get_event` 缺失提示查归档；`dh_session_agent.m` 兼容 `traceId`→`trace_id`、整型 `category` 与自动剥离不支持内层 `process_generation` 的冗余字段；`dh_thunk.m` 新增热 libc 符号保护（`allow_hot_libc` 覆写）、`hook_import` 单镜像重绑定（`image`→`rebind_symbols_image`）、`decrypt_helper.dylib` 自调用 LR 过滤、全量热更新 `dh_thunk_hot_update`、`hook_method` `label` 及槽位冲突 `update_slot` 引导；`dh_capability_symbols.m` 为 `list_imports` 补齐 `image` 过滤与 `offset`/`next_offset` 分页。
- **验证状态**：本机 Windows 全量 CLI `pytest`（`208 passed`）及源码/边界契约测试（`session_fixes_20261222_test.py` 21/21、`batch1` 9/9、`batch2` 5/5、`capability_domains_test.py` 43/43、`analysis_and_events_fixes_20261220_test.py` 13/13、`device_rest_boundary_test.py` 12/12）全绿；macOS iOS SDK 双架构 `.deb` 构建与宿主控制流验证由 GitHub Actions CI（`build.yml` + `native-control.yml` + `cli-release.yml`）执行。

# 2026-12-21 v2.0.6 & idh-cli 2.0.4 稳定性、安全预检与可观测性收口（#1–#9 两批提交）

- **第一批（commit `b6de191`）**：
  - **#1 导入桩 `hook_inline` 硬拒绝**：安装前检测 `__stubs`/`__auth_stubs`/`__objc_stubs` 并在占 slot 前拒绝，回显解析出的 `stub_target` 与 `symbol` 引导改用 `hook_import`；同时在 `hook_inline` 安装回执中提示软卸载不还原 16B patch（需重启 App 彻底清空）。
  - **#2 Agent 层自动补齐 `process_generation`**：`dh_session_agent.m` 对已由外层 `call[@"processGeneration"]` 校验通过的转发请求自动补齐必填内层 `process_generation`；`dh_capability_dispatch.m` 对只读操作误传 `$.process_generation` 明确提示改用 `processGeneration`；文档注明 `idh_list_capabilities`（CLI/MCP）与设备端 `/api/device` `capabilities.list` 的边界。
  - **#3 `capture_memory` 截断回显与热调**：上限提升至 64KB（默认仍为 256B）；事件 `eventContext` 与 `detail` 显式回显 `captureLogicalLength`/`captureCapturedLength`/`captureTruncated`；`hook_inline` 支持传 `update_slot` 热调已有 slot 的 `capture_max_bytes`。
  - **#5 mid-function 16B 预检**：`analysis_check_mid_function_patch` 在函数体内安装 inline hook 前反汇编被覆写的 16 字节，遇 PC-relative/分支指令（`cbz`/`cbnz`/`tbz`/`tbnz`/`b`/`b.cond`/`bl`/`adr`/`adrp`/`ldr literal` 等）或函数内存在跳入 `[addr+4, addr+16)` 的分支时直接拒绝并点名冲突指令。
  - **#9 `fast_read` 独立读通道与并发门限**：daemon（`_domainRequests` 4→8）与 Agent 拆出 `fast_read`（并发 4）、`wait`（并发 1）、`ordinary`（并发 1）三通道，避免重调用期间阻塞 `query_events`/`get_event`/`get_stats` 等只读操作，并在 `busy` 响应回带 `lane`/`queue_depth`/`retry_after_ms`。
- **第二批（commit `2f0130e`）**：
  - **#6 `capture_multi` 放开 `x0`–`x28` 与细粒度报错**：入口允许 `x0`–`x28`（禁止 `x29`/`x30` FP/LR），按寄存器越界、长度超限、窗口数超限、语法错误拆出清晰原因。
  - **#7 ASLR 漂移硬拒绝**：`hook_inline` 增补 `expected_symbol`/`expected_vmaddr`/`image_uuid` 校验并在回执返回当前 `image_uuid`；裸 `addr` 校验不匹配时在占 slot 前硬拒绝。
  - **#8 Windows JSON 管道默认 ASCII 编码**：`idh` 在 Windows 非 TTY 管道输出自动启用 `ensure_ascii=True`，并保留 `--ensure-ascii` 显式开关。
  - **#4 文档与预览补全**：`dh_event.m` 为 `payload.memory[]` 等 `hex` 对象附带有界 `asciiPreview`/`utf8Preview`；Schema 与技能文档补齐 `payload.returnValue` 示例与 dyld shared cache 需 `allow_external_image:true` 说明。
- **验证边界**：Mac Xcode iOS SDK 双架构（Rootless + RootHide）构建、`capability_validation_test.py`（1002 例）、`capability_domains_test.py`（43/43）、`batch1_fixes_20261221_test.py`（9/9）、`batch2_fixes_20261221_test.py`（5/5）、`device_service_test.py`、`offline_app_recovery_test.py` 与 CLI 全量 `pytest`（203/203）全绿；真机回归待用户侧实装验证。

# 2026-12-20 二进制分析/内存读取/事件查询体验与准确性收口（P1-6/7、P2-8/9/11/12、P3-14）

- **P1-6（`disassemble_function` 导入桩与非代码段防护）**：`dh_macho_sections.h` 新增全段/节定位与 stub/code 判别；`analysis.m` 新增 `analysis_disassemble_stub` 并在启发式回退中同时识别 `ret`/`retaa`/`retab` 与开头 8 条内的 `br`/`braa` 桩跳转；`dh_capability_analysis.m` 对 `__stubs`/`__auth_stubs`/`__objc_stubs` 仅返回单桩指令（通常 3 条）并附带解析到的 `stub_target`/`symbol`，对数据段直接拒绝并提示改用 `read_memory`。
- **P1-7（`symbolicate` 数据段去伪符号）**：`analysis_address_info` 覆盖所有已映射 Mach-O 段，输出 `kind`（`code`/`stub`/`data`/`unknown`）、`segment`、`section`；数据段仅接受精确 `offset==0` 符号，不再返回大偏移 `dladdr_nearest` 伪符号。
- **P2-8 / P2-9 / P2-11 / P2-12**：`list_loaded_images` 增补 `scope`/`path` 过滤及 `has_more`/`next_offset`；`read_memory` 单次上限提至 256KB 并支持 `encoding="base64"` 与可选 `include_hexdump`；`read_file` 增补 `offset` 与 `base64`/`hex` 分片；`correlate_request` 增补 `summary`、`limit`（默认 100）、`only_matched`、`dedupe`、`group_by`、`fields`；`query_events` 增补 `fields` 投影与 `detail_max_bytes` 截断；`read_app_events`/`get_stats` schema 补齐分类映射与 `byCategory` 口径说明。
- **验证状态**：本机 Windows 已通过 `tests/capability_domains_test.py`（43/43）与 `tests/analysis_and_events_fixes_20261220_test.py`（13/13）源码与边界检查；Mac 原生编译/夹具（`capability_validation_test.py`、`make deb`）及真机复测待在 Mac/设备侧执行，不以主机源码检查冒充原生编译或真机验收。

# 2026-12-19 describe_args 不再在命中线程枚举全类表

- `hook_method` 的 `describe_args` / `capture_return` 在命中线程调用 `dh_describe_arg`，后者经 `dh_is_runtime_class` → `objc_copyClassList` 校验 isa。`objc_copyClassList` 会 realize 所有类，在 Swift 应用中可能触发单例元数据初始化，在任意后台线程崩溃或死锁（Instagram 459.1 已复现，见 issue [#23](https://github.com/decrypthub/IOSDecryptHub/issues/23)）。
- 修复：方法钩子的参数/返回值已由 ObjC 类型编码（`@`/`#`）证明是对象，走 trusted 路径，跳过全类表校验；非 trusted 路径的可读性/isa 校验保持不变。inline/import 的 opaque 参数行为未改。
- 验证：`make test-hook-runtime` 通过（packed-stack、describe、并发、输出捕获、ABI 拒绝、journal 恢复）；未重新构建整包、未真机复测。

# 2026-12-17 设备记录通道默认开启

- 会话模式（Manager「连接 → 高级 → 设备记录通道」）改为默认开启：`IDHSessionModeEnabled()` 仅在存在 root 拥有、非组/其他可写的 `/private/var/db/idhjd-v1/disabled` 普通标记文件时返回关闭；`set_mode` 开启删除该标记，关闭原子写入该标记并清空在线 Agent 集合。注入范围仍默认空、按 App 显式授权，安装后不再需要先手动打开通道才能注入。
- 验证：Mac 原生夹具 `tests/session_mode_default_test.py`、`tests/device_service_test.py`、`tests/offline_app_recovery_test.py`、`tests/dump_source_fence_test.py`、`tests/http_listener_boundary_test.py`、`tests/verify_architecture.sh`、`make test-session-contract` 通过；未构建完整整包、未进行真机复测。

# 2026-12-16 v2.0.2 安装/卸载/更新生命周期二次加固

- **安装与升级加固（`postinst`）**：按服务名 `bootout` 双 daemon 并对 `launchctl bootstrap` 增加异步退出的 1 秒重试，防止升级瞬间偶发 `EIO`；仅重启 Manager 自身进程（绝不触碰用户目标 App），避免升级后继续复用旧 Manager 内存映射；构建时正确透传 `IDH_SOURCE_COMMIT` 写入 `DEBIAN/control` 与 `source-commit.txt`。
- **卸载彻底清净（`prerm` / `postrm`）**：在 `prerm`（`dpkg` 删除 `.app` 前）执行 `uicache -u` + 停双 daemon + 结束 Manager 自身，配合 `postrm` 双保险彻底杜绝幽灵图标；`remove` 同步清理 `iosdecrypthub-sessions.log`、锁文件与缓存并保留 `/private/var/db/idhjd-v1` 及用户 scope；`purge` 连同 `updater.state.plist`（`/var/mobile` 与 jbroot）在内全部清零。`tests/package_lifecycle_test.py` 扩展为 `install` / `upgrade` / `remove` / `purge` 4 场景全覆盖（含 `bootstrap` 首次 EIO 重试桩测试）。

# 2026-12-16 v2.0.1 卸载清理、更新红点与一键加源优化

- **干净卸载与生命周期收口（`build_deb.sh`）**：新增 `DEBIAN/prerm`（删文件前按服务名 `bootout` 停用 `com.iosdecrypthub.updated` 与 `com.iosdecrypthub.sessions` 并清理 `/private/var/run/idhjd-v1.sock`）；`DEBIAN/postrm` 在 `remove`/`purge` 时补齐 `uicache -u`（失败回退 `uicache -a`）即时移除桌面图标并清理缓存 `/var/mobile/Library/Caches/com.iosdecrypthub` 与 `/var/log/iosdecrypthub-updated.log`；`remove`/`upgrade` 继续保留 `/private/var/db/idhjd-v1` 与用户 scope，`purge` 彻底清净。新增 `tests/package_lifecycle_test.py` 覆盖 `upgrade`/`remove`/`purge` 三场景。
- **Manager 更新感知与一键加源**：`DHRootViewController` 设置图标增加新版本红点提示（监听 `DH_NOTIFY_STATE`）；`DHConfigStore` / `DHSettingsViewController` 新增一键唤起 Sileo（`sileo://source/...`）或 Zebra（`zbra://sources/add/...`）添加官方越狱源入口（无包管理器时自动复制源地址）。
- **验证边界说明**：已通过 Mac Xcode iOS SDK 双架构（Rootless `arm64` + RootHide `arm64/arm64e`）完整 `make deb` 编译、签名、Mach-O/控制脚本/架构门禁及 macOS 原生回归测试；本轮测试手机离线未接入，真机实装卸载回执待设备在线后补验，不将主机/SDK 编译冒充为真机复测。

# 2026-12-16 v2.0.0 正式发布收尾

- 基于已双机验收的 2.0.0 冻结运行基线（Rootless `bd96b811...4a4a10e6`、RootHide `2517cb42...15e049`；本轮未修改任何原生运行时代码与已验收二进制字节），发布 `IOSDecryptHub v2.0.0` GitHub Release（保留 `releases/latest` 指向 `v1.27.5` 以兼容旧单引擎更新器）并同步签名 APT 源（`https://ios.decrypthub.com`）与官网。
- 配套电脑端 `idh-cli` 升至 `2.0.0`（移除桌面 Web 面板、面向 AI Agent 的标准 MCP + CLI，松绑同协议 `2.x.y` 跨端小版本匹配）并同步发布至 PyPI 与 GitHub Component Release；两仓 `contracts/idh-device-v1.json` 保持逐字节一致。
- 历史双机验收范围与限制继续以 2026-11-30 / 2026-11-28 记录为准，不将本次文档/合同元数据收尾表述为新的真机复测。

# 2026-11-28 phase30 补验与限定交付

## 2026-11-30：监听架构门定向修正（隔离分支，不发布）

- 冻结 main 21f676ff 的旧门禁实跑 PASS=44 FAIL=1、exit 1；失败是要求 Agent 复用 daemon LAN 标记，不是手机 LAN 功能实测失败。
- 不改运行网络实现：Agent 永久回环；daemon 显式 LAN ON/OFF 和电脑 CLI 直调保留。修正旧断言，增加实际绑定点/开关路径的源码门禁与九种临时隔离反例，完整包 workflow 接入既有 macOS 真实 listener 生命周期夹具。
- 三态/独立反例及 exact CI 结论见本任务外部证据；源码门禁不冒充完整包或真机验收，Windows 原生夹具缺 Foundation 为 SKIP。责任/复现入口见 [监听合同与门禁](LISTENER_BOUNDARY.md)。

## 2026-11-30：匹配候选源码归并主线（不发布）

- 按用户明确授权，将冻结 native `d9dcabd1` 与 CLI `421f058d` 的同批源码以及本地任务分支历史归并 main；不恢复已经撤出的容器 transport 试验或旧手机 MCP/CLI 双栈。
- 运行源码保持已验收候选字节；本轮只附加源码导航、文档优先入口和集成记录。既有整包/双机/LAN/Windows/Mac 证据继续绑定冻结提交，不声称本轮重新实测。
- 合并不触碰手机、数据、当前安装、公开 Release/APT/PyPI。完整分支与冲突决议见 [集成说明](CONVERGENCE_2026-11-30.md)。

生产源冻结9753f192；CLI8c99f6f。两机build03完整包及相同受控输入已实测：V23、当前进程28B导出/真实源下载、memory-only清空与重启恢复、各9原生场景；独立盲验发现诊断导出退出，返修后两机取消/保存/最大字号取消已观察。原始失败不改写，源码/SDK/物理与SKIP严格分开。

详见[本轮验证与限制](PHASE30_VERIFICATION_2026-11-28.md)。RootHide整文件/CodeDirectory有精确平台转换限制，包回滚20/21而非21/21，不宣称所有签名摘要有效或所有Hook零失败。真实USB、真实WebKit页面和当前PC预览/缩放不冒充通过。本轮不发布main/Release/APT/PyPI，不操作ADH。

以下是之前阶段的历史记录；不能覆盖上述候选来源与限定结果。

# 2026-11-28 能力解耦候选2.0.0 / CLI1.0.0 收尾

当前产品代码native aae26f28、CLI77593664已集成在feat/idh-ux-overnight-20261127独立工作树；不是主仓main/公开版本。两台授权iPhone均装同批2.0.0整包，合同3/IPC3/device API1/settings schema2匹配；main和正式发布未动。

能力核心、设备领域服务、Manager本机客户端、CLI应用编排/MCP已经拆开。93个目录项（原90项全部保留）；Manager专业分析入口退役，设备能力/历史不删除。ADH当前实际网页为只读UI参考。Python326项、UI149项；双机各38有效只读、各9种原生自测；新Dump任务/三入口摘要原字段导出、断连草稿和后台OS存活/Agent离线恢复有实际证据。

RootHide本地落盘根因为mobile优先Documents不可写，已用真实I/O选择持久Application Support；无chmod/改越狱环境，旧历史保留。实际双机整包回滚与再应用保留配置/revision/许可/固定记录，安装来源8组件UUID/节匹配。独立首次失败报告不改写，修复后不同Agent限定复验未发现P0/P1。

限制和验收粒度见[架构与验收结果](ARCHITECTURE_DECOUPLING_2026-11-28.md)：没有声称全部80个进程操作逐个上真机、所有App/USB硬件/受保护IPA均通过；MD5等叶子是方法组，不是每条原生函数的独立开关。源码恢复四角色与具体PASS/FAIL/SKIP留在本机phase29账本，不能用历史阶段结果冒充现状。

以下2026-11-27内容为历史过程，不是当前产品入口或部署状态。

## 2026-11-27 收尾候选1.29.3 / PC0.9.3（尚未整体验收）

## 2026-11-27 最终边界与本地分类收敛（候选，待最终实机对照）

- 进程内Web在读取配置前拒绝文件导入，不再显示null/maxDocumentBytes；PC有明确“取消导入，保留草稿”。加载后的原有四板块行为保留。
- 本地加解密/其它组与PC一致为0/1/2/3/8，PBKDF2原始category8不变。读取、暂停、清除共用同一谓词，文件/系统/网络/Keychain不受误清；页面明确“其它/派生”。不改噪声分桶与daemon20000保留策略。
- 隔离测试执行真实生产方法，复现旧本地HTTP错误类别被当0、MCP错误category类型被当all及数字paused被接受，现错误先返回、不改变缓冲/暂停。没有在手机日志上执行错误清除测试。队列调度和清除标记落盘是测试接缝，不宣称其并发/磁盘已经覆盖。
- 新增make test-local-log-controls，11项实际方法检查通过；首次无上下文报告与复验均保留，剩余整包回滚、RootHide本地落盘归因与全功能覆盖继续。


## 2026-11-27 独立体验返修（候选，待匹配整包复验）

- 已冻结无上下文独立报告。修正 PC 输入大小框被步进按钮挤至 0 宽；保留可键盘输入的稳定值区域和可访问名称。
- PC 历史方向统一“更早/较新/最新”；PC 与 Manager 都显示原始页 seq 范围，整页探测折叠也保留位置。
- PC 导入先展示当前草稿→导入后差异和被覆盖的未保存修改数；取消不替换草稿。Manager/Web 也在替换所选草稿前显示覆盖范围并确认，不自动保存。
- Web 明确显示当前进程本地缓存条数，不拿全局累计数当本页分母；诊断错误不泛称所有功能“失效”。未隐藏实际落盘失败，未改保留上限或日志路径。
- 双机前一已部署60c8613各9项原生诊断已执行并恢复配置；本批只改UI/草稿呈现，不把旧整包证明冒充新包已部署。PC97测试/类型/构建通过，真实宽度/输入与整包验证继续。


## 2026-11-27 进程内 Web 设置统一（候选，待整包实机验收）

- 旧 Web 客户端直接使用 `/api/app-settings` 的 schema2、权威目录、revision 与完整 processGenerations；删除旧 capture/config/noise-patterns/spoof/settings-import-export 调用，不保留兼容路由。
- 17 组二级采集树逐方法显示进程绑定回执；四板块表单/JSON 共用草稿、明确保存、冲突/断连保留草稿。完整文档选择性导入覆盖 capture/noise/spoof/logging，导出不丢 logging。
- 只读 `/api/app-settings/profile` 复用同一个原生设备草稿生成函数，不自动启用、不自动保存。区分浏览器显示、进程本地缓存和 daemon 历史；未改变 20000 条保留策略。
- `make test-web-app-settings` 是生产内嵌 JS 模型测试。隔离浏览器已验证二级草稿、非法 JSON、四板块文件导入/下载和 390px；这不是双机部署/功能验收证明。


- 最终独立产品体验（不读源码/旧报告）实际确认了卸载App的210条历史、网络筛选/详情/导出和新MD5闭环，同时提出探测噪声与列语义两项P2、历史提示/手机入口/Dump范围三项P3。按冻结报告修正：只按地址/路径对工具相关探测做可撤销显示折叠，不认定调用者来源、不改变原记录/导出；网络区分入口/操作并明确对端未知；历史入口持续标明且不提供主动任务；手机App行统一进入记录，安装应用仍有明确Hook设置入口；Dump说明仅App bundle内已加载64位镜像。
- Manager刷新不替换暂停按钮，未变化快照不重绘列表，避免读记录/点按被轮询打断。维护tick的模式文件检查也处于内部TLS抑制范围，显式目标执行仍由独立工具作用域放行。这些修正已通过针对性源码执行夹具/组件验证，新的完整包、双机复测、另一名无上下文Agent复验和最终整包回滚尚待完成。

- 电脑应用目录从同一设备的apps/recorded即时派生，不另建持久索引；已卸载但仍有记录的应用可选、可深链，不出现无效注入/重启按钮。安装清单读取失败保留旧快照；重装后恢复真实应用信息。
- Manager补齐仅历史入口，原记录页移除失效的会话start/end/read_session_events，统一按App读取100条有界记录，支持更早/较新/最新、仅暂停页面刷新、查看并复制原始事件JSON。导航成功才提交页码；失败保留原页/游标，滚动时暂停自动刷新以免跳动。
- 已执行真实Manager目录/load方法的Foundation夹具：原版6项事实均false，当前6项均true，覆盖无Agent历史、只读请求、分页、读失败和错误身份/序号。此夹具不是整包真机UI验收。
- 收敛明确失效的进程本地配置读写镜像；保留仍有实际用途的日志/结构化journal诊断缓存及文件限额，未删除真实功能或设备历史。越狱进程悬浮窗明确标注当前进程、本地缓存、暂停采集/清本地和进程诊断地址，不再把本地清空或8089诊断口混同设备历史/设置；TrollStore分支行为不变。
- 先前6a候选的控制跟踪、Operation、Flow等双机各9项原生自检已确认通过，配置/revision与固定记录保留；本次最终收尾候选的完整构建、双机UI、不同独立Agent最终体验和整包真机回滚仍待执行，未经授权不发布。

## 2026-11-27 匹配候选1.29.2 / PC0.9.2（历史切片，尚未整体验收）

- dlsym 真实解析成功后才考虑重定向；延迟原入口用实际返回指针初始化，保留PAC签名；不同提供者、wrapper递归与libcrypto/libssl调用者不错误转发。旧版缺陷与当前修复的同输入C探针已复现；不以此代替真机验收。
- 原生Manager和电脑端的随机设备配置只生成六个草稿字段，不自动开关/保存，统一由共享纯生成器提供。
- WebKit主动脚本明确为当前进程任务，默认关闭、进程退出清除。移除本地文件/环境变量恢复；完整四字段强类型、有界规则、写操作绑定process_generation。电脑网络页提供显式读取、应用、停止及错误态。
- WebKit已有页面的回传现在也经过当前任务开关及当前域名规则；生成脚本不再固化旧规则，控制台等事件补齐文档URL。真实生产桥/状态/生成JS回归已复现旧版停止后仍接收及旧allowlist阻塞，并在修复后通过；尚不能替代修复包真机验收。
- MCP传输的内部抑制不再泄漏到显式目标执行：在真正执行工具的线程上区分目标调用/诊断与只读/设置操作，结束或异常后恢复原TLS。真实直接/重队列分发、嵌套/异常及200并发作用域回归已通过；修复包双机高级诊断仍需重跑确认。
- 新增无插件自动加载的独立WebKit测试宿主，可在同一手机上用注入范围OFF/ON对照页面加载和已有页面Pulse；不把原CryptoTest主动加载插件的行为当成无Agent基线。
- 电脑端补离开设置后的未应用草稿提醒、桌面功能列表独立滚动和Hexdump内层横向滚动；原入口全部未就绪与部分进程未就绪分别表述。
- 全量实际功能矩阵、两机匹配安装、最终完整包回滚、独立最终体验和最后的旧逻辑收尾仍未完成。未经授权不发布。

# IOSDecryptHub 越狱版当前进度

## 2026-11-27：1.29.1原入口回执与真实在线状态（开发候选）

- 修复摘要回执的C比较值被装箱为NSNumber整型、随后被严格bool校验丢弃的问题；保留严格消费者，不接纳旧数值形态。新增同一真实producer/schema消费者回归。
- 从实际C重绑表和ObjC安装点登记静态原入口槽，覆盖17组的声明方法及生命周期依赖，不另造“已安装”清单。共享符号的多个原入口槽须全部就绪；稍后加载/解析会反映新状态。记录有256槽上限和溢出诊断，不输出地址。
- 原入口回执不是所有映像导入槽覆盖、当前IMP所有权或命中证明，手机和电脑均明确标注。默认关闭的设备伪装仍不交换IMP，未取得入口可以如实显示未就绪。
- Manager将心跳缺失显示为“引擎未在线”，不再在同一仍存活的后台进程上推断“未注入”；首页只计在线引擎。
- 已验证：Mac真实回执registry/schema/runtime snapshot、旧producer相同输入断言失败→新producer通过、原摘要/HMAC/对称/完整模型/启动/IPC回归。整包、匹配电脑0.9.1和两机的当前执行结果以任务验收记录为准；不把这些主机fixture当全调用路径覆盖。

## 2026-11-27：1.29.0整包合同与启动设置（开发候选，未真机验收）

- 越狱整包最低系统统一为iOS15（实际QBDI/Swift依赖所需），Manager版本/全部组件构建参数一致。24个实际Mach-O切片已核对为iOS平台；不是将Mac二进制装进手机。独立TrollStore不在本次变更范围。
- idhjd健康与MCP初始化给出同一合同：产品1.29.0、settings schema2、IPC2、最低iOS15；电脑0.9.0严格核对，不转旧协议。每次电脑API请求再次核对所选设备，防止注册地址重用后向不匹配daemon读写；Agent注册亦校验构建版本。
- 构造期先关闭采集，再以20ms传输预算读取认证daemon的完整设置；没有成功就保持关闭并异步重试，不在构造期执行排队工具。预算是传输上限，不宣称整个构造函数20ms。切换ready使跨边界的流观察失效，保留用户子项选择。
- 设备伪装可在运行后开启，并对稍后加载的AdSupport安全重试；默认关闭不换设备IMP。重复安装不递归，不覆盖外部已经接管的IMP。关闭恢复原值，不能当作物理卸载方法替换。
- 已验证：143项Python、82项前端、TypeScript/Vite；Mac真实IPC截止时间（静默/持续碎片）、真实ObjC方法替换（默认关闭、晚开、100次重试、晚加载、关闭/外部IMP）、完整模型/操作叶子/原加密输出回归、Rootless/RootHide整包构建。仍待：匹配双机/电脑部署、真实设置使用和全功能验收、全方法回执、独立候选盲测与再复核；不是最终交付。

## 2026-11-27：统一schema2逐App设置（开发中，未成套部署）

- 一份完整文档包含capture/noise/spoof/logging，idhjd唯一持久化；不再读取旧进程偏好文件、采用进程配置或保留旧capture-settings/分散偏好工具适配。保存同时校验revision及已观察的完整进程代际集合，不自动重启。
- 共享目录声明17组、8摘要算法与40操作叶子。源头门控已接非对称/Keychain/文件与read-pread/环境/网络/EVP等；物理绑定全量回执、异步边界和逐族真机验证尚未完成，不能以目录数量代替真实覆盖。
- Manager与PC已接完整模型、嵌套父子开关、原生/网页表单、完整当前版本导出和按板块导入草稿。导入旧版明确拒绝，未保存与冲突草稿不自动覆盖。
- Mac schema/CAS/代际/存储/导入、摘要及CommonCrypto包装器门禁通过；Manager/daemon和本轮触及源文件的iOS语法检查通过。PC132 Python、82前端用例及类型/构建通过。新设置UI本身仍需渲染与真实交互验收；尚未安装到两台手机，未视为整体验收。
- 待完成：全组件整包链接、方法安装回执、旧进程面板归并与随机设备配置操作迁入新模型、WebKit主动探针偏好归并、协议manifest匹配部署、双机完整使用矩阵、新无上下文体验/独立复验，最后清理后重建回归。


## 2026-11-27：protocol2 有界诊断控制传输（源码验证，未成套部署）

- 用户已裁定无遗留客户端，Agent/Manager/idhjd 的 IPC 采用唯一 protocol2 帧，旧帧直接拒绝，不保留旧版解码器。
- 事件64KiB、工具参数32KiB不放大；诊断/控制帧单独封顶4MiB，结果预留封套空间，头部 magic/类别/长度在正文分配前检查，类别必须与正文动作相符。
- `make test-session-contract` 在 Mac 实跑：规范 MCP 结果、真实 bool/错误代码；最坏转义的五板块诊断环3120102字节 socketpair 原样往返；超限事件/控制、未知类别、旧帧、伪装类别、截断、无效 JSON 均拒绝。原捕获策略/包装器/设置回归另跑通过；其中旧版本保持用例是现有历史测试，不代表下一步统一模型要保留兼容。
- 同一源码探针，改前大诊断受32KiB结果/64KiB帧限制失败，改后完整往返。尚未发布/安装，本条不替代两台手机真实大诊断、整包/电脑匹配部署、schema2设置和完整使用验收。


## 2026-11-27 加密观察叶子与流式代际（开发切片，尚未整包/真机验收）

- 已实现：保留原17组和摘要8叶子，新增 C 层 HMAC/对称加密各一次性、流式共4个稳定 operation 叶子；旧组写入保留新子项，父级关开保留选择，变更只作废受影响的流。兼容镜像按名保存 operation，旧文件缺项保持原默认。
- 实际 wrapper：关/开跨界流不再伪报完整输入；原地加密先保存输入；成功 Reset 仅从已知元数据开启新周期，未观察到 Create 不补造密钥。私有状态按上下文数256、单观察4MiB（键/IV/输入/输出合计）、同族16MiB约束；预算超限抑制整条不完整观察，原计算仍执行。一次性与流式共用同族预算；异常计数不在命中线程写盘。
- 已验证（macOS真实CommonCrypto调用+实际typed wrapper）：原字节与返回值、独立叶子/父子恢复、空/重新Init、中途切换/初始化关闭、无关策略并发写入10000次、原地缓冲、Reset/Release、失败返回、预算/上下文上限、观察异常与TLS重入。既有摘要、daemon策略/CAS和旧接口桥测试仍通过。基线同输入HMAC/对称跨关闭区间各记录1条，修改后均0条，原输出相同。
- 未完成：新operation尚未贯穿schema/能力协商、daemon回执、PC和Manager；不能把这次C/wrapper切片叫完整两级设置。未据此替换两机当前整包；未验证物理重绑覆盖，原指针就绪与真实安装分开记录。最终两机/全功能/独立候选盲测及清理仍待做。

## 2026-11-27：逐 App 采集配置与 Manager 设置候选（未真机验收）

- idhjd 按 App 原子保存策略及 revision，电脑 REST/MCP 和 Manager IPC 复用同一存储；Agent heartbeat 报告真实策略及应用 revision，持久化成功和在线进程已应用分别判断。目录静态声明、原函数指针就绪和真实命中不混用。
- Manager 应用行菜单增加「Hook 设置」，支持父组、摘要二级叶子、绑定方法、草稿保存/放弃、冲突后显式合并和进程回执；不经任意 shell 或直接 root 文件写入。其它 Hook 族细分及全部原设置接入仍待完成。
- 原进程 Web/MCP 的粗粒度采集写入改走 daemon CAS，再应用到当前进程；同 App 策略由 daemon 下发，失败或冲突不回退到本地偷偷写入。Unix Agent 写入仅允许已注册 peer 的实际 App/PID/进程代，不能用请求里的 bundleId 选择其它目标。
- `make test-capture-policy test-capture-settings test-capture-legacy` 的四项原生夹具通过；真实 CommonCrypto 原结果与流式边界测试通过。新的 legacy 夹具验证 CAS、子项保留及冲突/身份/存储失败时无本地副作用，不证明设备上的 peer 识别或 UI 点击已验收。
- 本候选从完整源码快照构建 Rootless arm64 与 RootHide arm64/arm64e 完整 deb 成功，保留真实 Dobby/QBDI 后端。链接存在已有的 QBDI iOS 15.0 与目标 14.0 警告，不能将构建通过外推为低版本系统支持。
- 尚未安装本轮候选到两台手机；Manager 点击、双机真实采集回执、全功能矩阵、候选独立盲测/复验和最后收尾均未完成，不签产品验收。下面摘要底层条目为此前阶段快照。

## 2026-11-27：摘要二级采集门控与流式策略代际（进行中）

- 保留原有 17 项捕获枚举和 v2 配置格式，新增按名保存的 8 个摘要算法叶子；父组关闭保留子选择，重新启用不重置。
- 摘要 wrapper 在一次性输入复制前检查叶子门控；流式上下文绑定算法与策略代际，未观察 Init 或中途关闭/重开不伪报完整输入，原 CommonCrypto 调用与返回字节保持。
- Mac 自有 C 策略夹具验证了独立门控、父级恢复、持久化和旧配置；真实 CommonCrypto wrapper 夹具验证原摘要字节、独立算法以及流式中途切换边界。可用 `make test-capture-policy` 重跑；该测试不证明 fishhook 物理安装。
- 当前仅完成底层切片：daemon 逐 App 权威配置、电脑/Manager 控制面与真机回执仍待接入；尚未将本轮代码安装到两台手机，不视为产品验收完成。

## 2026-11-26：进程内工具端口默认只绑回环（1.28.52 之后，未发布）

- 注入进程自带的 HTTP 服务（越狱包 `8089..8108`）原本 bind `0.0.0.0`，还带通配 ACAO，没有任何鉴权，等于把文件、符号、Dump 和事件接口开给同网段任何人。改动前实测：Windows 直连 `http://192.168.1.11:8089/` 返回 200 和完整面板 HTML。
- 现在越狱变体（`DH_DEVICE_SESSIONS`）跟随 `idhjd` 的口径：默认只绑 `127.0.0.1`，`idhjd` 的 `listen-remote` 标记（`src/session/idh_session_ipc.m` 的 `IDHSessionRemotePath`，不再另写字面量）存在才放开局域网。巨魔版没有守护进程、端口就是产品入口，保持监听局域网不变。
- 同时删掉通配 ACAO 与 `Allow-Headers: *` 预检：面板由本服务同源吐出，不需要跨源授权；留着它等于给设备上任何网页/WebView 一条跨源读 key/iv/明文的通道。响应里不再有任何 `Access-Control-Allow-*`，同机网页跨源 GET/预检会被浏览器拦掉（本项按代码与同源关系判定，没有做浏览器侧真机复验）。
- `/api/stats` 和 MCP `get_stats` 增加 `port` / `listen`（`loopback` | `any`）；`port` 才是「服务有没有起来」的判据，`listen` 只表示绑定策略。
- 运营口径变化：升级后 PC 浏览器直连手机 IP 看不到进程内日志面板了。要继续看，三条路：设备本机浏览器开 `127.0.0.1:8089`、`ssh -L 8089:127.0.0.1:8089` 转发、或建 `listen-remote` 标记（等同显式接受同网段直连）。`idhjd` 的 tools 代理只覆盖文件/符号/Dump，不代理面板与日志接口。
- 双机真机验收（本次研发包，arm64 / arm64e）：两台默认都报 `listen=loopback`，Windows 与 Mac 连 8089 均不可达；`idhjd` 的 `/api/apps/<bundle>/tools/files` 代理照常拿到真实目录。分别建标记后两台恢复 `listen=any`、局域网返回 200，删除标记并重启后回到 loopback。
- RootHide 实测口径：根 shell 在真实 `/private/var/db/idhjd-v1` 建标记**不生效**；建在 `idhjd` 自己的 state 目录 `<jbroot>/rootfs/private/var/db/idhjd-v1/listen-remote` 才生效。两台验收用的是无沙箱测试宿主，真实 App Store 目标（沙箱内）能否 stat 该路径**未验证**，留作后续在快手等真实目标上复验。
- 门禁：`tests/verify_architecture.sh` 增加「复用 idhjd 标记常量」「进程内不再写死状态目录」「默认只绑回环」「巨魔变体保持局域网」「不下发通配 CORS」「统计接口报告监听范围」六条，并把它接入 CI（`build.yml` 新增 Verify architecture invariants 步骤）；同一轮修掉两条因为源码是 CRLF 而恒红的 `$` 锚定断言（`DH_HTTP_PORT_FIRST` / `IDH_SESSION_PORT`）。
- 只改进程内端口；`idhjd` 的 8088 原本就只绑回环，未改动。

## 2026-11-25：设备 / App 架构合入主线，进程工具双端真机验收通过

- 设备会话基座和按 App 产品功能已合入 main：`idhjd` 提供设备健康、已安装应用、真实图标、注入范围、App 重启、事件归档与分页；电脑 `idh` 面板改为按设备/App 组织，支持 USB、事件增量轮询、历史翻页和按 App 清理。
- 事件存储从单场会话淘汰改为 SQLite `app_events` / `app_stats` 连续归档。MCP / REST 以 `list_installed_apps`、`read_app_events`、`get/set_injection_scope`、`relaunch_app` 和 `clear_app_events` 为当前接口。
- 用户已确认当前采用 Frida 式传输信任：设备 HTTP 不再使用自定义 Bearer / pairing token，默认绑回环，局域网监听是显式标记行为。旧 `IDH_DEVICE_SESSION_TOKEN`、`IDH_DEVICE_SETTINGS_TOKEN` 和 `pair_process` 文档不再适用。
- 合并前完整包与 control-flow CI 已通过，最终 merge tree 与已验证 feature tree 完全相同；idh-cli 为 65 项本机测试通过。以上不等于 rootless / RootHide 真机验收。
- 本主线同时恢复进程内原工具服务：设备服务固定 `8088`，rootless / RootHide 的进程内文件、符号、Dump 和诊断服务从 `8089..8108` 选端口，避免会话模式开启后丢失原版能力。
- 进程工具代理（Agent 心跳上报进程内 HTTP 端口，`idhjd` 经 `/api/apps/<bundle>/tools/...` 代理原版文件、符号、Dump 接口，下载流转发；`get_process_identity` 设备端实现）已在 1.28.52 CI 验证包上完成双端真机验收：rootless 与 RootHide 的 `tools/files`、`tools/files/download`（二进制字节数精确一致）、`tools/symbols`、`tools/symbols/images`、`tools/dump`（POST）与 `tools/dump/status` 均经代理拿到真实进程数据；进程不在线时错误如实透传。
- 同日顺带修掉三个验收中暴露的问题并合入 main：① Dump 临时/产物目录改用 `NSTemporaryDirectory()` 并透传 NSError（PR #13，RootHide 上宿主 `Documents` 在 jbroot 下归 `root:mobile 755` 导致产物 zip 写失败；rootless 双端验证通过，bin zip 186,638 字节、RootHide 169,774 字节均含正确解密二进制）；② rootless 宿主主程序 dyld 真实路径含 `dopamine-` 段被默认 image 黑名单伪装成 `libSystem.B.dylib` 导致 `dump/images` 为空，dyld 伪装层放行主 bundle 内镜像（PR #14）；③ `relaunch` 谎报（PR #15）：`uiopen` fork 成功不再等同拉起，jb 应用在 `uiopen` 确认未拉起时兜底 `idh_spawn_mobile`（setuid 501 + execve 直启），fork 后仅 async-signal-safe 调用并关闭继承 fd。
- relaunch 双端真机验收：RootHide 0.7s 返回 `{"relaunched":true,"killed":["CryptoTestHost"]}`，新进程注入后 tools 正常；rootless 约 28s 返回 `relaunched:true`（`uiopen` 超时回收后直启兜底），新进程 pid/uid=501/lstart 全新，`dump`（ipa）完成并下载 188,930 字节 zip（186,496 字节解密二进制 + Info.plist）。
- 2026-11-21/22 的双机记录属于已被取代的 session/token 中间实现：当时验证过设备接管 `8088`、进程诊断转发、历史摘要读取和限额写入。这些事实只能作为设计证据保留，不能当作当前按 App 架构的验收结论。

## 2026-11-20：1.28.52 正式发布

- [GitHub Release](https://github.com/decrypthub/IOSDecryptHub/releases/tag/v1.28.52) 指向源码 8c6de3c。Rootless、RootHide 原双机验收包与 SHA256SUMS 已公开并回下载核对。
- [官网与签名 APT 源](https://ios.decrypthub.com/) 已上线两种架构，公网索引、签名、下载文件及历史包与发布输入一致。保留原签名公钥与旧更新器的 v1.27.5 入口。
- 完整包与原生控制流 CI 均通过。[完整包 CI](https://github.com/decrypthub/IOSDecryptHub/actions/runs/44673431471) [原生控制流 CI](https://github.com/decrypthub/IOSDecryptHub/actions/runs/44673431450)

## 2026-11-19：1.28.52 摘要丢失修复与尾部确认（研发包）

- 在 RootHide 读取上一轮自有测试宿主会话的已保存摘要。序号 1–111 中缺失 65–69，前 64 条和后续 42 条在库，源队列丢失为 0。旧版用同一个 64 条上限限制单批和待确认队列，第一批等待发送或确认时丢掉了后续 5 条。现在每批最多 64 条，待确认队列最多 512 条，满批唤醒并在确认后继续发送。
- 首轮 192 次固定 SHA-256 突发复测另发现 RootHide 的会话 IPC 被网络 Hook 收入摘要，导致一轮 2,000 条记录中网络类达 1,723 条。Agent 通过已有的内部 fd 标记排除会话 IPC。修复后的 RootHide 直接退出及主动结束用例分别记录 6 和 7 条网络类摘要。
- Manager 主动结束时最多等待 3 秒。Agent 在日志队列设定边界，提交剩余摘要和最终序号。服务只有在核对保留条数与已知丢失合计并提交终批次后，才确认尾部。直接终止或者超时会标为尾部未确认。
- 最终 1.28.52 整包在两台真机分别用仓内 CryptoTestHost 跑了直接终止和 Manager 主动结束两组。Rootless 退出前后分别为 287→287 和 297→297，RootHide 为 278→278 和 284→284。四组都逐条匹配、序号连续，摘要和源队列丢失均为 0。待确认队列峰值 Rootless 为 101/105，RootHide 为 66/66。
- 直接终止两组标为尾部未确认。主动结束两组分别确认最终序号 297 和 284，退出后的记录与退出前相同。Manager、MCP 与 `idh-cli` 读数一致，直接终止两组另通过目标重启隔离、服务重启和重新配对复读。两份研发包与更新器回归通过，测试后关闭会话模式并保留记录。

## 2026-11-19：1.28.51 设备会话第一版（研发包）

- `idhjd` 由 launchd 管理。本机 Unix socket 依据内核返回的 PID、UID、审计身份和可执行路径识别对端。两种越狱环境均先用独立探针验证了 Manager 与自有宿主的往返和身份，随后用整包验证实际组件。Rootless 直接启动服务，RootHide 沿用 shell 包装入口及 bootstrap 内的 Manager 名单，Loader 和会话服务读取同一份名单。
- Manager 增加应用会话页，Agent 在日志工作队列输出独立编号的摘要。设备服务用 SQLite 一起提交摘要和游标，并通过本机 `8088` 提供配对后的只读 MCP。`idh-cli` 提供显式设备会话入口。
- 真机使用仓内 CryptoTestHost 与一次性 Manager 自动化入口触发实际界面操作。Rootless 退出前读取 117 条，退出后保留 139 条，117 条逐条匹配。RootHide 退出前后均为 106 条且逐条一致，摘要队列报告丢失 5 条。两台都报告目标已退出和尾部未确认，Manager、MCP、`idh-cli` 读到同一份保留记录。
- 两台均启动新目标进程验证进程代隔离，并重启 `idhjd` 验证旧凭证返回 401、Manager 重新配对后可分页读到与重启前相同的历史。两种 1.28.51 整包、更新器回归和 `idh-cli` 的 40 项测试通过。验收后恢复正式 Manager 二进制、关闭设备会话模式并保留测试记录。

使用方法和工具参数见 [设备会话第一版](DEVICE_SESSIONS.md)。

## 2026-11-18：1.28.50 正式发布

[v1.28.50 Release](https://github.com/decrypthub/IOSDecryptHub/releases/tag/v1.28.50) 发布最终 v52 的 Rootless、RootHide 完整 deb 及 SHA256SUMS，标签指向已完成双机验收的 `7398355ccd32c01b1b0e9d46755e34ab72099b59`。原完整包 CI [44166230431](https://github.com/decrypthub/IOSDecryptHub/actions/runs/44166230431) 与新增原生控制流 CI [44166230764](https://github.com/decrypthub/IOSDecryptHub/actions/runs/44166230764) 均成功。本次使用已验收原包，没有重新构建。

完整发布说明见 [.github/release-notes/1.28.50.md](../.github/release-notes/1.28.50.md)。官网与签名 APT 源同步至 1.28.50，沿用原包 ID、公钥及历史包。巨魔版维持独立 1.27.6；旧单引擎 `releases/latest` 兼容入口保留，越狱版通过明确版本的 Release 或 APT 更新。以下“研发包／没有发布”的段落是发布前的验收快照。

## 2026-11-18：1.28.50 原生异常／跳转现场跟踪与最终集成（研发包）

- 新增显式准备的 `live-native-control`，保留原 `normal_return:true` 模式及共享八会话上限。离开模块前从 QBDI 交还真实 CPU／SP／LR，在原线程执行 native helper；通过真实返回点、公开 personality 安装的 landing pad 和实际观察的 setjmp continuation 恢复同一 VM。内部捕获后确实继续记录指令；外部退出以 POD 脱离准确 root／子 guard，再在读取侧生成原线程的 aborted 事件，没有伪造返回值。不读取私有 `jmp_buf` 或猜 LSDA。
- 单指令恢复点优先用专属近距岛。快手密集映射及不可分配的表观 ASLR 空隙已在真机复现，增加具体内核错误和专属 Mach BRK 后端；保留原 task handler 的六种行为／code 协议转发、thread handler 冲突拒绝、端口所有权与命中计数，不替换 App SIGTRAP 处理器。原始指令在物理 patch 前发布给 QBDI 解码器，关闭后的 BL／认证链接仍保持真实 LR；旧 20B Inline 入口先转为原生，避免把 veneer 临时 SP 当成 caller SP。
- Mac 最终 v52 完整包、全部原门禁通过。新增近距完整／准备后原 live、强制 Mach 完整／准备后原 live 四个独立进程，以及六种原处理器转发、thread 冲突、原未知 trap 共八项；验证 GPR／SIMD／flags／TLS／mask 和 identity send-right 引用。新原生 CI 独立于原完整包 workflow，使用真正 ARM64 host 依赖与 SDK MIG，不替换或放宽旧门禁。
- 两台最终整包各通过近距与强制 Mach 的八会话自检，以及七项非法 MCP 请求。验证原异常对象／结果／析构／finally、内外捕获、重抛、两类 jump、mask、0→1、env 复用、递归、相邻调用、旧 Inline 子调用、预算与取消；组合用例每次内部恢复后有十个实际 after PC。强制模式每台真实恢复 531 次，保留快手已有 task handler，RootHide 的 PAC 路径通过。另在已安装关闭 private 入口、已校准控制模式并准备真实签名 root 的状态下，通过 Swift 81 生命周期／4 error future／5 MCP、39 flow、7 timer、2 诊断、10 原生／4 MCP operation、6 原生／4 MCP unwind、native／PAC／ABI／live 7 与 private 4／5 MCP 原回归。
- 真实 `createSig3WithSig:path:` 每台六次原调用，90 对结构化调用、六个 HTTP 精确签名，独立 HMAC／白盒／CRC 为 6／18／6 全部一致；278 个不同实际主程序 PC 均现场解析到原镜像，无恢复缺口或事件丢失。每台五次完整记录 384 条指令，另一次只记录一条仍完成原请求。业务窗口不主动制造异常；异常语义由独立原生夹具验证，没有用重放或入口拒绝代替实现。
- 最终普通分析窗口：Rootless 27 棵／405 对，RootHide 25 棵／375 对完整签名树；15 参数、HTTP 和独立原语分别 27／81／27、25／75／25 一致。7／6 条精确 GCD→native→HTTP 链，256／246 任务完成，展开不足增量 0。没有新 App Swift Task 或 private→sig3 证据，不补造这些父边。Rootless 在本轮系统自动更新为快手 14.10.20(10097)，所有 Method 与实际地址重新解析；RootHide 为 14.10.10(10089)。
- 240 个源码／测试／工具／构建／新 CI 文件与 v52 构建归档 LF 归一后完全相同，另保留 SDK MIG 哈希。两种完整 deb 的安装 hash 与 Mac 原包相同；Rootless 的 Agent／Swift／两个控制资源每字节相同，RootHide 四文件各仅合法品牌字段和对应页 hash 的 40 字节变化，UUID 及其它字节相同。两台已新代重启、暂停，临时 Hook／窗口／任务／recipe／控制恢复点与 Mach server 均为 0，scope 保留。

操作与精确边界见 [NATIVE_CONTROL_TRACE.md](NATIVE_CONTROL_TRACE.md)：标准固定 GPR C／C++／ObjC，原生系统 helper 保持 opaque；任意异步 signal 在运行 VM 内跳出、特殊 Swift／SVE ABI、跨线程 longjmp 和不稳定异常端口没有因此获得支持。CI 终态以本提交的 Actions 记录为准；本轮没有发布 Release／APT。

1.28.49 最终复核：`2611e66` 原完整包 CI [44111775941](https://github.com/decrypthub/IOSDecryptHub/actions/runs/44111775941) 成功；以下对应章节“继续核对”为当时快照。

## 2026-11-17：1.28.49 真实私有 dispatch callback 入口（研发包）

- 从实际快手 source 栈定位未导出的两指针 libdispatch callout；自有公开 source `_f` 回调的原返回地址、当前 unwind 函数边界、镜像、完整识别的 A64/PAC 调用/返回序列与再次真实执行校准。原型与 Apple 官方声明一致，原 context/function、原系统异常处理和执行次数保持；不读私有 source/continuation 字段，不用最近符号或固定偏移。
- 独立默认关闭的准备/开关/状态/自检。实际 App callback 使用原有有界 Flow 表、当前队列和真实函数指针，已有任务身份优先。仅记录 callback-entry，未见注册/入队的字段为空；关闭后仍原样执行。未开启或无窗口时直接转发，代码补丁保留到重启，所有权与 Inline/Trace 互斥。自有校准 context 由取消 block 保有，控制侧超时不遗留借用栈指针。
- Mac 最终 v43 的独立 C 负例、新 native 4 组、Swift 及所有原门禁、两类完整包通过。两台先在新代安装并关闭私有适配器，再通过 Swift 81 生命周期/4 错误 future/5 MCP 与原 39 flow、7 timer、2 诊断、10 原生/4 MCP operation、6 原生/4 MCP unwind、native/PAC/ABI/live7 与接口；再各通过新 private 4 原生/5 MCP，原门禁未放宽。
- 最终私有专窗 Rootless 19、RootHide 18 次实际原 callback，与 TaskID/PC/线程/区间及完整 native 栈精确匹配。窗口前和关闭后原 callback 继续，缺失注册/提交不补造；反复出现的 context 地址不当作 source 生命周期。两窗展开不足为 0。先期 v41 Rootless 3 次 App 日志路径 metadata 止步证据保留。
- 开启私有入口和 Swift 观测的普通网络窗口：Rootless 22 棵/330 对、RootHide 24 棵/360 对完整签名树，核心 15 参数、HTTP 与独立 HMAC/白盒/CRC 分别 22/66/22、24/72/24；7/6 条精确 GCD/native/HTTP，256/246 任务完成，两窗不足增量 0。窗口无新 App Swift Task，没有私有入口→sig3 外推。
- 最终 v43 source 页面另验证 Rootless 2 注册/14 次、RootHide 4 注册/10 次原 callback，全部 PC/Task/注册 ID/线程/区间和完整 native 栈一致；30/16 个旧 callback 没有补造注册。Rootless 先期窗口发生日志背压、缺少早期入口事件；最终按用途筛选 other 并周期导出，丢弃 0，原捕获配置逐字节恢复。没有扩大预算或用任务元数据代替丢失的原入口。

协议见 [PRIVATE_DISPATCH_ENTRY.md](PRIVATE_DISPATCH_ENTRY.md)。同源/安装字节/CI 复核继续；QBDI 异常/longjmp 透明执行和最终最高版本集成仍继续。没有发布 Release/APT。

## 2026-11-17：1.28.48 Swift Task 原生身份与生命周期（研发包）

- 独立默认关闭的 `configure_swift_capture` 与状态/任务/调度事件/自检五项工具。public Swift 5.5/5.7 runtime 的 typed swiftcall 创建、job、global/main/delay/deadline 入队与 swiftasync 最终回调保持原参数、executor、closure、TaskLocal 和实际任务对象；Rootless 缺少 deadline 导出时明确报告。最终回调必须尾调用原函数，runtime 镜像、真实函数指针和可执行映射逐项校准，不从弱 unwind 范围猜入口，不读取私有 Task/Job 布局。
- 每次原创建调用的 ticket 与实际初始 enqueue 指针证明生命周期；提前完成还须匹配 ticket/Task/初始 context/最终函数。512 历史不复用、128 单窗/60 秒、128 初始入队/128 提前完成证据及 1024 POD 事件环有界。创建记录发布前的真实结束竞态先红后绿；未知入口/未见入队/丢失明确 unresolved。runtime completion 进入与原 native job 返回确认分开，future 错误不是异常中止。
- 通用事件增加 TaskID/创建来源，成对调用保存入口的身份；同一物理线程上不同 runtime Task 的同步 parent/depth/GCD 身份隔离，恢复嵌套 GCD 范围保留原域。creator 关系不冒充 Swift structured parent，原生 job 容器不冒充 Task 父级。
- 最终 Mac v38 的新真实 Swift native 门禁和全部原门禁、arm64/arm64e 完整包通过。独立 Swift 资源随整包编译/架构验证/签名，仅显式自检加载；Agent 仍保持 iOS14 链接范围。两台各通过 81 自有生命周期、4 错误 future、MainActor/TaskLocal/async-let/sleep/yield/取消/关闭后 pending/预算与 65 快任务，5 项 MCP，以及原 39 flow、7 timer、2 诊断、10 原生/4 MCP operation、6 原生/4 MCP unwind、native/PAC/ABI/live7 与接口回归。真实提前结束补记 7/11 个。Rootless 启动繁忙期 MainActor 延至 11.8 秒触发原 10 秒失败，事件确认七任务最终正常结束；稳定启动后同包重跑通过，门禁未延长。
- 最终真实快手网络：Rootless 21 棵/315 对、RootHide 23 棵/345 对完整调用，核心 15 参数、sig3/HTTP 和独立 HMAC/白盒/CRC 分别 21/63/21、23/69/23 一致；7/6 条 GCD/native/HTTP 链，256/246 任务均完成，展开不足增量 0。Rootless 无新 App Swift Task；RootHide 实际捕获 5 次 App Task 创建和四个 job 入口/返回，初始 enqueue 身份有效、读取时任务未结束，不伪称 completed。没有观测到 Swift→sig3。

协议见 [SWIFT_TASK_FLOW.md](SWIFT_TASK_FLOW.md)。同源/安装字节与原 CI 核对继续；其它实际私有调度、source 实际路径、QBDI 异常/longjmp 透明执行及最终最高版本集成仍继续。没有发布 Release/APT。

1.28.48 最终复核：`2be1dba` 原完整包 CI [44101039455](https://github.com/decrypthub/IOSDecryptHub/actions/runs/44101039455) 第2次成功；首次未分配到 hosted runner、无步骤执行。215 同源、双机 Agent/Swift 资源安装字节和清理全部通过，未改原 CI 门禁。

## 2026-11-17：1.28.47 NSOperation 实际执行与生命周期（研发包）

- 五个固定 ABI 公开 Method 适配器及每具体类的 start/main 入口共用原 Hook 归属检查；原 operation、依赖、取消、并发上限、BOOL wait 和队列负责执行。普通 block 每执行体独立 token，Foundation 实际 invoker 校准后才领取身份；直接调用 executionBlocks 不抢队列任务。64 元数据记录、32 执行 Method、128 block 包装器有界且不复用，达限继续原工作并明确 unresolved。
- 实测快手 `KSImageHodorTaskOperation` 覆盖 start，却报告非异步且不调用 main。已根据实际 Method 覆盖选择 start，独立同步自定义 start 夹具先红后绿。异步 start 返回与原 operation finished 分开，公开生命周期附采样时刻和对象存活状态；不把 callback completed 当作 operation 完成。
- 独立夹具还复现旧适配器获取 App operation 监视锁时的额外等待。最终改用 IDH 自有锁并统一 worker 快照读取，原对象锁不再被适配器获取。没有新增会在 longjmp 后遗留的 operation TLS。
- 最终 Mac v33 两类完整包、10 组 operation、原 flow/runtime/ABI/unwind/iOS/updater 门禁均通过；两台最终整包各通过 10 组新原生/4 项新 MCP、原 39 flow、7 项 timer、2 项诊断、6 原生/4 MCP unwind 和原 native/PAC/ABI/live 7 组与接口回归。原验收断言和 CI workflow 未放宽。
- 实际 operation 窗口：两台各 28 棵完整签名树、420 对调用、核心 15 参数、sig3/HTTP 与独立原语一致。Rootless 64 个 operation、RootHide 43 个；每台对 KSImageHodorTaskOperation、SDAsyncBlockOperation 各保留 8 个原函数 Inline 入口，准确 PC/原参数/TaskID/线程和实际回调区间一致；另分别 40/72 条子提交栈确含原 SD callback 的 operation→GCD 边。Rootless 222 任务完成、34 项容量拒绝均 unresolved 且无执行字段；RootHide 256 完成。223/330 次展开不足仍保留真实诊断，不重建缺帧。该窗口没有签名树携带 operation TaskID，不称作 operation→sig3 链通过。
- 换新代后的最终普通网络窗口：Rootless 31 棵/465 对，RootHide 23 棵/345 对，全部核心参数、HTTP 与独立 HMAC/白盒/CRC 分别 31/93/31、23/69/23 一致；4/6 条精确 GCD/native/HTTP 链。164/246 任务全部完成，两窗口展开不足增量均 0。根队列定向保持原 256 预算，没有据此声称所有请求都有完整异步图。

协议与边界见 [OPERATION_FLOW.md](OPERATION_FLOW.md)。本切片的同源、安装字节和 CI 继续核对；Swift Task、其它实际调度、source 实际注册与 QBDI 异常/longjmp 透明执行及最终集成仍继续。没有发布 Release/APT。

1.28.47 最终复核：`f4298a3` 原完整包 CI [44077317216](https://github.com/decrypthub/IOSDecryptHub/actions/runs/44077317216) 成功；209 文件与 Mac v33 构建同源，Rootless 安装每字节一致，RootHide 仅合法品牌/对应页 hash 40 字节变化。两台已清临时 Hook/窗口/规则并暂停，scope 保留。

## 2026-11-17：1.28.46 原生缺失元数据的有界恢复（研发包）

- 新增显式登记的只读 A64 frame recipe：Reader 按独立 LC_FUNCTION_STARTS 边界验证最多 256 个指令槽、512 字节帧的 CFG、原始 x19–x30 保存状态和精确 SP/FP 关系；命中重查字节、栈界限、所有保存槽、无 PAC 的真实 LR 与 BL/BLR callsite。通过公开 unwind API 重建 caller cursor，包括非易失 D8–D15，不改 App CPU、代码或 CFI，不扫描 FP。32 条规则不替换、不复用，默认没有规则，开关与登记均检查本代 generation。
- 已启用规则优先于该函数的系统 metadata，验证失败报告具体原因并止步。原始栈 V3 保留逐帧规则来源、恢复次数及保存返回地址减 4 的地址语义，兼容 V1/V2；旧代日志不套当前 slot 身份。未知/PAC/动态栈/保存桩/不一致 CFG 等继续拒绝，不承诺任意缺口可恢复。
- 修复反汇编 STP/LDP 的 writeback 信息：读取 Capstone 架构 detail 中实际填充的字段，恢复 pre/post SP 写入报告。新增 portable 正负例、真实汇编缺口与依赖原 x19 的 caller DWARF 夹具，以及登记/开关/坏参数和 writeback 的 MCP 回归。
- 首个 arm64e 夹具将 undefined RA 直接设为 0，曾触发 RootHide 系统 unwinder 的指针认证 trap；保留崩溃与反汇编证据。改用独立、正确认证的结束标记后，最终 v21 两类完整包与原 Mac 门禁通过；双机 6 组原生夹具、4 项新 MCP、39 组 flow、Timer MCP 7 项、诊断 2 项及原 ABI/PAC/native/live 7 组和接口回归全部通过，scope 保留。独立 CLI 未能执行，不将其算作通过证据。
- 快手真实展示日志路径：第一条规则恢复后准确暴露 caller 的第二处 metadata 缺口；按真实 LC 边界另验证并登记第二条规则。最终 Rootless 82 个、RootHide 80 个样本均恢复两层，两个 caller SP 各增加实际帧长 32 字节，继续到原 CFRunLoopRunSpecific 与 UIApplicationMain，error 0 且无截断。关闭两条规则后，双机各 30 个样本重新止于第一处真实弱帧；不是只凭登记或计数称成功。
- 两条规则恢复后另做正常协议回归：Rootless 22 棵/330 对、RootHide 21 棵/315 对完整调用树，核心 15 参数、返回 sig3/HTTP 及独立 HMAC/白盒/CRC 分别 22/66/22 与 21/63/21 一致；实际异步/native/HTTP 链为 5/4 条，窗口展开不足增量均为 0。样本范围以真实窗口为准，没有声称所有请求都具备异步图。

协议与限制见 [NATIVE_UNWIND_RECOVERY.md](NATIVE_UNWIND_RECOVERY.md)。同源/CI 与本轮最终最高版本集成仍继续核对；NSOperation、Swift Task、其它实际私有调度、source 实际注册路径及 QBDI 异常/longjmp 透明执行仍在全部后续清单中。没有发布 Release/APT。

1.28.46 最终复核：提交 `1116671` 的原完整包 CI [44058900353](https://github.com/decrypthub/IOSDecryptHub/actions/runs/44058900353) 成功；204 个源码/测试/工具与最终构建精确同源，Rootless 安装每字节相同，RootHide 仅合法品牌和对应页 hash 变化。两台已清除临时 Hook/窗口/规则并暂停采集，scope 保留。全部后续继续。

## 2026-11-17：1.28.45 RunLoop / NSTimer（研发包）

- 六个公开 CF 导入与既有 20 项调度导入统一管理所有权；CF context/retain/release、原 loop/mode、重复/移除/失效及 PerformBlock 原参数保持。四类 NSTimer 工厂固定原型保留 double、BOOL、target、selector、userInfo/block，不解析私有 info。统一 typed native/Method 后端与动态 Hook 互斥，原 Dobby 发布约束及已补丁 Trace 拒绝继续生效。
- 每代实际 RunLoop target/block timer 校准 Foundation `__NSFireTimer(timer, info)`，不匹配则不启用。新 callback-entry 边明确窗口前注册未观察到，registrationId/submittedBy 为空；新建 timer 的 registration 与每次 delivery 分开，手动 fire 不冒充调度。
- 新只读 get_timer_state 与 root_callback_include：直接观察工厂的 target 类/selector 标签筛选根，未知标签不匹配、后代继续传播；不扩大原 256 预算。Agent 内部提交继续排除，只在自有夹具线程显式允许测试来源，新增负例防止日志任务继承 App 上下文。
- 实测发现旧 source 转发强参数在系统 disposal 取消时额外 retain 触发 libdispatch 引用计数保护。已改借用 source/queue/object 参数，并单独保有真正包装的 handler。旧优化 IR 回归为红，新 arm64/arm64e 九种 wrapper 检查为绿；过程中 unsafe block capture 的生命周期问题由原 runtime 测试捕获，并以 owned handler 修复。保留失败证据，不将其归因于环境。
- 最终 v15：Mac 35 组（native/factory 明确 skip）、旧 runtime/ABI/unwind/iOS/updater 和两种完整包构建通过；双机 39 组 flow、新 timer MCP 7 项、诊断 2 项及原 native/PAC/ABI/live 7 组和接口回归通过，scope 保留。同源与 CI 继续核对；全部后续目标尚未结束。


- 实际 NSTimer 定向窗口：Rootless 26 棵/390 对、RootHide 27 棵/405 对完整树，所有核心 15 参数 ABI、返回 sig3/HTTP 与独立 HMAC、白盒、CRC 一致。每台另有 3 条同时具备实际 timer TaskID、原 Foundation callback 在 native 栈内与精确 HTTP 的链，真实创建实参为 `[KSRefreshControl timerToWaitDragingEndFired:]`。各窗口 256 任务全部正常完成；仍有预算/筛选外请求，2/3 次展开证据不足均保留诊断而不猜关联。
- 早期宽窗口曾被弹窗遮挡或重复 timer 耗尽预算，失败与不足证据单独保留。swipe 工具默认 20 个移动事件会在此 App 反复创建刷新轮询 timer，最终验证使用真实标签和短手势/单个移动事件；仍保持原任务预算。注册的 submittedNs 与本次 deliveryObservedNs/startedNs 含义不同，不能拿注册时间统计本次窗口耗尽时刻。

- 换新进程后的普通网络回归：Rootless 20 棵/300 对、RootHide 21 棵/315 对，全部核心参数、HTTP 与独立原语一致；每台另有 4 条真实 GCD/native/HTTP 任务链，窗口展开不足增量均为 0。两类窗口分开保存，不据此称所有请求均有完整图。

协议和边界见 [RUNLOOP_TIMERS.md](RUNLOOP_TIMERS.md)。没有发布 Release/APT。

## 2026-11-17：1.28.44 source 注册/delivery 与根 API 定向（研发包）

- 新有界注册层把来源注册与每次回调分开，提供 get_async_registrations、registrationId/asyncRegistrationId、deliveryObservedNs 和明确的 registered-handler-to-callback 边。128 个注册不复用、每页最多 8 条；source 生命周期创建绑定最多 64 个，原任务预算不扩大。新 root_api_include 选择根入口，后代保留传播。
- source 九项公开导入与原十一项一起检查/预留所有权。普通已识别 block、event/cancel/registration 的固定 `_f` 类型入口保留原 context；不替换 do_ctxt、不读私有 source 布局。重复事件独立任务、替换/NULL 移除/释放退休、取消请求与实际回调分开，队列变化保留原参数和两种时间位置。未知旧对象与特殊/未知 block 明确放行而不猜边。
- 新九组语义夹具使 flow 自检增至 30 组，Mac 与两台最终 v6 整包均通过。原 runtime/ABI/unwind/iOS、updater、两份完整 deb 构建通过；双机新注册分页/非法请求/Import 所有权、原 flow/diagnostics/native/PAC/live 与接口回归通过。原门禁未改，scope 保留。
- 实际 source 定向窗口：Rootless 29 棵、RootHide 32 棵完整签名树分别与 HTTP 和独立 HMAC/白盒/CRC 一致；该窗口没有捕获到支持范围内的新 source 注册或 delivery，不能称作 source 业务链通过。普通网络窗口另为 Rootless 18 棵 / 270 对与 RootHide 20 棵 / 300 对，各全部与 HTTP 和独立原语一致，其中 4/5 条有完整实际 GCD 任务链、原 callback native 栈和精确 HTTP。
- 未关联样本中实际观察到 Rootless 5 条、RootHide 6 条 __NSFireTimer 路径；两台都以当前代符号化、函数边界和反汇编核对 Foundation 的真实入口，dlsym 也匹配。RootHide 入口含 PACIBSP。这里只完成定位；RunLoop/NSTimer 适配与固定 ABI 校准继续实施，不据此伪造注册或父边。

当前只完成本切片，整体后续清单仍继续。协议及准确边界见 [CALLBACK_REGISTRATIONS.md](CALLBACK_REGISTRATIONS.md)，未发布 Release/APT。

## 2026-11-17：1.28.43 GCD group/block notify（后续调度适配之一）

- 在原六种提交和两个 block 构造器上补 `dispatch_group_notify`、`dispatch_group_notify_f`、`dispatch_block_notify`，十一项导入统一管理所有权。保留原 group/依赖 block、queue、context/function 和特殊 notification 的原外层对象；不会将登记通知当作依赖已结束或 callback 已执行。关闭窗口后，已登记的 pending 通知仍实际执行并保留原任务身份。
- 新三组真实运行时夹具验证 block/function 通知在依赖完成后各执行一次、原 `_f` context、被取消依赖仍触发通知、特殊 notification 的 QoS/等待与关闭窗口后的 pending 语义；Mac 与双机 21 组 flow 通过。既有 Mac ABI/unwind/iOS、更新策略和两种完整 deb 构建通过。1.28.43 整包已刷入两台且保留 scope，扩展的 Import 所有权 MCP 回归通过。
- 原完整包 CI [44021120704](https://github.com/decrypthub/IOSDecryptHub/actions/runs/44021120704) 在 `47a7815` 成功，门禁保持不变。
- 快手最终网络窗口：Rootless 29 棵 / 435 对，RootHide 24 棵 / 360 对；核心 15 参数、返回 sig3/HTTP、独立 HMAC/白盒/CRC 分别为 29/87/29 和 24/72/24 一致。Rootless 5 条、RootHide 4 条同时具备真实任务链、原 callback 的 native 栈证据和精确 HTTP 匹配。Rootless 另实际观察到 1 个已正常完成的 group notify；RootHide 该实际窗口未观察到 notify，三类通知的双机语义证据来自自有夹具。
- 先期 RootHide 窗口有签名调用在窗口内找不到对应 HTTP，未将其当作完整链；收紧队列并回到首页后重新验证上述最终样本。先期另复现 176 次已知栈锚之前的元数据终止；最终定向窗口该计数增量为 0，两类窗口分别保留，不能据此称元数据缺口已修复。

dispatch source、RunLoop/NSTimer、NSOperation、Swift Task、私有调度以及 QBDI 异常/longjmp 透明执行继续待实现。当前是完整目标的一个切片，未发布 Release/APT。

## 2026-11-17：1.28.42 栈边界诊断与已证实关联的保留（研发包）

- native 栈增加精确终止原因、libunwind step 结果、最后 PC/SP/FP、procedure 范围与线程栈界限。原始记录升级为 V2，读取仍兼容 V1；缺行与畸形记录不报完整。`complete` 仍表示后端正常终止，不能单独证明到达线程根或越过某个已知包装帧。
- `get_flow_state` 按六类原因统计证据不足；新只读 `get_flow_diagnostics` 保留最近 16 条原始边界、每页最多 4 条，由读取线程符号化。`candidateTaskId` 仅用于诊断，不建立父边；命中线程只保存有界快照。活跃环形缓冲区可能在两页之间变化，读取者应检查 total/overwritten 和记录 ID。
- 局部栈已实际包含所有已登记 post 桥与当前异步包装帧的准确 PC/SP/cookie 时，保留已证实的关联；不会因更高层截断而丢掉该父关系。局部栈中没看到某帧仍不证明退出，不据此退休调用或任务。新增第 18 组真实活动桥夹具，旧缺口/异常/longjmp 状态保护回归继续通过。
- Mac 原运行时、unwind、iOS 编译、更新策略与两种完整 deb 构建通过；同一源码 1.28.42 整包已刷入两台授权设备且 scope 保留。两台各通过 18 组状态/GCD 自检、新诊断 MCP 的分页/非法参数/只读验证，以及既有 native/PAC/ABI 和 7 组 live 自检及 MCP 回归。
- 原完整包 CI [44019080374](https://github.com/decrypthub/IOSDecryptHub/actions/runs/44019080374) 在 `23e1299` 成功，依赖/更新/整包验证步骤保持不变。
- 快手实际请求独立复核：Rootless 36 棵完整调用树、540 对调用，RootHide 25 棵、375 对调用；核心 15 参数 ABI、返回 sig3 与对应 HTTP 精确匹配，HMAC/白盒块/CRC 分别为 36/108/36 和 25/75/25 组一致。
- 该真实窗口 Rootless 另有 15 次 `stopped-before-async-scope`：libunwind 在 App RVA `0xda476b4` 正常停止，但还未到已知包装锚。已记录真实缺口并抑制关联，没有伪造业务 aborted，也没有盲目扫描 FP 补帧。RootHide 本窗口未复现同类缺口，不代表任意路径都可完整展开。

本版本完成诊断和有证据的局部恢复；任意缺失元数据路径的完整展开仍未解决。RunLoop/NSTimer、NSOperation、Swift Task、notify/source、私有调度适配和 QBDI 内异常/longjmp 透明执行仍未实现，不能用普通 post 的状态保护代替这些能力。未发布 Release/APT。

## 2026-11-17：1.28.41 系统库嵌套映射预检（全部后续项的第一切片）

- 修复 Import 与 QBDI 两处重复的 vm_region_recurse_64 遍历：内核会把 address 改为当前 region 起点，下一层必须恢复原目标地址；不能检查 shared-cache 起点的另一片区域。两入口共用有界叶映射查询，继续要求目标确实位于当前 EXECUTE 叶区，不以 max_protection 或整个镜像范围代替。
- 新只读 get_memory_mapping，提供每层原查询地址、实际 region、深度、当前/最大权限和内核错误；最多 16 次。非法输入、映射空洞、数据页、查询错误和过深嵌套保持拒绝。新增嵌套映射回归夹具通过，原运行时/ABI/unwind/iOS 编译、更新策略与两种完整 deb 构建通过。
- 同一 1.28.41 完整包已安装到两台授权手机并保留 scope。两台实际 walk 均见 shared-cache 外层只读 submap 与目标 RX 叶映射；RootHide 旧负例 dispatch_block_create Import 已安装并观察真实配对调用，dispatch_queue_get_label QBDI 正常完成并返回可读队列名。真实数据符号仍为不可执行，畸形地址仍拒绝。
- 原完整包 CI [44015331453](https://github.com/decrypthub/IOSDecryptHub/actions/runs/44015331453) 在提交 `47b8b44` 通过，依赖准备、更新策略与双环境整包门禁未改。
- 这只完成映射修复；用户本次要求的 native 展开改进、RunLoop/NSOperation/Swift Task/notify/source/私有调度、QBDI 异常/longjmp 透明执行仍继续实施，不以第一切片完成代替整体目标。


## 2026-11-17：1.28.40 RootHide sig3 调度入口与因果链（研发包）

- 先核对真实执行栈、App UUID/RVA、提交 stub/GOT 和运行时入口：普通网络分支经过已有 dispatch_async；额外延迟分支为公开 dispatch_block_create(0, block) → dispatch_after，队列是 com.kuaishou.statistics.serialQueue。旧宽泛排除条件会挡住目标队列；另一窗口的 256 条预算约 286ms 即被日志耗尽，签名在约 3.2s 后才执行。不能据“无 TaskID”断言缺少某种私有调度器。
- 新 root_queue_include 只筛选没有 async parent 的根，保留换队列后代；queue_exclude 继续对每次提交生效。新增窗口开始/截止、停止原因、筛选计数、callback UUID/RVA 和公开 block 创建 caller 身份，关闭后保留最近窗口诊断，预算没有扩大。
- 六个提交导入另加两个公开 block 构造器。捕获窗口内创建的 App block 在内层执行回调携带身份，提交仍传 libdispatch 原外层对象，保留 flags/QoS/取消/等待。校准 direct/async invoker 的真实 metadata 范围；执行前重用、入队后直接调用及释放但未观察到开始均不猜执行边，任务可标 unresolved，不能当 completed/aborted。创建绑定同样有每窗口/进程上限，不访问 libdispatch 私有布局。
- Mac 17 组状态/GCD 运行时测试、原汇编/ABI/unwind、iOS 编译、更新策略和两种完整包构建通过。1.28.40 整包已刷入两台授权设备，scope 保留；两台 17 组自检、扩展 MCP 参数/所有权/状态验证及原 Inline/PAC/ABI/live 回归通过。现有完整包 CI 门禁保持不变。
- 最终包首轮快手实测：RootHide 10 条普通网络链 + 1 条统计延迟链，Rootless 9 + 1。延迟链保留四级真实 TaskID：统计队列根 → 统计队列调度 → 特殊 block 的 dispatch_after → HTTP 队列签名/请求；完整同步调用树、原 callback 在实际 native 栈中、相同/后代 TaskID 与 HTTP sig3 精确匹配均核对，不按线程或时间猜父任务。
- RootHide 在第二个全新进程代重新安装临时探针并复测，统计延迟四级链再次精确匹配 HTTP；新 ASLR 下按本代 UUID/RVA 和 TaskID 取证，未复用旧绝对地址。该窗口另有 2 条 unresolved 和 1 条仍 pending，均未捏造执行或完成。
- 首轮 RootHide 46 棵同步树 / 690 个配对调用，Rootless 54 / 810；各树的核心 15 参数 ABI 与返回值/HTTP 一致，独立 HMAC、白盒块、CRC 验证分别为 46/138/46 与 54/162/54。两台另各完成真实 SDK CRC live 2489 指令、独立 zlib 一致；同步栈 RootHide 81、Rootless 89 帧，完整且 error 0。
- 统计窗口每台有 1 条提交未观察到执行，明确 unresolved；RootHide 普通窗口另有 230 次其他边界展开证据不足，按既有规则抑制不确定关联，未生成业务 aborted。已验证链逐条满足 contextComplete 和真实 callback 栈证据。RunLoop 定时器、未选中的根、窗口前/预算后调用继续单独报告，不称作所有请求的完整异步图。

未发布 Release/APT。当前协议和准确边界见 [状态保护/GCD](FLOW_STATE_AND_GCD.md)。

## 2026-11-16：1.28.37 非局部退出状态保护与有界 GCD（研发包）

- 普通 post 登记有界保护记录，正常返回之外，在后续边界用 owned bridge/CFA 栈证据清理退出的调用、同步父上下文和 inFlight；已有 entry 的调用标 aborted，不伪造 leave。线程结束由独立 pthread-key 快照收尾，避免依赖可能已被清理的编译器 TLS。
- 缺失/截断展开或尚未越过已知保护位置的提前停止只计 unverified 并抑制关联，不误退仍存活的帧。异步任务终结由实际包装器退出、线程退出或后续包装器入口的充分证据负责，任意业务探针看不到包装帧不直接标任务异常。
- 新 configure_async_capture/get_async_tasks/get_flow_state/run_flow_selftest。六类公开 GCD async/after/group 的 block 与 _f 导入按显式窗口观测 submit→execute；异步 ID 与同步 parent/native 栈分开。支持有界队列排除，跳过 IDH 自身提交；特殊 dispatch-block 和未知/系统 invoke 原样转发，校验取消/等待语义。导入所有权预留与动态 Hook 互斥。
- 默认关闭；每进程 1024 条、每窗口最多 256 条/60s、最多 64 pending/running、深度 8，提交栈 32 帧。关闭/超限继续转发，不取消已排队工作；pending 不冒充完成。队列标签有界且安全处理 UTF8 截断。
- Mac 新原生状态/GCD 测试 12 组通过，既有 hook/unwind/arm64+arm64e 编译、类型/Mach-O、更新策略、两份完整 deb 通过；Python 离线 8 项通过。C/ObjC/ObjC++ 按扩展名编译以支持 C++ fixture，既有验收断言与 workflow 未放宽。
- 最终研发整包在 rootless iPhone X / iOS 15.6 与 RootHide iPhone 11 / iOS 16.2 通过 12 组新自检与 3 项新 MCP 回归；另通过既有 Agent/native/PAC/P0/复杂 ABI 拒绝回归及 7 组 live 自检和其 MCP 回归。自有 fixture 实测 ObjC/C++ 异常原样传播、longjmp、内部捕获不误退、暂停、展开缺口、线程退出、跨线程嵌套与预算/窗口/关闭语义。
- 快手 14.10.10 最终整包实测：rootless 两个有界窗口保留 512 任务、346 次跨线程执行、187 个嵌套来源；RootHide 三个窗口 768/526/257，最终导出均实际正常返回。未充分验证的边界分别计 3/33，没有据此伪造任务异常；实际普通调用 aborted/guardOverflow 均 0。
- 两台各保留一组 15 棵完整签名调用树、225 对调用、15 次核心 15 参数正常入口/返回，15 个 facade 返回均匹配本轮 HTTP sig3；各 15 HMAC/45 白盒块/15 CRC 独立离线一致。最终整包 rootless 另有 3 棵树与 HTTP 在同一/后代真实任务 ID 下连接；RootHide 最终窗口未覆盖签名任务路径，不能把普通 GCD 任务验证外推成其全部 sig3 因果链。前一迭代 v10 在 RootHide 曾离线闭环 3 组，最终 v11 的差异仅为队列 UTF8 元数据处理，仍分别保留证据和覆盖结论。
- 最终整包的真实 SDK CRC live 再验：两台各 2489 条指令，结果与原 leave 和独立 zlib 相同，栈 rootless 130 / RootHide 129 帧均完整无错。历史 journal 保留旧代身份，任务表只属于本代 RAM。

整包保留原 scope；结束时重启授权目标清临时 Hook/转发并暂停采集。未发布 Release/APT。本轮不提供 QBDI 内异常/longjmp 透明执行，也未覆盖 Swift Task、NSOperation、group notify/source 或私有调度器；有界窗口的命中范围逐样本报告。协议、状态与入口见 [状态保护/GCD](FLOW_STATE_AND_GCD.md)。

## 2026-11-16：1.28.36 真实调用现场与完整同步 native 栈（研发包）

- 新增 `trace_live_arm/read/cancel`：选择已安装 Inline 的下一次真实调用，在原 App 线程、TLS、SP 和原栈上执行 QBDI，不人工重新调用、不替换输入指针。完整保存 x0–x30、q0–q31、NZCV/FPCR/FPSR、原始 SP/LR、errno 及出口现场；IDH 专用 Dobby context veneer 在使用 IP 寄存器前保存 x16/x17。
- QBDI 控制端使用预分配 guard 分析栈，guest 使用真实 App 栈；最多保留 8 会话，每次最多记录 8192 条。记录/时间预算耗尽只停止记录，继续原调用至正常返回；取消只适用于尚未命中。输出明确区分调用完成、记录截断与模块外 native transfer，不把 replay 当现场执行。
- 公共入口和 post 桥补 CFI，arm64e 的 unwind 返回槽按原 CFA 单独签名，避免与转发 LR 混用。动态 Hook 从原 caller 现场展开，默认密码/网络事件也改采原始 PC/SP。系统 libunwind 最多 256 帧，缺元数据、循环、截断和正常根分别报告；命中线程不完整符号化，读取时补 UUID/RVA/最近符号，旧代 journal 不套用新 ASLR。
- Mac 原有汇编/ABI/并发/journal、Darwin 类型与 Mach-O、更新策略及两种完整 deb 均通过；新增真实嵌套 post 栈展开测试通过，实际 arm64/arm64e 编译通过。原有完整包 CI 门禁保持不变，仍从固定源码构建依赖。
- 两台授权设备均安装同一 1.28.36 整包，通过既有 Agent/native/PAC/P0/复杂 ABI 拒绝测试；新增 live 7 组自检及 3 项 MCP 回归通过，覆盖恰好执行一次、15 参数 packed stack、SIMD、隐藏 x8 结构体输出、原 IP0/IP1、errno 入口/出口、4 条预算不中断、命中前取消。
- 快手 14.10.10 真实 UI 触发的 CRC/HMAC/白盒块，在两台各完整记录 2489/7603/5449 条指令；按同 callId/TID/SP/LR/真实参数指针核对原 entry/leave，输出与独立 zlib/SHA256/表驱动块运算一致。CRC 栈 rootless 85 帧、RootHide 129 帧，HMAC 76/76、白盒 77/77，全部 complete、未截断、error 0。
- 每台另采 15 棵完整同步调用树、225 个配对调用及 15 次核心 15 参数正常入口/返回；各 15 个 facade 返回逐字匹配本轮 HTTP `__NS_sig3`。两台各独立验证 15 HMAC、45 白盒块、15 CRC，一致。此处不是输出算法材料，原始捕获仅留本机验证目录。

研发整包已刷入两台，原 scope 保留；测试结束重启目标清除临时补丁并暂停采集。未发布 Release / APT。正常返回函数及模块内覆盖是约束；完整性指该同步 native 栈的实际展开结果，不恢复优化掉的 inline/tail-call 或异步逻辑帧，也不承诺异常/longjmp 控制流。普通 post ABI 与 Inline 硬卸载限制继续生效。操作、资源上限与测试入口见 [真实现场协议](LIVE_CONTEXT_TRACE.md)。

## 2026-11-16：1.28.35 RootHide Inline / QBDI（研发包）

- RootHide 完整包链接真正的 arm64 / arm64e Dobby 与 QBDI，移除胖包禁用后端的分支；链接前校验请求切片。Dobby/QBDI 固定源码提交、分架构编译，arm64e 开启 QBDI PAC；修正上游 iOS 汇编硬编码 arm64 和静态 Config.h 的架构选择。
- Inline original 在入口补丁激活前 release 发布，thunk acquire 读取并去 PAC；失败后已发布槽位保留。Darwin 写补丁增加有界线程暂停、PC 检查、恢复与写入前重试，拒绝跨页或补丁器自身页；代码生成必须传播写入失败。此机制覆盖枚举快照，不能保证外部新线程或第三方补丁全部静止，仍拒绝硬卸载。
- 跳板不具备完整 unwind 契约，动态命中仅记录直接 LR/SP，报告 direct-caller-only；同步层级使用 callId/parentCallId。内部镜像身份读取保留真实路径，避免自身隐藏策略污染 UUID/RVA 的说明。
- `trace_function` 新增有界 call-owned buffers，复制输入和参数区后回放、返回 afterHex；最多 8 个固定 GPR 参数。明确 replay/contextComplete:false、PAC、retval_valid，超预算结果不当作函数返回值；拒绝已保留 Inline 补丁的入口，软停后也须重启并重新解析。
- Mac 实际汇编/上下文/ABI/journal、纯 C 类型与 Mach-O、更新策略及两种完整包验证通过；Python 离线 8 项通过。原有完整包 CI 门禁保持不变，仍从固定源码构建两份依赖。
- 最终整包在 rootless iPhone X / iOS 15.6 与 RootHide iPhone 11 / iOS 16.2 的快手 14.10.10 分别通过 3 个独立进程代验证：既有 8 组 Agent 自检，加并发 Inline 安装、15 参数 packed stack、软停转发、QBDI 完整/4 指令预算和保留补丁拒绝；每轮 MCP 边界/关联/复杂 ABI 拒绝回归通过。RootHide 自有 fixture 真实覆盖 PACIBSP/PACIZA/BLRAAZ/RETAB。
- 真实 UI 产生的请求：两台各 15 棵完整同步调用树、225 个配对调用、15 次核心 15 参数正常入口/返回；各 15 个 facade 返回逐字匹配本轮 HTTP `__NS_sig3`。两台各独立离线验证 15 HMAC、45 白盒块、15 CRC，一致；按 schema v2 ID/phase/parent 配对，不按时间猜测。
- 清除 Inline 补丁并重新解析地址后，两台从真实 CRC 输入复制 48B 数据及参数区，各完整回放 2487 条 SDK 指令；返回值与已观察结果和独立 zlib CRC 一致，输入区未改变。RootHide 报 pointerAuthentication:true。该结果是受控纯函数 replay，不是原请求 live 指令跟踪或完整签名现场重建。

研发整包已刷入两台，原 scope 保留；最后重启快手清除所有临时补丁，两台 Hook 数 0、全局采集暂停。未发布 Release / APT。细节与协议边界见 [RootHide 后端](ROOTHIDE_NATIVE_BACKENDS.md)。以下旧版本的“RootHide 无后端”仅为当时状态。

## 2026-11-16：1.28.34 P0 结构化事件、调用关联与 ABI 安全（研发包）

- 增加 schema v2、进程代、Hook/调用 ID、entry/leave、同步父调用和单调时间。参数位置、对象、返回值、内存窗口及采集状态放入 `payload`，镜像 UUID/RVA 随 Hook 身份保存；不再依赖 detail 文本配对。
- 新 `get_call` 返回有界保留的调用树与配对/缺失/截断状态；`query_events` 支持上下文精确过滤。默认密码/网络事件采集同步父 ID，网络响应合并保留请求上下文。journal 保存原始代标识，旧记录保留 schema 1。
- 动态 Hook 配置安装前整体验证、发布后不可变；修改状态/执行目标的工具必须传当前 `process_generation`。方法 post 需要固定非变参声明，C post 需要显式固定 GPR ABI；最多 32 参数、256B Darwin 栈转发。void 不猜返回对象，复杂/变参/异常展开 post 拒绝。
- 方法硬卸载核对 IMP 所有权并保留在途状态，退休槽位不复用；Inline 无线程静止机制时拒绝硬卸载。Import 修复缺失符号失败后仍保留未来镜像注册的风险，永久保存注册名并固定解析后的转发目标；不承诺保留逐镜像 interposer 链，必须用真实命中验证覆盖。关键分配器/runtime Hook 拒绝。
- Mac 原生汇编测试通过：15 参数 packed stack、递归/并发、输出/零长度、实际 C 导入命中、配置拒绝、所有权与在途卸载、跨进程 journal/旧格式兼容；类型/段分析、更新策略、两种完整 deb 构建通过。离线 Python 6 项通过。
- 两台授权手机实际 Agent 自检通过上述 8 组能力；两台 MCP 错误参数/过期代/预算/配对测试及复杂 ABI 拒绝通过，拒绝操作未修改 Hook 配置。重启后各检查 5 条恢复事件，确认旧进程代保留。journal 为有界尾部恢复，早期自检调用已淘汰时如实返回 unknown，不承诺保留所有历史调用。
- 快手 14.10.10 正常 UI 操作：rootless / RootHide 各 15 棵完整同步调用树，分别 225 / 150 个配对调用；各 15 组核心 15 参数方法均有入口和正常 leave，两个 bool 的栈偏移为 0/+1、下一对象为 +8，void 返回不可用；30 组 facade 返回全部逐字匹配本轮真实 HTTP `__NS_sig3`。Rootless 原语额外离线验证 15 HMAC、45 白盒块、15 CRC，全部一致；使用 schema v2 ID/phase/payload 配对，没有按线程和时间猜测。
- RootHide 仍无 Inline/QBDI，未把 rootless 原语验证外推为其能力。关联范围是已启用 post 的同步 Hook，异步因果图、完整 native 图、浮点/聚合 post 和异常展开尚不支持。直接 CLI 自检未证实执行，真机通过结论来自实际注入 Agent 的受控自检和真实请求。

整包已安装两台，保留原 scope；未发布 Release / APT。详细协议和可复用验证入口见 [结构化事件 v2](STRUCTURED_EVENTS_V2.md)。

## 2026-11-16：1.28.33 长函数分页与采集阶段修正（研发包）

- 长函数原受每响应 1024 条指令限制，即使给出 65536B 仍截断；用 `next_address` 再请求又会归一到入口。新增 `byte_offset / next_byte_offset / decode_start`：分页起点与真实函数边界分开报告，常量传播限于当前页；无边界信息时拒绝偏移分页。
- `capture_after` 过去仍在入口读输出区，将未初始化内存当 input。现在入口只标 deferred，返回后才按入口指针读 output；长度参数为 0 时不再退回固定长度。安装响应补充实际 `capture_phase` 和阶段说明；Inline post 明确提示尚不转发栈参数。
- 两台已在 1.28.33 验证：6 项只读 MCP 测试，包括真实 45KB 函数跨过 1024 条限制继续分页、最后一页收敛；3 种不支持 post 的安装请求拒绝且 Hook 配置不变；各 10 组方法命中入口 input 为空、返回 output 为预定 8B。Mac 纯 C、updater 策略和两份完整 deb 构建通过。未发布 Release / APT。
- 常规 48 hex sig3 完成独立输入闭环：1.28.32 的 9 条与 1.28.33 的 13 条新样本，均从真实 `path + sig`、SDK 版本材料、独立环境字段、时钟与计数器进行离线计算，与 facade 返回一致；后 13 条均逐字匹配真实 HTTP 参数。离线脚本不连手机、不调用签名 oracle、不执行 App 原生代码。
- 具体计算路径为 HMAC-SHA256 → PKCS#7 → 16B 独立白盒查表块 → CRC32 → 环境/时间/计数封装与逐字节混淆。白盒查表复现不宣称恢复原 AES 密钥；当前材料来自快手 14.10.10。上游 `sig` 的一条 649B MD5 输入已逐字节复算，但未将其推广为任意 HTTP 请求规范化器；另见过的 64 hex 资源预热变体不在这 22 条验证范围中。
- RootHide 完成真实请求、ObjC 活动链和栈参数验证；内部原语与离线复算证据来自具备 Inline 后端的 rootless，不能据此声称 RootHide 已支持 Inline/QBDI。

## 2026-11-16：1.28.32 栈参数与直接调用者验证（研发包）

两台同一授权测试设备已安装整包并现场核对 1.28.32；保留原注入名单。尚未发布 Release / APT。

- 修正 thunk 报给处理器的原始 SP：304B 栈帧应加 `0x130`，旧值 `0xE0` 指向自己的快照。新增命中时 `caller_lr/caller_sp`，可直接定位被回溯栈漏掉的 SDK 调用点。
- 对已知单 GPR 类型方法，按 Darwin ARM64 的自然大小/对齐采集有界栈快照。两台均观察到 15 参数方法的后 9 参：两个 bool 在 SP+0/+1，下一对象在 +8；不把每个 bool 错当成 8B。
- 现有 post 路径不转发调用者栈参数。现在含栈参数或复杂输入 ABI 的 ObjC 方法若请求 `capture_return/capture_after/capture_ret_multi`，安装前明确拒绝；核心 setter 也拒绝启用。未知 C 签名不具有自动 ABI 安全保证，尤其不能对变参函数盲目开 post。
- Mac 24 个类型判定 + 10 个 Darwin 大小/对齐场景、10 个 Mach-O 场景、updater 策略与两份完整 deb 构建通过；两台各通过既有 5 项 MCP 回归及 3 种 post 拒绝/Hook 列表不变检查。首次 selector 测试误用了没有直接引用的 fixture，改用已确认存在的 `setOutput:`；没有放宽断言。
- 1.28.31 提交 `6ec2138` 的 [完整包 CI](https://github.com/decrypthub/IOSDecryptHub/actions/runs/43817252098) 已通过，含重新构建 Dobby/QBDI。

分析验证：rootless 对真实命中捕获的 HMAC-SHA256 输入/输出完成 7 组离线逐字节复算；提取有界查表数据后，21 个白盒块离线一致；7 组分块输出→CRC→24B 签名封装一致。该结果限于当前版本观察到的常规 48 hex 路径；64 hex 资源预热变体、上游请求规范化以及部分环境字段的独立取值验证仍在继续。白盒表驱动复现不等于恢复了原始 AES 密钥。原始数据、表和复算脚本只保存在本机任务目录，不提交公开仓。

## 2026-11-16：1.28.31 双设备协议分析验证（研发包）

按用户授权，在 rootless iPhone X / iOS 15.6 与 RootHide iPhone 11 / iOS 16.2 的快手 14.10.10 上测试；只重启该目标，保留原注入名单。两台运行中 Agent 均已核对为 1.28.31。未发布 Release / APT。

本轮修复：

- ARM64 `TBZ/TBNZ` 的结构化 `target` 原来取到位编号 0/13；现取最后一个立即数，保留寄存器间接跳转的未知目标语义。
- ObjC 方法查询先用 C 字符串过滤 selector，仅对返回页解析类名/符号。rootless 首次全局 selector 查询从实测 40.802s 降到 10.382s；这是一轮设备观察，不作为稳定延迟承诺。
- 能力握手列出实际动态 Hook 和编译后端：rootless 报 Dobby/QBDI，RootHide 当前切片明确 unavailable。
- ObjC Hook 按真实方法声明限定参数：原始 x2–x8 单列；仅声明中的 x2–x7 参数可标作 arg；仅对象类型可作对象描述。浮点/聚合/未知签名不猜参数位置，超出寄存器范围的参数明确未观测。安装时计算元数据，命中线程不查询方法类型。
- Mach-O 分析按段权限与节名识别自定义代码/字符串段，修复仅认标准段名导致的函数边界、selector/string xref 漏查。镜像图返回分离的 `executable_ranges`，地址归属不把段间 DATA/空洞视为代码。

验证：

- Mac `make test-updater` 与 rootless / RootHide 完整 `make deb` 通过；新增纯 C 测试：24 个参数类型、10 个自定义 Mach-O 节/权限/边界场景。
- 两台分别通过 5 项只读 MCP 测试，覆盖 12 类分支机器码、ObjC 查询分页/匹配、实际后端、真实自定义段方法起点与 selector 交叉引用。`symbolicate` 起点为 high；`disassemble_function` 按既有协议将下一入口近似出的函数尾部标 medium，不能混为一个置信度。
- 真机 66 / 45 条新格式方法入口记录检查，未再出现越过真实声明参数数的 arg 标签；15 参数的核心调用明确报告 9 个栈参数未观测。
- 现有离线 Python 用例 6 passed / 29 subtests；设备测试在未显式提供 endpoint 时跳过。

分析进度：两台均抓到 `__NS_sig3` 请求；常规接口观察到 48 hex，资源预热接口另有 64 hex。多条真实请求与签名返回值逐字匹配，活动链已验证到 `KSSignatureDataEncryptor` → `KWSecurity` → `DefaultMatrixImplementation` → `KWSecuritySignature.atlasSignPlus` → `KWOpenSecureSignatureComponent` → 核心 command `0x28b2`。SDK 中存在但零命中的旧分支不作为执行证据。原始请求、标识、密钥候选和捕获数据只保存在本机任务目录，不提交。

尚未完成：安全 SDK 内部各密码原语和纯算法的逐字节闭环；不能把捕获到 facade 返回值当作纯算法还原。QBDI 目前仍是显式 replay，不能用过期对象指针冒充正常请求的 live trace；RootHide 没有 QBDI 后端。本轮未对未知栈参数函数开启返回拦截。

## 2026-11-16：越狱主线归并原公开仓

- 用户决定由 `decrypthub/IOSDecryptHub` 继续研发越狱版，巨魔版保留独立 `IOSDecryptHubTrollStore`；旧 IOSDecryptHubJB 已在迁移核验后删除。用户明确接受旧安装版 Manager 历史版本列表失效，APT 整包更新继续使用原源。
- 原公开主线 `a94a396` 已包含在 JB 开发主线 `ef62acb` 历史中；按祖先关系推进，保留原提交、标签、Star 与 Issues，不重写历史。
- 原 JB 远端 v1.27.6 标签及两份完整 deb 迁至本仓；保留各自 SHA-256 和原发布源码提交。保留旧版 `latest` 指向，不把只有完整 deb 的迁移 Release 推给旧单引擎更新器。
- main 的 1.28.28 源码和此前本地开发提交一并保留；本次不发布 1.28.x 安装包、不更新 APT 索引、不操作手机。
- 官网、源码反馈入口与 Manager 历史版本 API 改指本仓；历史文档继续保留当时仓名，当前归属以本节与 [整合说明](./REPOSITORY_CONSOLIDATION_2026-11-16.md) 为准。
- 用户授权补齐 CI 依赖：先构建 Dobby/QBDI 静态库，再运行原有更新策略与完整包检查；修正 QBDI Config.h 应取 `include-static/QBDI/Config.h` 的旧脚本错误。
- [CI 43802304063](https://github.com/decrypthub/IOSDecryptHub/actions/runs/43802304063) 在 `4e59e48` 全部通过，实际生成并上传 1.28.28 rootless / RootHide 两份验证包。它们仅为 CI 测试产物，未发布 Release、未更新 APT、未安装手机，不代表本轮完成真机验收。

## 2026-10-25：独立工程与手机整包方案

用户决策：巨魔版定型，越狱版独立项目；一个 deb 包含常驻 daemon、手机 UI 和注入引擎，通过 APT 源统一更新；手机可按应用开关注入，UI 参考现有 Android Manager。

已完成：

- 从旧越狱 4858677 导入独立 IOSDecryptHubJB 项目，main 为唯一产品主线，保留引擎源码与提交历史。
- 核对 Android Manager / daemon / scope 代码，落定手机原生 UI 和真实生效状态语义。
- 将 PC 从必需分析中心改为可选客户端，手机 daemon 负责服务与数据。
- 产品、UI、Hook / Trace 设计与开发规则同步更新。
- 上一轮已实测 Mac SSH 和旧引擎 arm64 / arm64e 编译；当前没有新版完整包或设备验收。

尚未实现：

- J0：新版 daemon、Manager、Loader 接入、整包一键构建。
- J1：手机应用目录、scope IPC、开关/生效状态、目标启停。
- J2：本产品正式 APT 源、统一版本、升级与移除交易。
- J3–J5：Inline、出口采集、函数与指令 Trace。

接下来从 J0 开始：先做可安装完整最小包，再按 J1 验证应用 A 开启、B 不受影响、关闭/重启真实生效；不先以独立 dylib 交付新增能力。

## 2026-10-25：统一迁入组织公开维护，补齐旧公开源码发现

- 用户明确不要私有仓。当前仓从个人账号迁入 `decrypthub/IOSDecryptHubJB` 并设为 PUBLIC；巨魔版为 `decrypthub/IOSDecryptHubTrollStore`，官网为 `decrypthub/IOSDecryptHubPage`。
- 组织原有公开 `decrypthub/IOSDecryptHub` 已包含管理器、Loader、一次性 updater、整包脚本和发布链路，并有 v1.27.5 发布。它与本仓历史不同，不强推覆盖；本机加只读参考 `legacy-public/main`，核对提交 a94a396。
- 更正早期判断：“本机未发现并列 JB 仓”不能推断“旧越狱组件不存在”。后续从真实 v1 迁移常驻与整包更新，不从零重复造管理器/打包能力。
- 旧源声明为 `https://ios.decrypthub.com`，旧包 ID 为 `com.iosdecrypthub`；尚需核对线上签名/索引/已有安装和接管方式，本轮不改源、不发包、不操作手机。
- 本轮只迁移公开仓、更新链接与状态记录，不新增运行时功能。

## 2026-10-26：对齐组织正式源码，修正拆分基线

- 用户要求复核线上版本。确认正式 main 为 a94a396、正式 Release v1.27.5；官网三件下载与 Release digest / Git blob 完全一致，原源和包未被覆盖。
- 承认并修正此前基线选择错误：新 JB 从个人引擎仓开始，缺少正式管理器/Loader/updater/打包，且缺 RootHide 变体修复。
- 纳入正式仓历史并原样恢复 v1 组件与自包含 make deb，保留新设计和原测试资料；源码/打包关键路径与正式 Git blob 一致。
- Mac 实测 make deb 同时生成 rootless 和 RootHide 整包，包内检查通过；未装设备、未发布 Release、未更新线上源。
- 巨魔仓继承的 latest Release 是 v1.25.5，下载入口已改回正式 v1.27.5，避免旧产物被当作最新版本。
- 正式发布 workflow 仅保留为参考快照，不触发新发布。后续 J0/J1 是在完整 v1 上改造常驻服务和新版交互，不再从零拼装已存在的组件。
- 完整核验、SHA-256 与限制见 BASELINE_AUDIT_2026-10-26.md。上方早期“仅有引擎、无整包”的状态已被本节替代。

## 2026-10-26：v1.27.6 独立维护更新

- 发布独立完整包，沿用既有包 ID、APT 地址和签名信任，保留 v1.27.5 可用版本。
- 按 deb 架构查询规范 APT 源，rootless 与 RootHide 候选版本隔离；Manager 更新/回退入口交给包管理器。
- 删除 daemon 单引擎下载/替换/交换备份逻辑，拒绝旧 install / rollback 请求；启动脚本忽略遗留 staging，并修复转交请求时误删同路径请求的问题。
- Mac 上验证版本数字排序、架构隔离、格式错误、真实 daemon 拒绝旧请求与引擎不变；双环境完整构建和包内容/签名检查通过。
- 本轮不包含常驻分析 daemon、新 Manager、scope IPC、Inline Hook 或 Trace，尚未进行手机安装、升级、重启或跳转验收。

## 2026-11-13：J3 第一切片 — Inline Hook + QBDI 指令级 Trace（JB 版）

实现（只在越狱版；巨魔版不动）：

- `src/core/dh_thunk.m`：新增 `DH_HOOK_INLINE` 与 `dh_thunk_install_inline`。复用既有 thunk-bank（保存 x0-x8/q0-q7/lr，记录后尾调用原函数蹦床），后端为静态链接的 **Dobby**；支持 `module+symbol` 或绝对地址，地址先经 `vm_region_64` 校验可执行。
- `src/trace/qbdi_trace.m`：静态链接 **QBDI 0.12.2-devel（LLVM 19.1.5）**（iOS/AArch64，iOS 15.0+），一次性 VM + `qbdi_call`，指令/时间双预算；预算在回调里 `QBDI_STOP`，不把截断伪报成 completed。
- MCP 新工具：`hook_inline`（install/软停由 `unhook` 承担）、`trace_function`；`list_hooks` 增 `kind=inline`；`trace_function` 进重活串行队列。
- 安全护栏：拒绝 inline-hook `malloc/calloc/realloc/free/objc_msgSend/objc_retain/...` —— 命中处理器本身会分配 Foundation 对象，hook 分配器会在原序言未完成时重入并打死宿主（实测 engine_shell 直接退出）。
- vendor：`vendor/dobby`（commit 5dfc854，arm64 静态）与 `vendor/qbdi`（0.12.2-devel，arm64 静态 + 头文件），构建脚本 `tools/build_dobby_ios.sh` / `tools/build_qbdi_ios.sh`。`Makefile` 只在 ARCHS 不含 arm64e 时链接这两个库；roothide 胖包可编译，但 `hook_inline/trace_function` 明确返回 unavailable。

真机验证（iPhone X / iPhone10,3 / iOS 15.6 / Dopamine rootless，rootless 1.28.0）：

- `trace_function` 对 `libsystem_kernel.dylib!getpid`：`ok=true`、`retval=0x1e1b`（= 进程 pid）、6 条指令、`stop_reason=completed`；`max_insns=32` 时按 instruction-limit 截断并标记 truncated。
- `hook_inline` 对 `write`：安装成功（`backend=dobby`），一次 `get_stats` 后 **hits=14**，宿主仍能正常响应；`unhook` 后 `enabled=false`、hits 保留、转发透明。
- `hook_inline` 对 `malloc`：明确拒绝并返回原因（`isError=true`），宿主存活。
- 引擎本体经一个 platform CLI 宿主 `dlopen` 验证（8088 正常起、MCP 工具可用）；QBDI/Dobby 各自也有独立 CLI probe 通过。

未完成/限制：

- **设备侧 Loader 注入状态**：本轮多次安装/重装 deb 并手动 respring 后，`IOSDecryptHubLoader` 不再注入第三方 App（旧引擎同样不注入，App 进程存活但 8088 不起），因此上述功能验证走的是「platform CLI dlopen 引擎」而非「Loader 注入 App」。需要设备重新激活越狱/正常 respring 后，用 App 再补一次端到端验收。
- vendor 只有 arm64 切片；arm64e（roothide）需另建 Dobby/QBDI，当前明确 unavailable。
- `trace_function` 是 **replay**：会在调用线程真实执行目标函数一次；只播种 x0-x7，栈/浮点参数不重建；有副作用。
- inline hook 仅入口观测 + 软停，未做安全硬卸载；不做返回值/参数改写。
- 尚未发布到 APT；1.28.0 仅本机构建并装到 iPhone X。

## 2026-11-13：联想 App 真机 hook 实测 + QBDI 冷启动修正

设备/目标：iPhone X（iPhone10,3 / iOS 15.6 / Dopamine rootless）；联想 App 7.4.0（`com.lenovo.LenovoClub`，pid 8129）经 Loader 正常注入，MCP 8088 返回 bundleId=`com.lenovo.LenovoClub`、appName=`联想`。

- inline hook `libsystem_kernel.dylib!write`：安装成功（backend=dobby），App 正常响应；一次 `get_stats` 后 hits=32（更早一轮 716 次），App 持续存活。
- ObjC 方法 hook（swizzle）：`-[JPUSHService applicationDidBecomeActive]`、`-[JPUSHService applicationWillEnterForeground]` 各命中 1 次，App 存活；`-[LCAppDelegate checkUpdate]` 可安装但空闲窗口未命中。
- inline hook 联想自带 framework 代码（`SensorsAnalyticsSDK`、`SocketRocket`、`Reachability` 的方法）：安装成功、App 存活；空闲窗口内未命中，说明 patch 本身对 framework 是安全的。
- **inline hook 联想主二进制代码会触发 App 自身保护**：对 `LCAppDelegate.checkUpdate`、`LCAppDelegate.myAds`、`LenovoIDInlandSDK.leInlandLogout:`（当前进程实时解析的 IMP）装 inline hook 后 10–20 秒内 App 以 SIGILL 退出，即使目标方法从未被调用；崩溃线程停在 mach_msg_trap。对照：SevenFresh 主二进制同方式 inline hook 安装后 20 秒仍稳定，说明不是引擎/Dobby 的通用问题，而是联想主二进制的完整性/反篡改。
- QBDI trace 在真实 App 进程内可用，但**首次调用有 JIT 冷启动**：`max_ms=800` 时 `getpid` 只记录 1 条就 time-limit；同一进程随后 `max_ms=5000` 时 6 条 completed、retval=pid（8129）、65ms；`getuid` 4 条 completed、25ms。默认 `max_ms` 已由 1000 提高到 3000，并在 `time_limit && count<=3` 时返回「QBDI cold start，建议重试」的 warning。

结论：真实 App 内的 inline hook（系统函数、App 自带 framework）和 ObjC 方法 hook 已可用；联想主二进制 inline 被其自身完整性保护拦下，是否做反检测绕过属于产品决策，当前不静默假装成功。

## 2026-11-13：学习通 inline hook 对照

目标：学习通（`com.ssreader.ChaoXingStudy`，pid 9364，iPhone X / iOS 15.6 / rootless 1.28.1）。

- inline hook `libsystem_kernel.dylib!write`：安装成功，命中数逐步到 2432；`trace_function getpid` 默认预算 6 条 completed、`retval=0x2494`（=pid 9364）、7ms。
- **学习通主二进制 inline 可用**：对 `-[AppDelegate extDotInfoInAdInfo:]`（从未调用的方法）安装后 20 秒 App 仍存活、hits=0；再对 `-[AppDelegate nbs_applicationDidBecomeActive:]`、`-[AppDelegate nbs_applicationWillEnterForeground:]` 安装 inline hook，经 Settings/学习通前后台切换各命中 1 次，App 存活 2 分 30 秒。
- 对照结论：同一种 Dobby inline 在主二进制上，学习通稳定、联想 SIGILL；联想是自身完整性/反篡改，不是引擎或 Dobby 的通用缺陷。
- 测试后已 unhook 全部 slot（enabled=false，patch 保留），学习通进程未重启。

## 2026-11-13：Inline / Method 硬卸载与同目标重装（1.28.2）

- 槽位从 128 扩到 **256**；同一目标已有 active inline hook 时再次安装直接报错（不再叠一层 hook）。
- `unhook` 默认仍是软停；`hard:true` 才是硬卸载：
  - **inline**：安装前保存目标入口 32B 原始字节；DobbyHook 成功后再保存 patched 字节。硬停用 `DobbyCodePatch` 写回原始字节，**不调用 `DobbyDestroy`**——后者会释放 Dobby 原函数蹦床，而在途线程可能已经进入 thunk 并即将 `br` 到该蹦床，保留蹦床避免 use-after-free。槽位标记 retired。
  - **method**：把 IMP 恢复成安装前保存的原 IMP，槽位 retired。
  - **import (fishhook)**：不支持硬停，返回 -5，保持软停（没有安全的 GOT 反向恢复路径）。
- **同一目标重装不消耗新槽**：
  - inline 先读当前入口字节，必须与保存的原始字节一致，才用 `DobbyCodePatch` 重新写回 patched 字节并复用原槽位/原蹦床；字节被别人改过则拒绝，避免把别人的 patch 盖掉。
  - method 要求当前 IMP 仍等于原 IMP，才复用 retired 槽位；否则走新槽。
- 槽位仍不回收给**别的**目标（在途线程可能还持有旧 thunk 的地址），Dobby 蹦床按 hook 次数有界泄漏。准确语义是“同目标可反复装载/硬卸载”，不是“无限槽位回收”。
- 真机（学习通，rootless 1.28.2，pid 10746）：
  - `write` inline slot0 hits=98 → `hard:true` 返回 `restored=true, retired=true`，hits 冻结在 98；重装同目标复用 slot0，hits 升到 123；重复安装返回 `already inline-hooked at slot 0`。
  - `-[AppDelegate setupCXLaunchAd]` method slot0 → hard 返回 `restored=true, retired=true` → 重装复用 slot0；重复 method hook 返回 `already method-hooked`。
  - 全程 App 存活。





## 2026-11-13：capture_return（返回值记录）与七鲜 jdgs 实战

七鲜（`com.xstore.sevenFresh`，RN/Hermes）的请求头 `jdgs` 是每请求变化的 JSON，由 `JDGS_pentane` 生成。用本插件在真机上钉死了生成点，并在此过程中补上一个能力缺口。

### 新增能力：`capture_return`

`hook_import` / `hook_method` / `hook_inline` 新增 `capture_return: true`：

- 该槽位从「尾调用」改为 **post 路径**：先 `blr` 原函数，保存 x0/x1/q0-q3，调用 `dh_thunk_post_handler` 记录一条带 `ret=` 的事件，再把返回值原样交回调用者。
- 返回对象会反引用：`NSData` → 前 64 字节 hex、`NSString` → 文本（上限放宽到 4000 字符）、其它 → `description`。
- 代价明确：这一层栈帧要留到原函数返回（不再是尾调用），所以只对付费槽位启用，默认关闭。
- 汇编实现要点：post 分支必须用**局部标号**（`1:`），不能 `cbnz` 到外部符号（汇编器拒绝跨符号条件跳转）。

### 实测（iPhone X / iOS 15.6 / 1.28.4 / 七鲜 pid 12501）

```
-[JDGS_pentane signWithUrlString:contentType:method:bodyData:uppercaseBD:] return
  ret = { jdgs = "{\"b1\":\"486612aa-...\",\"b2\":\"3.0.55_1\",\"b3\":\"3.0\",
                  \"b4\":\"<716 base64 字符>\",\"b5\":\"<64 hex>\",\"b7\":\"<ms>\",\"b6\":\"<64 hex>\"}"; }

-[JDGS_pentane _doSha256:] return
  ret = NSString(64) 6668d13f...018efe
```

结论：`jdgs` 就是这个方法返回的 NSDictionary 里的 `jdgs` 键，不是拼在 header 层的。

### 顺带修掉的可用性缺陷

返回值/描述的截断上限原来是 200/300 字符，jdgs 有 700+ 字符会被切掉关键字段；已放宽到 4000（事件 detail 与 journal 的 8KB 上限仍生效）。

### 未解决（下一步）

b4（base64 解码后 537 字节，非 16 倍数）/ b5 / b6 的构造仍未还原：已排除 46 种单/双/三字段 SHA256 组合、以及用 CCCrypt 抓到的 16B key 做 HMAC。最可能依赖 `JDGS_pentane` 的 `svrtk`/`umidT`/`pwdTable`/`appkey` 等属性，需要 hook 这些 getter 的返回值继续追。
## 2026-11-13 夜间：objc_call oracle 与重复 hook 修复（1.28.9 → 1.28.15）

### 新增工具
| 工具 | 用途 |
|---|---|
| `objc_call` | 直接调用 ObjC 方法并把签名函数变成 oracle。参数按 NSString 编组，`{"$intptr":0}` 传 int32 出参地址（结果回读在 `out_params`）。`class_method:true` 走 +method |
| `objc_dump_ivars` | 沿完整父类链读 ivar（owner/name/type/offset/value/raw_u64），支持 `class`+`shared:true` |
| `objc_export_data` | 把 NSData/NSString ivar 写到 app `Documents/<name>.bin`，便于 scp 取大块数据 |

### capture_after
`capture_ptr_arg` 指向的出参缓冲只有在**函数返回后**才有效（CCHmac 摘要、CCCrypt 密文）。
新增 `capture_after` 标志自动切到 post 路径，在 handler 里读该缓冲并写进 `outputHex`/detail。

### 修掉的三个真 bug
1. **重复 hook_import 会让旧槽位永久 0 命中**：fishhook 按符号改 GOT，再装一次会把 GOT
   指向新槽位，旧槽位还留在 `list_hooks` 里看着像装好了。现在检测到已装就返回 -3，
   MCP 层改成**复用已有槽位**并在回复里带 `reused:true`。
2. **`g_dh_thunk_orig` 残留导致假成功**：dylib 在同进程被 reload 后，上一代的值还在，
   `rebind_symbols` 失败也会被当成成功。现在 rebind 前先清零。
3. `hook_method` 的 +method 解析：元类优先 → `class_getClassMethod` → 扫方法列表。

### 踩到的坑（重要）
**`hook_method` 的 class method 参数名是 `classMethod`（驼峰），`objc_call` 用的是
`class_method`（下划线）。** 传错不报错，只会被当成 instance 语义，返回
"class 'X' or its instance method 'Y' not found"——看起来像类方法不存在。
这个坑让整轮排查里所有下游 inline hook 都是 0 命中，误判成「函数没被调用」。
## 2026-11-13 深夜：复审发现的 blocker（已修，真机验证）

`objc_call` 的 `{"$intptr":N}` 在 ARC 下 **100% 崩宿主**：`argv[]` 默认是 `__strong`，
把栈上 `int` 的地址当 `id` 赋值会触发 `objc_storeStrong` → retain 读 isa → SIGSEGV，
崩在赋值语句本身，根本走不到方法调用。改成 `__unsafe_unretained` 后真机验证通过
（传 `{"$intptr":0}` 正常返回 jdgs JSON，`out_params` 回读到 `arg1_int=0`）。
教训：把「不是对象的指针」伪装成 `id` 传参，在 ARC 下是崩溃而不是警告。

`capture_after` 原先从**返回后**的寄存器快照取 `ptr_arg`，而 x0 此时已被返回值覆盖：
`ptr_arg=0` 时读到 0 → 恒失效；函数返回指针时会把返回值当出参缓冲，抓到完全无关的
内存并当成证据上报（假数据比失败更难发现）。现在 trampoline 在 `blr` 之前把入口
`x0..x8` 另存到 `[sp,#0xE0]`，post handler 用它取 ptr/len。

顺带修的：
- `hook_import` 重复符号改由 core 返回 `-(slot+10)` 精确带出槽位（原来 MCP 层用
  `strncmp` 前缀匹配，查 `CCHmac` 会命中 `CCHmacInit` 的槽位，静默改错 hook）
- 删掉 `hook_method` 里对 Swift 类恒无效的第三级兜底（扫元类继承链 == 重实现
  `class_getInstanceMethod`，找不到任何新东西）
- `capture_after` 缺 `capture_memory` 时直接报错（原为悬空语义、静默无效），
  且 MCP 层把 `capture_memory` 提到 `capture_after` 之前设置
- `capture_multi` 语法非法时返回错误，不再静默降级
- `objc_call` 参数上限 8 → 6（switch 只实现到 6）
## 2026-11-13 深夜：第二轮复审（capture_multi）的 blocker

`hook_import` 的**首次安装**路径只声明了 `capMulti`，从没调用 `dh_thunk_set_capture_multi`，
但回包照样显示 `capture_multi` —— 用户以为配好了，slot 里其实还是空串，handler 永远不进
多窗口分支，一条 `win` 都产不出来。`hook_import` 是抓静态加密库 key 的主力路径，
这条**假成功**会让分析员基于「没有 win 输出」得出错误结论。

同轮修掉的：
- `%@` 传 `char[96]` 是未定义行为（`clang -Wformat` 会报），改 `%s`。触发条件是所有窗口
  都读失败，排查期很常见，原来会崩在宿主 App 的 hook 线程上。
- 三处 `capMulti = nil` 改为返回错误；复用分支补 `capture_multi` 回显。
- `dh_thunk_list` 回填 `capture_multi`，`list_hooks` 输出它 —— 否则用户没有任何事后
  自查手段，这也是上面假成功能漏过去的原因。
- 新增 `dh_thunk_abort_install`：参数校验失败时回收槽位。原来只 `disable`，槽位会以
  「名字是旧 label、配置是新参数」的混合状态留在表里。
- `capture_multi` 写入端加 shadow + 原子 `ready` 标志：它是普通 `char[96]` 不是 `_Atomic`，
  MCP 线程写、hook 线程读，无锁会读到写了一半的混合串并抓错寄存器。
- 多窗口 hex 改查表 + `stringWithCharacters` 一次成串：逐字节 `appendFormat` 在热函数上
  是几万次格式化调用，会把命中耗时拉到毫秒级、改变目标时序。

验收（iPhone X 真机）：非法规格 `x9:64` 明确报错且不留槽位；合法 `x3:32,x5:64` 回显一致、
`list_hooks` 可见；触发后事件里有完整 `win x3 = HELLO` 与 `win x5 = 配置对象`。
## 2026-11-13 深夜：第三轮复审（abort_install）的 blocker

`dh_thunk_abort_install` 回收槽位时只清了槽位表，**没撤销目标上的跳转/IMP/GOT**，
还把 `g_next_slot` 回退让索引立刻被复用：
- import：GOT 仍指向 `thunk[slot]`，而 `install_import` 会先把 `g_dh_thunk_orig[slot]`
  置 NULL，窗口内旧符号一被调用就是 `br NULL` → SIGSEGV
- inline：`used=0` 让 `dh_thunk_uninstall` 永远拒绝该槽，补丁永久不可卸载
- method：IMP 仍是 thunk，`used=0` 使复用检测失效，重新 hook 同 selector 会把
  当前 IMP(=thunk) 记成 orig → 无限递归

**打错一个参数就能触发进程级内存安全事件。**

改成「校验前置」：新增纯函数 `dh_thunk_validate_capture_multi`，在分配槽位**之前**
先校验，不过就根本不装。`abort_install` 整个删掉 —— 不需要撤销，就没有漏撤销。

同轮修：
- 复用分支失败时不再 `dh_thunk_disable`（原来会把原本正常的 hook 永久停掉，
  且没有任何一处把 `enabled` 置回 1，最终还 `return ok`）
- `capture_multi` 的 `ready` 改 seqlock 语义（1=可读, 2=写作中），读取端前后各读一次；
  删掉没有并发保护价值的 shadow 字段
- `'\\0'` 是两个反斜杠的多字符常量（值 0x5C30 截断成 `'0'`），会把 `"x0:64"` 清成
  `"00:64"`（仍是合法规格）；改成 `0`
- `install_method` 补齐 capture 配置初始化
- `dh_thunk_list` 回填 `capture_multi` 时先看 `ready`
- 超长（>=96B）与语法错分开报错

真机验收（1.28.23）：`"x9:64"` 在分配前被拒且不留槽位；20 段规格报「过长 119 字节,
上限 95」；`"x3:32,x5:64"` 回显一致且 `list_hooks` 可见；触发后事件有完整 `win x3`/`win x5`。

### 一个工具坑
用 PowerShell 批量改代码时，双引号字符串里的 `` `r`n `` 在某些拼接上下文不会展开，
会把整段多行代码压成**一行字面量**（本次因此让 `dh_thunk_list` 的回填逻辑变成一句
无效注释，`list_hooks` 显示空串）。改完必须回读目标行确认，别只看写入成功。

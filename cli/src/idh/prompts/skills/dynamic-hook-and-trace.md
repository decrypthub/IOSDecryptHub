# 动态 Hook 与 QBDI 原调用现场 Trace

适用场景：被动捕获不足以看清私有 C/C++/ObjC 函数入参、返回值、内存缓冲或内部执行指令流时，按最小侵入原则逐级升级观测手段。

## 1. 严格按侵入度从低到高选择手段

1. **导入符号优先（`hook_import`）**：目标符号在 `list_imports` 中时优先使用（fishhook，开销低、无代码页改写），支持 `capture_memory` 在返回前拷贝缓冲区。
2. **ObjC 方法次之（`hook_method`）**：先用 `find_objc_methods` / `objc_resolve_imp` 确认类与选择器，再挂方法 Hook 查看 `self`、`arg` 与返回值。
3. **Inline Hook（`hook_inline`）**：仅在静态链接函数或无导入表入口时使用；必须绑定当前 `bundleId` + `processGeneration`，先用 `disassemble_function` 核对真实函数入口与指令长度。
4. **QBDI 原调用现场 Trace（`trace_live_arm` / `trace_live_read` / `trace_live_cancel`）**：用于需要观察白盒/混淆/自研算法内部寄存器与指令流的极少数核心函数。

> 所有装 Hook、启 Trace 均为状态修改操作，必须在用户明确意图下传 `allow_mutation=true`，且先用 `idh_list_capabilities(detail:"full")` 核对当前设备的真实参数 schema。

## 2. 安装前核对与防误伤

- 先调用 `get_capabilities` / `get_capture_coverage` 与 `list_hooks` 确认当前进程支持该后端且未重复挂钩。
- 避免对极高频底层基础函数（如全局 `malloc` / `objc_msgSend`）无过滤挂重型 Hook 或全量 Trace，否则会迅速打满事件预算或拖慢宿主进程。
- **线程池 / GCD 队列降噪**：给高频 Hook 配置命中期过滤参数 `exclude_main_thread: true`、`thread_name` 或 `exclude_thread_name`（在 `libunwind` 栈回溯与 `max_hits` 计数**之前**生效，命中计入 `filtered_hits`，极大降低多线程池开销）；事后排查可用 `query_events(group_by_thread: true)` 查看按线程/GCD 队列族聚合的 `thread_pools`。
- **VMP / 混淆函数 16 字节入口防护**：`hook_inline` 与 `trace_live_arm` 会在安装前预检入口 16 字节内的 PC 相对字面量、内联 `UDF`/数据表以及读取 `x30` 的调度器模式，命中高危特征时会主动拒绝以免破坏目标进程；仅在确认安全时显式传 `allow_vmp_hazard: true` 覆盖。
- **`objc_call` 主动调用类型安全**：非纯字符串参数须使用标准 typed descriptor（`{"type":"int|uint|bool|float|double|string|cstr|data|pointer|object|handle|sel|class|block|null","value":...}`）；裸字符串仅可绑定 `NSString`/`char*`/`Class`，不可冒充原始指针 `^`。
- 使用 `trace_live_arm` 时明确设置合理的指令/记录预算，命中读取后及时确认是否需要 `trace_live_cancel`。
- 对原生栈展开有特殊需求时，可先查 `get_unwind_state`，不要把异常展开/longjmp 视为 QBDI 透明支持路径。
- 当目标进程拒绝注入或只读观察即可满足需求时，优先使用 Mode-0 进程外设备操作（`oop_memory_read`、`oop_scan_crypto`、`oop_sample_threads`、`oop_hw_watch`）。

## 3. 读取结果与善后清理

1. 用 `wait_events` / `query_events` / `get_call` / `get_event` 读取结构化命中记录，确认入参、返回与 `caller`：
   - **`capture_return` 的 `payload.returnValue` 结构示例**：
     - 标量/指针返回：`{"value": "0x1", "type": "Q", "requested": true, "available": true}`
     - ObjC 对象返回：额外包含 `"object": {"class": "NSData", "byteLength": 32, "hex": "...", "truncated": false}`
   - **`capture_memory` / `capture_multi`**：事件 `detail` 与 `eventContext` 会直接回显 `captureLogicalLength` / `captureCapturedLength` / `captureTruncated`；`get_event` 的 `payload.memory[]` 包含 `hex`、`asciiPreview` 与有效 UTF-8 时的 `utf8Preview`。入口 `capture_multi` 支持 `x0`–`x28`（禁止 `x29`/`x30`）；已装槽位可用 `update_slot` + `capture_memory.max_bytes`（上限 65536）原地热调。
   - **共享缓存与 ASLR 防护**：对 `libsystem` 等 dyld 共享缓存函数用裸 `addr` 挂 `hook_inline` 需传 `allow_external_image: true`（或直接用 `symbol`）；跨重启优先传 `image` + `vmaddr`/`rva`（或配 `expected_symbol`/`image_uuid` 防 ASLR 错挂）。
2. **多跳指针与批处理探索（减少往返、避免退回外部脚本）**：
   - 需要顺着对象/结构体多跳解引用读取字段时，直接调用 `idh_read_memory_chain`（支持绝对地址或 ASLR 安全 `main+0x...` / `image+0x...`、最多 8 跳偏移、自动剥离 ARM64e PAC 位，并返回每跳指针与最终 `hex`/`asciiPreview`/`u32`/`u64`/`cString`）。
   - 需要一次完成多个只读查符号/读内存或批量装 Hook 时，使用 `idh_batch_operations`（单往返顺序执行 1..16 步，保持全部 `allow_mutation` 门禁与进程代绑定）。
3. `trace_live_read` 拉取原线程 Trace 记录时，同时检查预算截断标志与错误字段，不能把截断样本写成“完整执行路径”。
4. 分析完成后，主动提示用户是否执行 `unhook` / `trace_live_cancel` 清理临时钩子（注意 `hook_inline` 软停仅停止记录、不还原 16 字节入口补丁，彻底清除需 `relaunch_app`）。

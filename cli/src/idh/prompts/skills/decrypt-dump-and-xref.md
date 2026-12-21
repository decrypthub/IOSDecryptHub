# 应用砸壳（Mach-O Dump）与静态 Xref 定位

适用场景：需要把 App 内核已解密的 Mach-O 脱壳供离线静态分析（IDA / Ghidra / Binary Ninja），或直接在运行时进程内做字符串、Selector、函数交叉引用定位。

## 1. 先盘点镜像与加密状态

1. 调用 `list_loaded_images` 与 `get_macho_info`，确认目标主程序及 App Bundle 内的动态库（Framework）列表、基址与 `cryptid` 加密状态。
2. 注意边界：`get_macho_info` 与砸壳仅覆盖当前进程已加载的 App Bundle 64 位 Mach-O 镜像；独立 Extension（`PlugIns/*.appex`）属于独立进程，需单独注入。

## 2. 按需触发脱壳任务

1. 脱壳属于状态修改与磁盘产物操作，经用户明确确认后调用 `start_dump`（`allow_mutation=true`），随后轮询 `dump_status` 直到完成或报错。
2. 核对输出产物路径、校验状态与文件大小，不要在 `dump_status` 未就绪时引用残缺文件。

## 3. 进程内静态定位与完整扫描原则

无需等离线 IDA 导入，即可直接在当前进程内组合以下只读能力快速缩小函数范围：
- `find_string_refs`：从明文常量、错误提示、URL 路径、协议字段反查引用指令；
- `find_selector_refs` / `find_objc_methods`：从 ObjC 方法名定位调用方与实现 IMP；
- `find_function_refs` / `find_xrefs`：追踪函数地址的直接调用点；
- `disassemble_function` / `analyze_function`：还原函数控制流与字面量引用。

**关键约束（防漏扫）**：
- 上述扫描接口均为分页有界扫描；只要返回元数据中 `scan.coverage_complete` 为 `false` 且 `scan.has_more` 为 `true`，**必须沿着 `scan.next_scan_offset` 翻页扫描完毕**，才能声称“未找到引用”。
- 反汇编函数入口以 `disassemble_function.resolved_start` 或符号表/函数表为准，不要仅凭序言字节猜测函数起点。

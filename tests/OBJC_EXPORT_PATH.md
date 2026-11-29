# objc_export_data：已选持久目录与原子不覆盖

此夹具用于复现并修正 RootHide 上真实发生的 Documents 写权限错误；
它不是旧协议兼容层，也不改变 logger 的路径选择、历史记录或权限。

## 生产路径

`tool_objc_export_data` 保留 KVC 取值、NSData 原字节/NSString UTF-8、
filename basename 净化、bytes 和最多 64B head_hex。
输出目录直接取 `DHLogStore.shared.pipelineStats.persistence.directory`，
只在其下建立 `exports/<DHProcessGeneration()>/`。不会重新发现 Documents、
Application Support 或临时目录，不重建消失的已选根目录，不修改任何已有权限。
缺失/只读/非目录/受阻 exports 均返回明确 `operation_failed`。

最终文件必须是新名字：已有普通文件、目录或符号链接均不覆盖。
每次用同目录下私有 `mkdtemp` staging，保留 `NSDataWritingAtomic` 完整写入，
再以 Darwin `renamex_np(..., RENAME_EXCL)` 原子、独占发布。失败只清理本次
staging，不修改原始 buffer，也不删除已有导出或 logger 文件。API 成功后返回
真实 path；调用者必须使用该值，不能预设 Documents。
只有路径位于当前 `NSHomeDirectory()` 下、既有 `dh_files_resolve_file` 确认能解析，
且 `(st_dev, st_ino)` 与真实导出文件一致时，才附 `relativePath` 供既有进程资源下载。
显式 `DH_LOG_DIR` 在允许根之外时只返回 absolute path，note 明确没有可用的
file-resource relativePath；不会伪造相对路径或放宽 `dh_files` 的边界。

## 可执行检查

在非 root 的 macOS 源码树执行（无第三方依赖）：

```sh
python3 -B tests/objc_export_path_test.py --artifacts "$(mktemp -d /tmp/idh-export-test.XXXXXXXX)"
```

测试原样抽取生产 `tool_ok`、`tool_err`、`DHProcessGeneration` 及 export
helpers/handler，记录源码 SHA；编译真实 `log_store.m` 和 `dh_files.m`。只将目录发现和 bundle
ID 映射到 fixture 自有的新目录；无伪造 persistence、无替代 export 实现。
与导出无关的 capture/noise/unwind adapter 是隔离 stub。
文件 I/O、权限错误、Foundation 原子写入、Darwin exclusive rename 都是真实系统调用。

检查 preferred、真实 fallback（包括已有历史）、未发现/消失/非目录/只读根目录，
exports 和 generation 阻塞/符号链接、同名文件/符号链接、路径名/默认扩展名/
Unicode/NUL、NSData/NSString/空数据/大于 64B 的数据、8 次并发同名仅一个完整成功。
每个场景比较原始 28B 和三个真实持久记录文件字节，检查 logger persistence/
计数未改变（RSS 属正常变化的进程指标，不作相等断言），记录实际 generation
及导出 SHA。测试的 chmod/seed 只针对新建 fixture 目录，绝非用户 Documents。
preferred/Library fallback 的 relativePath 必须经真实 `dh_files_resolve_file` 读到
同一完整字节；显式外部持久根必须不返回伪造 relativePath。本夹具不启动 HTTP
或 daemon，不把本进程 resolver 成功冒称带 source/PID/generation 的 IPC 下载通过。

## 真机复核与清理边界

Mac 通过只证明上述实际生产函数、持久目录选择和 macOS I/O 路径；iOS 双架构
编译不证明 RootHide sandbox/签名/设备链路通过。原 148 permission FAIL 不能覆盖。
统一新完整包由主执行者部署后，仍需对同一个强持有自有 28B 输入调用公开
`objc_export_data`，核验返回路径属于当时实际 persistence 和 generation、
落盘 28B/head_hex/SHA 一致；第二次相同 name 应明确失败且原文件不变。
不得读用户对象、Keychain，或为测试 chmod Documents/改 scope。

夹具进程退出后，仅删除它自己的 mktemp 证据目录；如需保留命令/结果则先归档。
设备导出只清理由这次 receipt 确认的自有 generation 下、唯一 name 的文件，
不递归清除历史 exports 或日志。设备和 UI 操作仍由主执行者独占。

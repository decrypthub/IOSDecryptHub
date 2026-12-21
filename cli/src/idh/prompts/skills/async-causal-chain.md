# 异步调用链追踪（GCD / NSOperation / Swift Task）

适用场景：网络请求在后台线程发出，但签名或加密计算发生在更早的业务队列、Timer、NSOperation 或 Swift Concurrency Task 中，单纯同步调用栈已断开。

## 1. 先确认异步能力状态与边界

1. 调用 `get_flow_state`、`get_dispatch_entry_state`、`get_operation_state`、`get_timer_state` 与 `get_swift_state` 查看当前进程哪些异步观察面处于开启状态。
2. 默认情况下部分高开销异步观察（如 Swift Task / 定向窗口）处于关闭状态；开启前需用户确认并传 `allow_mutation=true`，调用 `configure_async_capture`、`configure_dispatch_entry` 或 `configure_swift_capture` 仅开启当前分析需要的定向窗口，不要无界全开。

## 2. 证据收集与因果边核对

1. 触发目标业务后，分别拉取：
   - GCD / 队列任务：`get_async_tasks`、`get_async_registrations`
   - Swift 并发任务：`get_swift_tasks`、`get_swift_events`
   - 流程诊断与丢弃计数：`get_flow_diagnostics`
2. 同时用 `query_events` / `get_call` 核对原始函数/加解密/网络事件。
3. **严格遵守证据分级**：
   - 只有同时具备明确的提交/入队记录与实际执行关联的边，才可报告为“已验证异步因果链”；
   - 若 `get_flow_diagnostics` 显示窗口预算耗尽、事件丢失，或存在重复/直接执行歧义，必须如实标为 `unresolved`，**绝不能凭队列名称或地址巧合硬连父子关系**。

## 3. 缩小窗口以消除背压丢失

- 如果大流量场景（如视频/首屏加载）导致普通日志队列挤掉原始回调证据，优先用 `set_app_settings`（经用户确认）缩小捕获分类到目标相关类别，并开启短窗口定向采集，再分批导出验证。
- 验证完毕后恢复原有异步采集开关与配置。

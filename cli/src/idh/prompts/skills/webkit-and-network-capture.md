# WebKit 与网络层取证排查

适用场景：目标业务运行在混合 H5 / `WKWebView` 内，或者原生网络层出现“抓不到请求 / 密文来源不明 / 走了自定义网络栈”的情况。

## 1. 先检查捕获覆盖面，区分“未命中”与“盲区”

1. 调用 `get_stats` 与 `get_capture_coverage` 检查网络与加密 Hook 的实际就绪状态与 `blind_spots`。
2. 用 `query_events`（网络分类）按域名/路径关键字过滤，确认请求是否已通过 `NSURLSession` / `CFNetwork` / BSD socket 层被捕获。
3. 若抓到了 HTTP/HTTPS 流量但缺少加密事件，转用 `signature-and-token-recovery` 与 `static-linked-crypto`；若连网络事件本身都缺失，检查 App 是否使用自研网络栈（如 QUIC/Cronet/裸 socket + 静态 BoringSSL）。

## 2. WebKit 主动探针（仅当前进程有效）

1. 先调用 `get_webkit_probe` 查看当前进程 WebKit 主动脚本探针状态与域名规则。
2. 探针默认关闭且**仅作用于当前进程代际**（App 退出自动失效，不会持久化改写用户配置）。
3. 经用户明确同意后，调用 `set_webkit_probe`（`allow_mutation=true`），显式限定目标域名 allowlist（不要无限制放开全域名），再让用户刷新或操作 WebView 页面。
4. 观察到的 JS 桥接调用、请求与控制台事件会附带文档 URL；分析完成后及时用 `set_webkit_probe` 关闭探针。

## 3. 关联原生与 H5 边界

- 常见模式是 H5 通过 `WKScriptMessageHandler` / 自定义 Scheme 把待签名参数交给原生侧计算，再由原生或 JS 发请求。
- 先从 WebKit 探针确认 JS 侧入参与桥接名，再用 `find_string_refs` / `find_objc_methods` 定位原生处理类并挂 `hook_method`，即可把 H5 业务与原生加密实现完整串起来。

# 自有App内loopback测试接缝（不是LAN验收）

仅把`network_loopback_fixture.m`与`network_owned_fixture.m`正常链接进明确授权的自有
测试helper。没有自动运行、Agent装载、App重签、权限/entitlement/sandbox变化；只bind
AF_INET `127.0.0.1:0`随机端口。没有外部host参数，不代理、转发或访问任何外部资源。

原有LAN失败证据（如iOS15的NSURLError-1009）保留不变。loopback成功只证明同App自有
loopback I/O/消息观测，不代替真实LAN，不用它绕过系统局域网隐私授权。

## 入口

`IDHNetworkOwnedFixture`新增category类方法：

- `startLoopbackFixture`：无参数，立即返回`started/requestToken`；utility队列自行启动
  随机loopback echo后调用原`IDHNetworkRunOwnedFixture`完整矩阵。
- `loopbackFixtureResult`：查看idle/running/complete；完整文本可能超过objc_call描述
  上限，不能拿截断文本当最终回执。
- `loopbackFixtureResultData`：完整JSON NSData，用现有`objc_export_data`导出原字节。

结果含原始`receipt`、`serverEvents`、`serverStopped`以及明确的
`transport=own-app-loopback-only; not LAN acceptance`。必须确认`serverStopped=true`；
停止会关闭本helper listener和自身客户端并有界等待处理队列，不触其他进程/服务。

echo仅处理合成fixture的HTTP fixed/chunked（2MiB上限）、307新流、cancel/drop、WS
text/binary/empty/large/ping/close/drop；事件最多128条。任何socket失败原样回执，不修改
系统网络权限或强行改成别的地址。

## 构建与主机复核

```sh
xcrun --sdk iphoneos clang -dynamiclib -arch ARCH -isysroot "$SDK" \
  -miphoneos-version-min=15.0 -fobjc-arc -fblocks -Wno-deprecated-declarations \
  -Wl,-no_fixup_chains -framework Foundation \
  tests/network_owned_fixture.m tests/network_loopback_fixture.m \
  -o OWNED_TEST_HELPER.dylib
```

签名/装载只用parent既有的授权helper流程，不重签宿主App。
真实macOS复核（生产ObjC方法+生产fishhook，不等于iOS真机）：

```sh
xcrun --sdk macosx clang -DDH_NETWORK_REAL_REBIND=1 -std=gnu11 -fobjc-arc -fblocks \
 -Wno-incomplete-implementation -Wno-deprecated-declarations \
 -Isrc/core -Isrc/hooks/behavior -Itests -framework Foundation -framework Security \
 src/core/dh_capture.c src/core/dh_capture_bindings.c src/core/fishhook.c \
 tests/network_loopback_runtime_test.m tests/network_owned_fixture.m \
 tests/network_loopback_fixture.m -o build/own_app_loopback
build/own_app_loopback FRESH_OUTPUT.json
```

已观察Mac原样输出：`OWN_APP_LOOPBACK_IO PASS serverStopped=true events=21`，exit0；
iOS arm64/arm64e仅语法通过，真实iOS15运行由parent独立执行。

## 严格对账

将导出JSON的`serverEvents`逐行JSON写成新JSONL（不改内容），把同次token的完整Agent
详情导出，运行`network_capture_receipt_check.py`。它现在按生产messageId排序且拒绝非法
或重复ID；不接受仅握手/列表摘要。流式采集若仍not-observed必须保留红灯，不因自有
server与NSURLSession I/O成功而宣称HTTPBodyStream已修复。

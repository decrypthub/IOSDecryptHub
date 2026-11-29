# LAN 网络采集自有 fixture（不等于真机已通过）

## 范围

- `hook_network.m` 包含两个新本地 helper；无需新增生产编译单元或修改 Makefile。
- 不预读、重建、替换 HTTPBodyStream，不改 delegate、调度、TLS/PAC、App 权限。
- 只旁观原 `read:maxLength:` / 已实际重绑定的 `CFReadStreamRead` 返回字节。私有或零拷贝读路径没有命中时明确 `not-observed`，不能当空请求体。
- 每个 task 最多保留最近 4 个 attempt，每个 16 KiB；input 只放最新 attempt，不串接重试请求。metadata 保留真实 observedBytes / EOF / error / truncation / dropped attempts / ambiguous shared stream / capture epoch 中断。
- 已 EOF/close/error 的同一个原 stream 被重新 open 时另起 attempt；重复 open 尚在活动的流不误判重试。只观测 App/系统实际发生的 open，不主动打开流。CFReadStreamOpen/Close 也只原样转发和旁观。
- WebSocket 以真实 send/receive/ping completion 记录成功或错误；握手独立。保留 text/binary、空消息、截断、taskIdentifier/URL/具体类来源。nil completion 原样传递，只记 `attempt/unknown`。
- 动态类方法槽只保存安装成功的真实原 IMP，容量 48；没有 placeholder readiness。实例流观测绑定最多 8 个 owner，超过显式 `observerLimit`。一个流被并发 task 共享时关联不明，不把字节宣称属于某个 task。

## 本机实跑（仅 host / 结构门禁）

```powershell
python X:/Project/github/DecryptHub-all/.worktrees/idh-lan-network-20261128/tests/network_capture_source_test.py
python X:/Project/github/DecryptHub-all/.worktrees/idh-lan-network-20261128/tests/network_lan_echo_test.py
& C:/Strawberry/c/bin/gcc.exe -std=c11 -Wall -Wextra -Werror -O2 X:/Project/github/DecryptHub-all/.worktrees/idh-lan-network-20261128/tests/network_stream_state_test.c -o NETWORK_EVIDENCE/network_stream_state_test.exe
```

结构门禁只证明接线存在；纯 C 测试执行生产相同状态/有界复制 helper；真实 socket 测试核对 chunked、短分片、固定/大二进制、307 独立请求、WS 多消息/空消息/text/binary/ping/fragment/close/drop。均不能替代 iOS 导入槽或双机验收。

## root 在私有 Mac 目录执行的编译/方法测试

先按 CHANGES.json 的绝对路径与 SHA 把候选复制到 **root 自己的新隔离树**，不要改共享构建树。以下命令的 cwd 是该隔离树。

```sh
mkdir -p build
xcrun --sdk macosx clang -std=gnu11 -fobjc-arc -fblocks \
  -Wno-incomplete-implementation -Wno-deprecated-declarations \
  -Isrc/core -Isrc/hooks/behavior -framework Foundation -framework Security \
  src/core/dh_capture.c src/core/dh_capture_bindings.c \
  tests/network_capture_runtime_test.m -o build/network_capture_runtime_test
build/network_capture_runtime_test

SDK=$(xcrun --sdk iphoneos --show-sdk-path)
for ARCH in arm64 arm64e; do
  xcrun --sdk iphoneos clang -arch "$ARCH" -isysroot "$SDK" \
    -miphoneos-version-min=15.0 -fobjc-arc -fblocks -fsyntax-only \
    tests/network_owned_fixture.m
done
```

方法测试直接执行生产 observer 的真实 ObjC forwarding IMP、Foundation 数据流、真实 CFReadStream；受控 WS 原方法保持异步 completion，逐项核对原始返回/errno/次数、空/二进制/错误/epoch、具体子类 super 去重。不是 fishhook 导入槽覆盖测试，也不宣称手机已运行。

## 实际双机 LAN fixture

1. root 选择未占用的测试端口（建议独立 18099，先核对），在授权 host 起新进程。默认 loopback 不可给手机用；明确绑定真实 LAN `HOST`。不改 18767、USB 转发、现有 echo 或防火墙权限。

   ```sh
   python3 tests/network_lan_echo.py --bind HOST --port ECHO_PORT --events EVIDENCE/echo.jsonl
   ```

2. 将 `tests/network_owned_fixture.m` 正常链接进授权自有 Demo App，或编成只在该 Demo 容器加载的独立 helper（无新 entitlement、无 chmod）。该 helper **不**装载 Agent、不提供 IPC、不写系统目录；root 单独负责 RootHide 正常 App 入口/IPC 与匹配 Agent。

   ```objc
   #import "network_owned_fixture.h"
   dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
       NSDictionary *receipt = IDHNetworkRunOwnedFixture(
           [NSURL URLWithString:@"http://HOST:ECHO_PORT/"]);
       // 将 receipt 经 root 的既定 App IPC 回执；不要改成 root shell 跑 fixture。
   });
   ```

   需要独立 helper 时，隔离树内编译示例（签名/放入正常 Demo App 容器由 root 既有流程完成）：

   ```sh
   xcrun --sdk iphoneos clang -dynamiclib -arch ARCH -isysroot "$SDK" \
     -miphoneos-version-min=15.0 -fobjc-arc -fblocks -Wl,-no_fixup_chains \
     -Wl,-install_name,@rpath/IDHNetworkFixture.dylib -framework Foundation \
     tests/network_owned_fixture.m -o build/IDHNetworkFixture-ARCH.dylib
   ```

3. 函数必须在后台队列运行，main 调用明确失败；每个 wait 最长 12 秒，失败仍写实际回执。正常路径只在进程真实 `Application Support/IDHNetworkFixture/` 创建 UUID 合成 input 与同名 JSON；任何目录/写入失败立即返回真实 NSError，不降权限、不用 tmp 凑绿。未注入基线 App 也必须能正常 I/O。

4. 同一个调用完成：data/file/256 KiB HTTPBodyStream（不设 HTTPBody/Content-Length，实际 chunked）；307 `uploadTaskWithStreamedRequest:` 并由原 delegate 返回新流；立即取消（可能尚未读取，不能要求非零体）；服务端断连；WS 中文 text、含 NUL 二进制、空 text、空 binary、32 KiB binary、ping、close 后 send 错误、`ws-drop` 真实 receive 错误。

5. 回执 `checks`/`ok` 只核对 fixture 的实际网络 I/O，不证明采集。**双机分别**按 token / URL / taskIdentifier 找 Agent 事件，并逐项比较：
   - 小 stream input 与 server `bodySHA256/bodyLen` 一致；file stream 不是静态 HTTPBody。
   - 大 stream server 262144 B，全体 SHA 一致；Agent 最新 attempt 的前 16384 B 正确、observedBytes=262144、truncated=true。未见 EOF 就保留 false，不能猜 EOF。
   - 重试有独立 attempt，`needNewBodyStream` 来源可见，input 是最终新流前缀而不是拼接，错误与取消不假称完成。
   - WS send 和 recv 分离；kind/真实长度/前缀/empty messagePresent 为真；send 完成失败、receive 失败明确 outcome=error，而不是握手或成功消息。recv 原文在 output，send 原文在 input。
   - 有未命中/超时/截断/失败时保留首个反例，不能用静态门禁替代、不静默重跑覆盖。

## 旧证据更正

原 `NETWORK_LIMIT_CASES_OBSERVED.json` 两机 stream echo 响应都为 `Transfer-Encoding: Chunked`，JSON 里的 **body_len 实际为 0**；旧 `net_echo_server.py` 只读 Content-Length。它证明请求回调/200 与 response 被捕获，但不能证明服务端实际收到完整请求体。原 WS 只有 HTTP 握手，不能证明消息闭环。新严格 echo 是新增证据路径，不修改旧原始文件，也不继承“已收到体/WS 通过”的结论。

## 2026-11-29 补充：短RPC入口与严格对账

测试helper现提供 `IDHNetworkOwnedFixture` 类方法：先显式调用
`startFixture:`（HTTP base URL字符串），收到 `started/requestToken` 后轮询
`fixtureResult`，直到 `state=complete`。完整JSON可能大于objc_call描述4096字节上限，
请调用 `fixtureResultData` 取得NSData，再用现有 `objc_export_data` 导出完整原字节，
不能拿截断desc解析通过。完整网络操作在utility队列执行，
RPC不必等待全套请求；并发调用返回busy，不覆盖正在跑的结果。无自动执行、
Agent装载、UI控制、容器外写入、权限或sandbox变更。类和结果只留到宿主退出。

把实际 `receipt`、全部匹配Agent事件**详情**（必须含payload和inputHex/outputHex，
不能仅列表摘要）、echo原始JSONL保存为三个独立文件后运行：

```sh
python3 tests/network_capture_receipt_check.py --receipt RECEIPT.json \
  --events EVENTS.json --server ECHO.jsonl --output FRESH_RESULT.json
```

输出文件已存在会拒绝覆盖；任何缺少/错配/未观测都exit1。它分别核对真实server
长度/SHA、Agent捕获字节/attempt/截断、五种WS收发、ping、send/recv失败。
同一个host测试文件含 `result.receipt` 和 `events` 时可同时给receipt/events参数。
设备身份、构建来源和物理运行证据仍由整体验收另外提供，不由解析器伪造。

新增公共 `CFReadStreamGetBuffer` 旁观入口只记录**原调用**已返回并被消费的字节，
保持指针、长度、流位置、errno和原调用次数；不会主动调用它取数。
此消费语义见[Apple官方文档](https://developer.apple.com/documentation/corefoundation/cfreadstreamgetbuffer(_:_:_:)?language=objc)。
`network_getbuffer_runtime_test.m` 在Mac链接生产fishhook后，同一输入真实复现
旧版漏7B（只记31/38）→修改后38/38→回滚再31/38；不是iOS采集通过。

真实Mac NSURLSession+echo测试 `network_capture_lan_runtime_test.m` 另已核对WS
消息/错误与I/O，**Foundation stock data/file streams仍可能走未观测私有读取路径**。
因此I/O成功与控制方法22项通过都不能关闭L03，必须以每台手机的严格对账结果为准；
私有路径未命中时保留 `not-observed`，不能把0伪装成空请求体或改用预读凑绿。

macOS全安装路径测试只调用一次 `install_urlsession_hook()`；它内部已经装resume。
重复调用resume安装会造成orig指回wrapper递归。初版测试因此exit138，已保留真实
crash并修正测试调用；没有把测试错误写成生产修复或修改原始失败证据。

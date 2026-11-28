# V23 自有宿主输入与证据校验

只为 `com.taisuii.cryptotesthost` 创建受控输入。不修改 Agent、协议、scope、已有 Demo 文件或事件历史。不得把 host typed-wrapper 通过当成 fishhook/iOS 实机通过。

## 已实际运行

2026-11-28，在基准 `77d00db569138c0d231905748025ddc544ce333d` 的独立工作树：

- 授权 Mac 上实际编译并运行生产 `hook_file.m`、`hook_network.m` 与真实 `dh_capture.c`。网络 wrapper 外层、文件 wrapper 内层，与生产安装顺序对应；原 POSIX 调用确实执行。
- 三阶段均有唯一文件 `open/write/read`、逐字节相同数据、真实 NSURLSession/NSURLProtocol HTTP 完成。Socket payload 方向事件 `4 → 0 → 4`，自然 `socket → file → socket` 同 fd 复用，未发生跨类记录。
- 宿主测试的日志 sink、fishhook 安装、spoof 为夹具边界；NSURLProtocol 是受控 HTTP transport，无外部服务，不启动任何 PC 预览。
- 同一自有 Demo 源码额外链接 `v23_owned_fixture.m`，iOS arm64、arm64e 均真实链接成功。二进制未签名、未部署；iOS 实际 fishhook/生命周期组合仍由主执行者补验。
- 早期 attempt-02 的真实 I/O 和 HTTP 成功，但 socket fd=3、file fd=5、第二 socket fd=5，自然复用条件不成立；原失败和 receipt 保留。现驱动先保存每次完整 sample，再允许最多五个新 token 的自然重试；耗尽则退出77，不使用 dup2，不关闭其它线程拥有的 fd。
- 严格离线 checker 的12项 synthetic 测试通过。它只校验证据关系，永不自行将历史 V23 SKIP 升级。

本机原始证据在工作区 `IDH/_scratch/idh-ux-execution-20261127/phase30-idh-resume/v23/`，每次执行独占 `compile-attempt-NN/`，不覆盖原结果。最终链接证据为 `compile-attempt-04/RESULT.json`、`COMMANDS.json`；literal stdout/stderr 独立保留。

## 重跑 host / iOS 编译

```powershell
python -B "$ROOT/tests/run_v23_owned_fixture.py" --ssh-host "$HOST" --ssh-key "$KEY" --output "$EVIDENCE_DIRECTORY"
```

`ROOT` 是独立测试工作树；`HOST/KEY` 由既有授权构建链提供，不写入仓库。runner 使用新 Mac mktemp 目录，归档 HEAD 后仅叠加两个 fixture 源文件；保留每个命令的原始 stdout/stderr、exit、SHA 和本次源码前后 hash。不操作手机、转发、已安装 App 或 PC listener。

```powershell
python -B "$ROOT/tests/test_v23_evidence.py"
```

这是 synthetic checker 单测，不是真机证据。

## 交给主执行者的精确实机步骤

1. 在既有授权手机连接上核对精确 OS App / 当前 Agent / pid / generation。先保存完整 schema2 设置及当前 Demo 可执行文件、Info、签名与 entitlements、哈希。**不要运行 `device_install.sh`**，它还包含 scope/启动副作用；不要装产品新包来做这个测试。
2. 由主执行者按当前实际 App 路径，仅替换自有 Demo 可执行文件：使用相应已链接架构，离线沿用原 entitlement 签名，不扩大权限、不改 Info。启动是对该自有 Demo 的显式操作；不会保留旧 process generation。必须重新绑定实际的新 pid/generation，并确认 Agent 仍是被验收的当前包。
3. 可用生产 `objc_call` 读取自有类：`{"class":"IDHV23OwnedFixture","selector":"fixtureVersion","class_method":true,"args":[]}` 应返回 `v23-owned-1`。该操作仍遵循现客户端对 `objc_call` 的显式确认机制。
4. 保存 baseline 完整文档。`capture.groups.NETWORK.enabled=true`；`NETWORK_HTTP`、`NETWORK_SOCKET`、`NETWORK_SEND`、`NETWORK_RECEIVE` 叶子均 true；FILE_OPEN/FILE_WRITE/FILE_READ 各父项与同名叶子均 true。其它字段不变。若原配置不满足，先记录精确准备差异；结束后还须额外恢复真正原配置，不能遗忘原值。
5. 取得 phase `anchorSeq`，明确执行 `uiopen --url 'dhtest://v23_fixture'`。它只在自己的新 `NSTemporaryDirectory()/idh_v23_<UUID>/` 写入文件与 `RECEIPT.json`；不会写、rename 或删除 `iosdh_test.txt`。不连接公网，不改设置。UDP socket 两端仅为该次 fixture 所有。
6. 每次触发前 `lastReceiptJSON` 清空；`isRunning` 为 true 时拒绝第二次重入。通过同一自有类的 class selector `isRunning` 等待结束，读取 `lastReceiptJSON` 或 `lastReceiptPath`，保存实际返回及 JSON 原文。若 URL 缺失、I/O 失败或 generation 不符直接保留失败。**无自然 fd 复用只记前提未成立**；可在同一设置下显式再触发新 token，最多五次，每次 receipt 都保留，禁止用 dup2 抢 fd。
7. 对当前 token 查询全部类别：`query_events {"query":TOKEN,"since_seq":ANCHOR,"limit":1000,"process_generation":GENERATION}`。必须 `count == matched < 1000`，否则不能证明 socket 缺失。保存完整原始页；对有 input 的每个 seq 调 `get_event {"seq":SEQ}` 保存原始 inputHex，不能只用 preview。
8. BASELINE 必须真实看到四条精确 payload 方向：socket A/B 各 send/recv；同一 `owned_probe.bin` 恰好一次 open/write/read，read 原字节相同；HTTP POST 的 UUID、body 原字节相同且请求实际完成。`close` 不生成业务事件，靠两次自然同 fd 复用和无额外文件 write / 无串类证明清理保持。
9. 仅将 `capture.groups.NETWORK.leaves.NETWORK_SOCKET/NETWORK_SEND/NETWORK_RECEIVE` 三叶设 false，保留 NETWORK 父项、HTTP 与文件开启。通过现有 CAS/revision/target-generation 合同保存并重读运行态完整文档。不改其它字段，不用 parent=false 代替。
10. SOCKET_OFF 用新 token 重复同输入：Socket 实际逐字节 I/O 仍成功，但完整 token 页无 SOCKET 事件；文件三操作、HTTP、自然同 fd 复用仍全部实际成立。
11. 完整恢复 baseline 文档并重读，RESTORED 用第三新 token 重复，必须再次出现四个 socket payload 方向。随后无论成功失败均恢复真正原始设置，并由主执行者恢复原 Demo 可执行文件、签名和精确哈希；新 generation 单列，不假装回到原进程代。已有日志不清除。
12. 复制所有新 receipt/owned file 后，可按 receipt 中精确路径逐个删除本 fixture 新建的文件与空目录；先验证路径是该进程 tmp 下 `idh_v23_<对应UUID>`，不得递归清理其它目录。测试产生的真实事件保留；不调用 clear_events/clear_noise/clear_app_events。

旧 Demo 的网络输入是 `dhtest://baseline.network.request`，不是 `dhtest://network`。本新 fixture 的精确入口为 `dhtest://v23_fixture`，不要混用两种输入。

## 严格 checker 输入

`verify_v23_evidence.py MANIFEST --output NEW_RESULT.json`，输出文件必须不存在。只读离线文件，不发 RPC。

manifest 顶层：`schema:1`，`identity:{deviceId,bundleId,pid,processGeneration}`，`phases` 必须依序 BASELINE、SOCKET_OFF、RESTORED。每 phase 包含：

- `name`, `anchorSeq`, `endSeq`；三个 seq 窗口递增、不重叠。
- `receipt:{file,pointer?}`：fixture 的实际 JSON；其 generation 必须与当前 Agent 一致。
- `queryRequest`：上面精确四字段查询参数；不得额外分类过滤。
- `queryResponse:{file,pointer?}`：生产 `query_events` 的原始响应里 `{count,matched,events}` 节点。
- `details:[{file,pointer?}, ...]`：各 `get_event` 原始响应的事件节点，保持 seq、pid、generation、inputHex 不变。
- `runtimeSettings:{file,pointer?}`：完整当前 schema2 文档节点，非部分叶子摘要。三阶段之间仅三 socket 叶子不同；RESTORED 与 BASELINE 整份相等。

`file` 可绝对路径，或相对于 manifest；`pointer` 是显式 JSON Pointer（例如 `/data/settings`），缺省为空指向整份 JSON。checker 不猜嵌套封套、不静默兼容旧协议。

通过只返回 `PASS_EVIDENCE_CHECKS_ONLY`；物理来源、安装及设备绑定仍须主执行者的原始传输/哈希账本支撑。缺输入、漏页、错代、恢复不全、Socket 正向缺失或共享清理异常均拒绝。

# 当前设备测试入口（2026-11-28 LAN 收口）

## 真实身份，而非默认目标

所有设备操作脚本必须由调用方显式提供 `IDH_DEVICE_URL`（HTTP(S) origin）、`IDH_BUNDLE`、`IDH_PID`（实际十进制 PID）及 `IDH_GENERATION`（实际 canonical lower-case UUID）。没有默认设备、端口、业务 App、PID 或进程代；缺任一输入输出 `SKIP: ...`，不发请求，不计作真机 PASS。

`device_test_client.py` 每次操作先经 `/api/device` 的 `get_process_identity` 取得实际 bundle/G/PID，逐字段核对后才发送操作。PID 不伪造成不受支持的 operation 参数；外层绑定使用 bundleId/processGeneration，写操作内部仍执行原 process_generation 校验。严格验证 protocol、requestId、真正布尔与成功/错误形状；不跟随重定向，不使用系统代理，不展开旧 MCP 信封。40 秒 HTTP / 4 MiB 响应边界显式有界，HTTP 拒绝保留为真实 transport error。

## 入口与保留的覆盖

- 13 个原 `*_mcp_test.py` 已更名为对应 `*_device_test.py`，不留旧路径 alias。47 个 test 方法与原 343 处 assertion 保留；超过现行 64 KiB 请求预算的回放负例另加 2 条真实 HTTP 400/长度断言。
- `capability_execution_scope_test.py` 是当前直接/重活真实线程 TLS 夹具，不是 MCP server 测试。
- `method_hook_guard_test.py` 保留 3 组不支持 post ABI 的拒绝与 hooks 不变检查，结果改读当前领域 error/data。
- `device_integration_test.sh` 对原大 shell 的全部 166 个断言位点给出逐条映射，见 `tests/device_shell_assertion_contract.json`。148 个同名实际断言、10 个相同领域错误断言保留；其余 8 个是旧传输/启动/编译前提的当前替代，不静默丢弃。
- 旧 HTML 与手机 MCP 的成功断言按本轮明确产品决定改为 404；旧 stats 直连改为身份绑定的 get_stats/deviceAPI。核心能力字段、分页、反汇编、引用、事件、噪声、诊断、Hook 等实际断言不删。

13 个脚本仍分别需要原有 `--fixture`、`--trace-id`、`--call-id`、`--aborted-call-id` 等真实上下文；缺少对应前提应 SKIP，不编造 fixture。`--fixture` 是实际自有原生自检的 data 对象，不接受旧 MCP 外壳。直接执行对应脚本，避免将无上下文 discovery 当成设备验收。

## 复杂原生场景的显式夹具

- 大集成脚本额外要求 `IDH_FIXTURE_READY=1`，表示调用方已准备原 exercise 场景与真实记录。它不构建、注入、启动或结束任何 App，也不启动 echo 服务。
- strip/classic 子组各要求 `IDH_STRIPPED_*` / `IDH_CLASSIC_*` 的 DEVICE_URL/BUNDLE/PID/GENERATION/BINARY；缺工具/完整输入时只跳过该组。已提供但身份失败或本机 Mach-O UUID 与实际 main image 不符时 FAIL，不伪 SKIP。所提供 binary 只读 `otool`，不会被修改、注入或运行。
- 正向 WebKit/Hook 改动要求 `IDH_RUN_OWNED_MUTATIONS=1`；Hook 证据还要求完整 `IDH_CAPTURE_TRIGGER_JSON`（受控夹具的 objc_call 参数）。不以自身 transport I/O 充当业务命中。WebKit 恢复原完整配置；本轮安装的 hooks 显式软停并记录回执，不宣称彻底卸载。
- `device_test.sh` 运行 `device_scenario_test.py`，继续读取原 `scenarios.json` 中 platforms=device 的 expected_events/timeout。`IDH_SCENARIO_TRIGGERS` 指向由调用方提供的 scenarioId→完整 objc_call 参数映射；未提供的场景 SKIP。必须显式允许受控夹具写入，才清空该夹具内存事件并触发；不 SSH、uiopen、killall 或隐式选 CryptoTestHost。
- `sim_test.sh` 保留原事件计数、WebKit/JS probe、文件生命周期断言，但对接调用方预备的当前领域服务。它不安装/启动/重启模拟器或任何默认 App；文件生命周期须另给 `IDH_FILE_LIFECYCLE_TRIGGER_JSON` 与显式写许可。
- `persistence_test.sh` 是 `device_persistence_test.py` 的明确阶段入口：capture 保存真实 SHA256 事件、原始 outputHex 和实际 journalBytes；调用方自行重启授权夹具并更新四个身份输入，再 verify。两次 verify 分别要求新实际进程代、restoredEvents≥1、原 no-rollback count/seq 条件及同 seq 原始 bytes 完全相等；不再隐式 SIGKILL 任意进程。快照使用 `--snapshot`，阶段使用 `--phase capture|verify`。它与精确生产 log_store 的独立 host I/O 夹具互补，不能用静态/host 结果冒充物理重启已执行。

## 门禁与状态

`bash tests/verify_architecture.sh` 同时运行当前领域/REST边界、11 个真实 loopback HTTP 客户端夹具测试及 70 项入口/断言/缺输入检查。loopback 测试是客户端/协议单测，不是 iOS 能力测试。

当前 Windows 对 16 个 Python 设备入口与 4 个 shell 入口实际验证了缺输入 SKIP；没有因此执行手机测试、启动目标或声称 47 个设备测试已通过。整包与双机 LAN、真实自检/资源/持久化及最终独立验收仍由集成者运行。USB 本轮暂缓。

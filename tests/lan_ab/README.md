# 2026-11-30 当前方案一：Loader-only / Agent-ON

用户已明确允许未选 App 只加载轻量 Loader。当前 A 必须在三个原始 dyld/UUID 快照中有已知 Loader 且无任何 IDH Agent；B 必须有已知 Loader 和 Agent。controlModel=STATIC_LOADER_DAEMON_SCOPE，scope 由认证 daemon 决策，Host 不主动加载。此 A 绝不叫“完全无 IDH”。外部 ledger 的机制是 static_loader_daemon_scope_verified，A 的证明字段是 loaderOnlyNoAgentFromColdStart。必须用同一新签名安装、正常桌面图标冷启动、相同 LAN 输入；不得在 A/B 之间重签/重装/改网络权限。历史 pure-OFF receipts 不按本模型重解释。

build_host.sh INFO FRESH_OUTPUT [diagnostic|normal] 可只构建独立诊断 UI 或正常测试 UI；两者均无自行加载 Agent。默认 arm64，IDH_HOST_ARCH 可显式为 arm64e。仍不签名、不安装、不改权限；实际 signed entitlements 与旧 App 等价后才部署。

以下是此前严格 full-OFF 方案的历史设计与限制（不代表当前模型）；仍保留备份、数据保护、原始快照和外部事实不能伪造的要求。

# 新 Host 同安装 A/B 诊断补丁（隔离提案，尚未 iPhoneOS 编译/安装）

## 边界与实现结果

这不是 LAN 修复通过声明，也不重建旧安装缺失的 A。旧 binary、签名、App bundle、原 data 必须先不可变备份。将本补丁用于一个新 Host 构建、只安装一次；A/B 必须复用同一二进制、签名、Info、entitlements、LS 注册和 data 容器。原安装无法回溯；只能归因这个新安装自身。

仅改 `sim_uitest/main.m` 的 `IDH_AB_DIAGNOSTICS` 编译分支；正常构建旗标为 0/未定义时维持原入口。旗标为 1 时：

- 不编译启动 constructor 与 main 两处 `dh_ensure_plugin()`，也不编译自加载实现。
- Scene 直接创建独立 A/B UI，不实例化旧 TestVC。旧状态写盘/2 秒 socket 探针、1 秒自动 loopback、DH_TRIGGER/DH_AUTOTEST 整段旧 UI 初始化都不执行。旧按钮 URL 不再被派发到 TestVC。
- 新 probe 没有 IDH Agent/IPC/hook 依赖；不装 helper、不调用 objc_call、不改变 scope、权限、entitlements、网络开关或安装。结果只落 App 自己新建的 UUID 临时子目录，独占创建 result.json，不覆盖旧文件；不保存 HTTP 响应内容。
- 固定 15 秒同进程 general + required-WiFi 两个 monitor，保存首个及所有后续回调、单调时间、interfaces/status/reason、取消确认；没有首个回调、溢出、取消超时或进入后台均无资格。两个 monitor 仍只是一组 App 观察，不算两组独立证据。
- 前后用本进程 TASK_DYLD_INFO → mach_vm_read_overwrite → LC_UUID 清点，不依赖已知被隐藏 hook 影响的 `_dyld_get_image_name`。读取不完整/变化则重试、最终失败则拒绝，绝不把未知当没有加载。
- 通过完整外部组件 UUID manifest + 已知 Loader/Agent basename 匹配。A 任何阶段命中 Loader 或 Agent 均拒绝，绝不把 scope OFF、pause 或 Agent offline 称全 IDH OFF；B 必须命中已知 Agent UUID。
- 可配置一个无凭据、literal RFC1918 IPv4 HTTP(S) GET。只在 15 秒窗口及组件资格通过后启动，不跟随重定向，8 秒请求/资源超时，响应上限 64 KiB，只记字节数、状态和字面 NSError domain/code/underlyingError。-1009/-1022/其它失败原样记录，不冒称网络通过，不用 root 代发。

raw dyld 快照只是对给定组件 manifest 的有界观察，不是抗篡改证明，更不是“从进程出生起一直无任何组件”的充分证明。冷启动与受支持的每 App 排除机制必须另有外部证据；缺失时 Python 门禁拒绝。这份补丁不实现 Loader 全局排除，也不改 Filter。

## 构建与部署门禁（本 worker 未执行）

1. 父 Agent 先完成 RootHide 通道；独占手机。先只读采集旧 Host 实际 binary/Info/签名/LS 归属与数据清单，并完整保存 app archive 和 data。保存文件模式/owner/符号链接、字节 SHA、CodeDirectory Identifier、signed application-identifier、Team ID；不存在写 `ABSENT`，不要推测。备份先在一次性副本还原并验证字节，不能先覆盖手机再谈恢复。
2. 本机/远端隔离构建只允许先运行 `bash build_host.sh INFO FRESH_OUTPUT`（INFO 为实际原 Host 设备版 Info.plist 的只读副本，FRESH_OUTPUT 为新外部空路径）。脚本不改 entitlements、Info 字段，不签名、不 scp、不安装、不 uicache、不改 scope。iPhoneOS SDK 不在则 exit 77 明确 NOT RUN。不要用原 `scripts/device_install.sh`；它会重建、以 Manager entitlements 签名并覆盖安装，污染身份。
3. 签名/放置仍须由父 Agent 在 RootHide 机制明确后另定。若无法在新构建保留原权限集合/合理身份，不偷偷增加 network.client、platform/no-sandbox，也不沿用“原安装 A”口径。部署到原 bundleID 前完整保护旧原件与原 data；不得删容器、不对原数据做迁移。测试配置、结果仅建新文件。
4. 新 Host **只部署/注册一次**。在 A/B 之间绝不重签、重装、重新注册、不切 Wi-Fi/无线数据/本地网络开关、不动 VPN/MDM，不改其它 App scope。A/B 都由同一正常 SpringBoard icon 冷启动；必须证明旧 PID 已退出，新 PID+starttime+完整路径一致。`relaunch_app`/普通 launch_app 单凭返回值不保证同一路径或冷启动。
5. 建立受支持、仅针对目标 App 的真实排除/启用控制并保存机制证据。现有 C4 UIKit 全局 Filter+scope pref 不满足 A；如果仍有 Loader 入进程，先拒绝 A、停止归因。不能用 pause、unhook、先注入再装诊断 helper、全局关闭注入或换其它 App 替代。B 晚 attach 也不能假称冷启动 ON。
6. 完整枚举已安装 IDH 组件，并保留被退役旧 Loader 的 UUID。manifest 的 loader/agent 数组须覆盖 components 里全部对应 UUID；每项含 path/sha256/uuid/state(installed 或 baseline-retired)。manifest 有完整性声明与只读 inventory 原始证据 SHA；将整个 manifest 文件原始 SHA 填入配置。
7. 真冷启动 A 后保持前台，在新独立 UI 粘贴配置并点 Run。配置含 schema=1、phase=A、同一 token、durationSeconds=15、manifestSHA256、componentUUIDs、可选 lanURL。也支持 `dhtest://idhab?config=<percentEncodedJSON>`，但推荐正常 icon 冷启动后手点，避免 URL 自身造成前后台混杂。配置 URL 用 `python validate_ab.py --config-url CONFIG.json` 生成；无效配置直接拒绝。
8. 记录 UI 全 JSON 与新 resultPath；父 Agent 经既有只读文件通道取回，不经 Agent 为 A 装 helper。先检查 qualified=false 原因；A 若脏，绝不拿它测出“没有 IDH 的网络结果”。新进程 B 使用同一 token/URL/15 秒与同一安装。每个阶段 before/afterPassive/afterRequest 的原始 image 数组均须完整。
9. 对齐 capture UTC + monotonic、PID、bundle，采集系统可见无线数据/本地网络/配置管理状态与原始日志证据。禁止先改设置看能否绿。日志找不到不推断没有策略，关键字也不是策略归因。
10. 冷停测试进程，只撤销本次明确的 per-App 控制差量，保留其它 scope；恢复旧 signed binary/完整 app bundle，并验证原 hash；不得整份倒写旧 scope/pref 覆盖并行工作。原 data 不删除，诊断新文件另行归档。再次记录旧安装的可观察基线。把全部字面证据和回滚 receipt 写入 ledger，再运行校验器。

`python validate_ab.py --a A.json --b B.json --manifest COMPONENTS.json --ledger LEDGER.json`

exit 0 只表示“证据格式和相互关系在给定外部 ledger 为真的条件下可接受”，不是独立验证了操作者事实，不是 LAN 已修复。exit 2 是拒绝。输出 policyRootCause 始终 UNDETERMINED；A/B 同时 wifiDenied 指向系统可见配置/安装方向；仅 B 拒绝是加载相关性，仍不能定位哪条 hook/策略。

## Ledger 必填关系

顶层 schema=1, scope=NEW_HOST_INSTALLATION_ONLY；installations.beforeA/beforeB/afterB 的 deviceIdentitySHA256/appBundlePath/executablePath/realExecutablePath/binarySHA256/mainLCUUID/codeDirectoryIdentifier/applicationIdentifier/teamIdentifier/entitlementsSHA256/infoPlistSHA256/launchServicesRegistrationSHA256/dataContainerPath/networkEnvironmentID/networkSettingsSHA256 全部相同。明确缺失的签名字段记 ABSENT，未知不能记 ABSENT。

noInstallResignReRegisterOrPermissionChangeBetweenAB=true；otherAppsAndScopesUnchanged=true。phases.A/B 各有原始 native receiptSHA256 和 launch{backend=SPRINGBOARD_ICON,coldStartObserved,previousPIDExited,pid,processStart,receiptSHA256}。control 包括 mechanism=per_app_injection_exclusion_verified 或 new_architecture_per_app_agent_control_no_global_loader、supportedAndVerified/noGlobalInjectionChange/hostSelfLoadDisabled、receiptSHA256；A.noIDHComponentsFromColdStart=true，B.agentPresentFromColdStart=true。这些必须由真实证据填写，不能为使门禁变绿而勾选。

originalBackup 包括 appArchiveSHA256/signedBinarySHA256/dataManifestSHA256/restoreOnDisposableCopyVerified；rollback 包括 verified/restoredSignedBinarySHA256/originalDataPreserved/receiptSHA256。所有 SHA 是真实完整文件的 SHA-256，不填示例值。测试中的 SYNTHETIC_*、1001/1002 PID 和固定 UUID 都是明确合成负例/正例，不是设备测量，不能送作产品验收。

## 签名 / LS / wifi_denied 的实际证据入口

- C4 `daemon/idh_device_apps.m`：`idh_app_map` 只扫目录读 Info，`idh_apps_list` 没有 LS 真正注册记录；它不能证明系统当前把该 App 归给哪条 LS 身份。`idh_app_control` 先 uiopen，jb kind 可 fallback 到 uid501 execve，HOME=/var/mobile；返回 relaunched 不披露后端。签名同、UID 同和最后在前台都不足以排除启动路径混杂。
- 只读归档上 Mac 的 `codesign -d --verbose=4 HOST_EXE`、`codesign -d --entitlements :- HOST_EXE`、`xcrun dwarfdump --uuid HOST_EXE` 可分别取 CodeDirectory 身份/签入 entitlements/LC_UUID；这些不签名。对输出原文保留 SHA 与 stderr/exit，不用 Manager entitlements 源文件冒充目标实际签入值。
- LS 注册、实际启动路径、安装来源与原始系统日志由父 Agent 使用当前可用的只读 LAN 通道取证；本 worker 未操作任何手机。已有 UI 工具 inventory 的 launch_app 只是 bundle 启动/前台等待文档，无实现来源证明，不补猜后端。不要为了取证打开 USB 路线，也不把 root shell NWPath 当 App 的 NWPath。
- 复现时间/PID/bundle 对齐后，Sandbox/deny、wifi_denied、NECP 只作为检索入口。需要明确操作/目标/策略出处才归因；没有日志仍为 UNDETERMINED。设置读到不存在的入口记不可见，不等同允许。
- 原 `app/entitlements.plist` 的 network.client 注释只是该工程历史说法，不是已证明的 iOS WLAN 规则；本补丁完全不改该文件。

## 只读 API 依据（不包含设备归因）

[Apple Network C 函数](https://developer.apple.com/documentation/network/network-functions)：general/Wi-Fi monitor、回调和取消；[Apple Network 常量](https://developer.apple.com/documentation/network/network-constants)：wifiDenied 与 localNetworkDenied 是不同枚举；[Apple dyld images 定义](https://github.com/apple-oss-distributions/dyld/blob/main/include/mach-o/dyld_images.h)：infoArray 为 NULL 表示正在修改；[Apple TASK_DYLD_INFO 定义](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/mach/task_info.h)。SDK 编译与运行才是 ABI/API 最终门禁，本 worker 没有该门禁通过记录。

## 本地验证及源回滚的范围

`test_validate_ab.py` 全部是 SYNTHETIC receipt 测试，不调用设备和网络。`tools/inspect_source.py` 只选取源码旗标分支，不是 iOS runtime。外层 ROLLBACK.sh 是 self-contained 源 overlay 回滚：接受一次性源树副本，先逐文件 hash 预检，嵌入恢复 pristine main.m，仅删除 hash 完全匹配的新增模块文件，遇未知用户改动整体拒绝。它不恢复手机安装；手机原件/数据回滚另由父 Agent 依据真实备份完成。

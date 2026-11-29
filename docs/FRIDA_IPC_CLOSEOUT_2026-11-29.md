# 2026-11-30 用户确认：静态轻量 Loader + daemon 动态授权（当前候选）

未选中的 App 允许加载轻量 Loader，但不得加载完整 Agent 或启用采集。包中的 UIKit Filter 只在安装时写入；daemon 不再投影或改写 TweakInject。只有 daemon 管理的现有配置是范围真源，Loader 经认证 Mach 请求获准后才异步在主队列 dlopen 完整 Agent。关闭现有进程不等于热卸载，冷启动以当前范围判定。保留身份、scope/mode、构建协议、进程代际及新任务入队/交付检查。删除本轮引入的动态 Filter 投影及无用构建输入，不添加权限或旧协议兼容。USB、ADH、公开发布不动。

## 方案一阶段观测（static1，同一新诊断 Host）

RootHide 普通 UID501/UUID 容器：新 PID 自动接入、自有43B文件完全一致并捕获，MD5正确，错 generation 与 scope OFF 拒绝，原两个 fixture 文件恢复，7项检查通过。两平台完整包均已安装，三份既有配置在安装前后逐SHA一致。

192：同一签名二进制、Info、权利集合、安装与网络权限，正常桌面图标分别冷启动。A 三阶段原始快照均已知Loader存在、Agent不存在；B Loader和Agent存在；两个15秒monitor满足，A/B App GET均200/error0，独立Mac服务收到两条对应token请求。此为Loader-only/Agent-ON，不称完全无IDH，亦不单独归因历史wifiDenied的具体系统策略。此次B未复现原先启动卡顿。最终同版整包回归/回滚结果仍以外部revision4字面账本为准。

CLI非法null ID已从实际转发请求修为-32600且零设备调用；隔离恢复旧模块重现失败，再应用通过，CLI全套544通过。scope主机fixture的旧transport_publish断言已退休并按实际单真源行为修正；8项实际Foundation方法检查通过，不计作真机证据。

以下为变更前历史阶段记录，不代表当前方案或最终验收。原字节及失败证据另有保留；最终结果见同一 revision4 验证账本。

# 当前候选：无路径认证 IPC 与可排除 Loader（2026-11-29）

以下为 2026-11-29 23:17 的阶段记录；后续结果以同一 revision4 的 VERIFICATION 补充为准。这是原 revision4 的增量候选，不是公开 Release。HTTPBodyStream/WebSocket 原修复继续保留；不涉及 USB 或 ADH。

## 机制与边界

- 普通 App 的 Loader/Agent 不再枚举容器 socket、要求 `lstat` 成功或依赖硬链接。daemon 在自身 launchd 域登记 `cy:com.decrypthub.idhjd.ipc.v4`，客户端经 Mach 发现，核对内核 audit trailer 与 nonce；daemon 建立匿名 socketpair，用 fileport 交付已连接通道。既有 IPC3 帧及领域接口不变。`cy:` 名称用于已实测 RootHide 兼容；不是试探多个文件路径的回退。
- 传输身份来自原始内核 audit PID/UID，不把 daemon 创建 socketpair 所呈现的 root 凭据误认成 App；root 服务身份、已安装可执行文件归属、构建协议、scope/mode、进程 generation 等业务围栏继续保留。Manager 沿用现有受 root-peer 检查的 Unix 入口；普通客户端没有路径降级或 root 代理网络请求。
- Mach 发现与授权在后台、有界超时及启动内重试；Agent `dlopen` 异步交给主队列，不在后台构造期与 UIKit 首次初始化交错，也不在握有该加载栈时同步等待主队列。是否消除具体设备卡顿以冷启动回归为准，不预断某条锁的根因。
- Loader 的 Filter 从全 UIKit 改为已保存 scope 的精确 bundle 列表；空 scope 使用不可匹配哨兵。投影只是缓存，授权仍读偏好真源；根属事务 journal 检测外部冲突并恢复自身改动，不能用冲突处理覆盖未知字节。启动投影失败不连带关闭历史与控制服务。OFF 后必须冷启动才能证明无 Loader/Agent，不声称热卸载。
- 新任务入队及交付前重新检查 mode/scope；OFF 会取消尚未交付的任务并唤醒等待者，不能撤销已经执行的副作用。没有新增 App 权限、沙盒扩展消费或全局策略豁免。

## 验证口径

RootHide 普通 UID501/UUID 容器测试已在中间整包观察到：旧候选 EPERM/无 Agent → Mach 候选在线、自有文件逐字节一致及捕获 → 旧整包回滚复现 EPERM → 重用修正整包再次通过。错 generation 与 scope OFF 调用被拒绝；测试仅备份/恢复原有两个 fixture 文件。最终匹配包的结果与字面命令见外部 revision4 VERIFICATION，不将中间整包冒充最终验收。

192 的新独立 Host 关闭自加载，在同一新安装的 OFF 组以 TASK_DYLD_INFO/LC_UUID 三阶段快照未发现 IDH Loader/Agent，但 15 秒 general 与 required-WiFi 仍持续 wifiDenied、GET -1009；这不反推旧包根因。ON 组先暴露启动卡顿，不能算有效 A/B。测试副本只对齐 CodeDirectory 标识、保持实际 entitlement 字典与 LC_UUID 后出现系统无线数据授权弹窗；未选择任何按钮，当前没有 LAN 成功声明。签名/注册/每 App 无线策略是线索，不是某条具体系统策略的归因证明。

原 signed Host、完整 bundle、既有 DB/自有日志/偏好均在外部不可变备份；不得整库倒写掩盖回归，也不得删除旧数据。测试 Host 的 A/B 只适用于新安装本身。四角色继续使用同一 revision4，保留旧回滚标志语义并增补 pre-Frida 候选恢复点。

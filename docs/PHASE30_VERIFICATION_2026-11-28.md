# IDH 补验与限定交付（2026-11-28）

## 版本与对象

本轮仍是未正式发布的候选：设备完整包 2.0.0、CLI 1.0.0、contract 3 / IPC 3 / Device API 1 / settings schema 2。实际构建的生产源冻结为 `9753f192a16b184e51e7126ba1a83b1844825cd6`；CLI 为 `8c99f6f69892dc6ff8d3288720a6485cbfe46f6f`。后续仅文档提交不代表重新构建。不得仅凭相同版本号推断包相同。

沿用上一轮候选，不重做第一阶段、不操作 ADH、不发布 main / Release / APT / PyPI。设备能力独立；CLI 提供 MCP；UIKit Manager 是精简本机客户端，算法设置和专业分析仍由电脑端编排。未来客户端可以复用能力边界，本轮没有提前开发手机 AI，也没有增加旧 IDH 协议兼容层。

## 本轮实际修正

| 部位 | 修正与验证边界 |
|---|---|
| `tool_clear_events` | all/default 与分类分支只清当前内存视图；保留持久文件、清除标记和序号高水位。错误类型先拒绝。 |
| `DHLogStore` | 重放前扫描保留 journal 高水位；拒绝非法/耗尽序号，显式报告 `sequence_exhausted`；隔开未换行 EOF；跨段同身份采用新段内容，不让旧响应覆盖新响应。不是永久无限历史保证。 |
| `hook_file` / `hook_network` | read/write/close 仅一个拥有者，网络侧是观察者；保留真实 syscall 结果、errno、fd 类型和关闭代际。 |
| `procedure_address` | 按真实 SDK offsetof/memcpy 读取 libunwind 数值范围后去除其 PAC，不关闭函数调用认证，不改变 CFI/错误/完整性语义。 |
| fishhook | 区分 C 函数指针 IA/0 与 AUTH-GOT 槽地址上下文，统一 original/replacement 两向转换；不把 mixed-image 成功外推到 chained-only walker。 |
| `tool_objc_export_data` | 复用已选中的真实持久目录，写 `exports/<processGeneration>/`；原子暂存和排他发布，不覆盖现有目标；relativePath 必须经真实文件 resolver 的 dev/inode 校验。 |
| Manager 筛选 | preferred Dynamic Type 字体、至少 44 点约束；辅助功能字号使用可滚动表头。保留同一筛选/搜索状态。 |
| Manager 诊断导出 | 用标准文件导出替代分享活动枚举；真实 JSON 不变，持有本次源文件至成功/取消，明确回执与错误，仅清理本次源。没有改 RootHide / OpenGL / AirDrop 环境。 |

## 直接观察到的结果

- iPhone 11 / RootHide iOS 16.2 与 iPhone X / rootless iOS 15.6 分别验收。完整包每次核对八组件和 iOS 15 最低平台；实际执行旧候选→修改→回滚→再应用，配置四段、revision、许可、会话和固定 200 条设备记录在相同读取输入下保持。
- 同一个原先失败的已签名 arm64e 自有宿主，现在能启动、登记并完成实际调用，不以 arm64 对照或裸 CLI 的退出码替代此证明。原两种崩溃及中间失败均保留。
- 两机自然复用同一 fd 的 V23：Socket 三个叶子开→关→恢复；文件 open/write/read 与 HTTP 原始输入输出仍完整；Socket 观测随开关消失/恢复，无已知 FILE payload 串入 Socket。
- 两机当前进程自有对象 28B 导出后，经生产 CLI 文件资源客户端校验实际 PID/G 响应头并下载，完整 bytes/SHA 相同。不能用 root 代写文件或修改 Documents 权限来证明 mobile 写入成功。
- 两机实际公开内存清空后缓存为零，原 log/journal/marks 的哈希不变、序号不重置；正常进程重启恢复记录。两机当前包各九个原生诊断场景执行、逐例重启并保留完整设置/revision。这不是 93 个 RPC handler 全部逐项上机。
- 无实现上下文体验员先发现 RootHide 诊断导出 2/2 退桌面；原报告维持 FAIL。修正后同一入口两机实际取消、回执、继续刷新、重新导出及保存成功；最大 App 专用字号可达且取消后可继续；专用字号列表精确恢复为空。
- 系统 Files 中各保存一份唯一 JSON，实际读取为 202B，包含 installedVersion/readError/deviceStatus 原字段；独立字节核验与用户体验观察分开记录。一次系统 JSON 关联跳到外部 App，未在其内操作，不将它写成成功预览。
- 另一名 Agent 独立执行真实 Foundation I/O / UIKit 双架构、Mach-O 动态导入和 PAC 检查，并核对原始物理 receipts、完整 settings、事件 blobs、文件响应头、恢复 archives 与独立体验动作。double、代码生成、Mac 与手机结果分层，不互相冒充。

## RootHide 字节与签名限制必须保留

不得写成两机安装文件和 deb 全部逐字节相等。独立复核把当前 RootHide 差异精确定位为指定 section_64.segname 尾部的八字节品牌及 SHA256 alternate CodeDirectory 的 page0 hash；其余 slice 字节和所有 file-backed sections 相同，SHA256 页哈希重新计算吻合。

变化 slice 的 SHA1 primary CodeDirectory page0 仍可能是原摘要；当前基线也存在该状态。因此 **allCodeDirectoryPageHashesValid 不是 true**，不声称全部签名摘要校验通过。

实际包回滚：rootless 21/21 整文件相同；RootHide 20/21，唯一 Manager 的两 slice 去品牌并改变相应 SHA256 page0 摘要，严格 whole-file 恢复不成立。另列精确代码等价补充，不把原严格 FAIL 改成 PASS；不修改系统环境或拼装单组件凑哈希。源码恢复与设备运行时转换是两种验证。

## 不扩大为绿色的边界

- 真实首次 USB 全链：当前硬件不属于授权双机，不操作其它设备。
- RootHide 真实 WebKit 页面 JS：既有平台前提不成立；任务配置 setter/getter 与实际页面加载分开。
- 当前电脑预览/缩放：入口不可用且启动受到工具策略限制，不换端口/进程/Agent 绕过；电脑 UI 源码未变，复用先前实际验收，不把它写成新像素验收。
- Keychain 的枚举格式化使用合成 Security 叶子，没有扫描真实 Keychain；设备历史清除仅在自有临时 SQLite 验证，未删除 Demo 的真实历史；noise 清除的受控后端与物理分别列出。
- RootHide 当前 `hookFails=11` 与原始基线相同，保留真实未绑定名单。提示“未调用可能正常”本身不是已证明未导入，更不是零失败。
- chained-only walker、任意 App/系统版本、任意 ABI/异常控制流没有因此全部证明。
- 普通 CLI tools 输出过长及 MCP: None 呈现是独立体验员的非阻断建议；未假称已经改为摘要，本批不扩 CLI 人类输出迁移。
- 早期 Mac 夹具固定文件名路径隔离事故的写前状态无法倒填；原始失败及证据缺口继续留在本机账本，不宣称整个测试机所有原始字节均已恢复。

## 交接与恢复

延续同一套源码、补丁、字面验证和可执行回滚角色；补充记录不替换历史失败。源码事务在新外部副本中重建补丁、运行原/改/回滚相同输入，校验 pristine 全文件 SHA 并重应用；不能把生产工作树当回滚目标。本页不代替该事务的 literal stdout/stderr/exit 与 SHA 账本。

原始捕获、私密连接参数、设备产物、恢复包和本机四角色不进入本仓提交。最终绝对路径、原始 FAIL、独立验收、责任提交、当前设备状态、保留资产和恢复方法由本机 phase30 统一交接索引提供。用户原有连接/记录与未提交工作不因收尾清理而删除。

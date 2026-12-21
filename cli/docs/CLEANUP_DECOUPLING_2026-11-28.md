# 本轮最后清理决策（2026-11-28）

| 旧逻辑/重复点 | 决定与理由 | 行为边界/证据 |
|---|---|---|
| 手机专业Hook设置/历史分析控制器 | 删除DHCaptureSettingsViewController、DHSessionViewController与仅UI历史模型；由DHAppStatusViewController + DHManagerState + DHDeviceClient替代 | UI入口精简；设备历史API与旧真实记录保留。Manager Foundation14事实/语法与双机独立体验。 |
| 核心MCP信封/进程网页 | 越狱构建移除路由/嵌入与MCP结果耦合，生产核心只返回领域结果 | 原90操作+3入口不删；手机/api/mcp404，CLI提供MCP。TrollStore独立产品不删。 |
| CLI多入口业务重复 | 复用ApplicationService/DeviceClient、archive_export；MCP只做协议适配 | CLI/MCP四段设置CAS/G一致；面板/CLI/stdioMCP真实23条导出逐字段一致。 |
| Dump专用来源检查 | 演进为共用process_resource_fence和process_transport，不留旧dump-only模块/兼容别名 | 实际Files错设备泄漏反例被阻断；同机制涵盖Files/Symbols/Dump成功/错误/二进制。 |
| Agent在线==OS运行的旧假设 | 不合并为一个bool；保留OS、许可、引擎登记/代、配置回执独立状态 | 同一OS存活/Agent离线前提实测停止/重开；空Agent集合不是OS PID空集合。 |
| 本地日志优先目录盲写/假健康 | 按真实I/O选持久目录，分离当前/历史失败及日志/事件/清除标记，修复清除标记plist键类型 | 非root29项+实际正字节/重启恢复；不改历史保留上限、不改权限或用tmp伪装成功。 |
| 各版本归档/旧证据/源码回滚 | 保留原失败报告、安装前原始日志包、历史四角色；在同一角色增量扩展 | 不为了“干净”删真实记录/备份；旧包只作离线恢复，不进入新产品协议fallback。 |
| 旧分支、TrollStore、ADH、其它工作区脏文件 | 不酌情合并到本轮 | 没有语义等价证据，且超出产品边界；只整合明确归属本轮的责任提交。 |

不做无证据重构、统一框架/手机AI/跨产品抽公共包。最后的清理是减少重复权威与错误状态假设，不是把历史目录或未提交工作清空。

## LAN 主链路最终 CLI 收口（2026-11-28）

- `cli.py` 仅保留参数与命令编排；连接选择和本机注册表在 `connections.py`，loopback HTTP Host/Origin/请求绑定在 `panel_host.py`，HTTP 资源/流式导出在 `panel_resources.py`，面板路由到领域用例的映射在 `panel_api.py`。不为旧 private 测试符号留 alias，测试拦截点随实际所有权迁移。
- `ApplicationService` 不再识别 HTTP URL、路由、响应码或资源回执；领域失败保留 code/message/details，HTTP 码选择由传输负责。`DeviceClient` 只访问 `/health` 与当前 `idh.device/1` 的 `/api/device`，资源适配不借它绕行旧 API；MCP 仍仅在电脑适配层。
- 路径真源放到叶子模块 `configuration_paths.py`，解除 config/settings 互引；原二文件 CAS、跨进程锁、事务日志与中断恢复不改。共享归档预算独立到 `archive_policy.py`，导出器不再反向导入应用层。
- Windows 的有界无 Origin POST 先按同一路由原大小上限丢弃合法 framing 的请求体，再回 403，避免未读 TCP 数据导致 WinError 10053；Origin、版本、设备、代/PID 和大小接受条件不变。仅在本机客户端 socket 的读写边界处理明确断开；真正的业务/文件/上游错误不按浏览器取消吞掉，归档没有 complete 标记就不算成功。
- 本轮只收口 LAN 主链路，不接触 USB 硬件、手机安装或共享服务；真实两 LAN、UI/构建/整包与统一四角色由集成者验收。

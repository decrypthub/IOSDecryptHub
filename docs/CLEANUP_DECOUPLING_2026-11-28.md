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

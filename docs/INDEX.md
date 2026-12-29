# IOSDecryptHub 当前源码与实现索引

当前 2.1.x 主线已收敛至待发布版本 `v2.1.1`（99 项设备总能力）与仓内 `cli/` `2.3.1`（21 项 MCP 工具，含 Mach-O Chained Fixups / Darwin `svc #0x80` / ARMv8.1 LSE 离线仿真；已通过 Windows 与远程 Mac `iPhoneOS27.3.sdk` 全量单测及双架构 `.deb` 构建，尚未合入 `main` 与发布至 APT/PyPI）。聚合工作区先读 [IDH总索引](../../docs/INDEX.md) 与 [当前源码身份](../../docs/active-work.json)，冻结候选验收源与实机当前安装身份仍分开核对。

| 要查什么 | 文档与实现入口 |
|---|---|
| 当前架构、历史与集成边界 | [产品架构](PRODUCT_ARCHITECTURE.md)、[进度](PROGRESS.md)、[能力解耦](ARCHITECTURE_DECOUPLING_2026-11-28.md) |
| 设备领域 API、任务与 IPC | daemon/idh_device_api.m、daemon/idh_session_service.m、contracts/idh-device-v1.json |
| Agent 领域能力与分发 | src/core/capabilities/、src/core/dh_capability_dispatch.m |
| Manager、scope 与加载 | app/、src/loader.m、[Manager说明](MANAGER_UI.md) |
| Hook、Trace 与调用流 | [Hook设计](HOOK_AND_TRACE_DESIGN.md)、src/core/、src/trace/ |
| 完整包与 LAN 监听 | Makefile、build_deb.sh、daemon/idh_http_listener.inc.m、[监听合同与门禁](LISTENER_BOUNDARY.md) |
| 电脑端 CLI 与 MCP 网关 | [cli/README.md](../cli/README.md)、[cli/docs/INDEX.md](../cli/docs/INDEX.md)、cli/src/idh/ |

独立检出时从本页和 README 定位；聚合库提供精确文件、符号与定向验证。源码存在、主线合并或旧验收记录都不代替当前环境的实测。

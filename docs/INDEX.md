# IOSDecryptHub 当前源码与实现索引

当前 main 已归并 2.0.0 领域能力与 LAN 最终候选源码；源码集成不等于新 Release/APT 或重新安装手机。聚合工作区先读 [IDH总索引](../../docs/INDEX.md) 和 [本次集成说明](CONVERGENCE_2026-11-30.md)，冻结验收源与实际安装身份仍分开。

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

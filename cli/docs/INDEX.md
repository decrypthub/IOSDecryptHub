# IOSDecryptHub/cli 当前实现与文档索引

本目录原为独立仓 `decrypthub/idh-cli`，自 2026-12-21 起并入 `IOSDecryptHub/cli/` 统一维护。main 已归并冻结 CLI `421f058d` 的应用服务、设备领域客户端与 CLI-owned MCP；配套 native 源为 `d9dcabd1`。2026-12-08 的 PR #11 是产品定位节点：电脑端插件专供桌面 Agent/AI Agent 设计，移除人类直接操作和阅读的 Web 面板，只保留命令行、库和 MCP 入口。源码集成不等于 PyPI 发布或本机已安装包变更。聚合工作区先读 [IDH总索引](../../../docs/INDEX.md)，独立检出从 README 与本页开始。

| 要查什么 | 当前实现入口 | 验证入口 |
|---|---|---|
| CLI/MCP 共用应用服务 | src/idh/application.py、src/idh/device_api.py | tests/test_device_application.py、tests/test_application_boundaries.py |
| 设备领域协议与 /api/device | ../contracts/idh-device-v1.json、src/idh/device_api.py | tests/test_device_application.py |
| CLI-owned MCP 与 mutation 门 | src/idh/device_mcp.py、src/idh/gateway.py | tests/test_device_mcp.py |
| CLI 与连接 | src/idh/cli.py、src/idh/connections.py | tests/test_agent_cli.py、tests/test_device_select.py |
| 进程工具传输 | src/idh/process_transport.py | tests/test_boundary_import_orders.py |
| 组件完整性与打包 | scripts/build_component.py、pyproject.toml | tests/test_component_build.py |

运行 pytest 必须明确 PYTHONPATH 指向当前 src，避免误测同名 site-packages。旧 HTTP-MCP 网关历史不代表当前领域客户端；测试路径、合同和能力边界以当前代码核实。见 [集成说明](CONVERGENCE_2026-11-30.md)。

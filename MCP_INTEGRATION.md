# 标准 MCP 接入边界

当前越狱版不在手机提供 MCP server，也不接受旧手机 `/api/mcp`。
电脑 `cli/`（PyPI `ios-decrypt-hub`）是可替换的应用调用层，由其标准 MCP 适配器向模型提供编排入口；设备调用统一经非 MCP `POST /api/device`。
Manager 通过已有认证的本机 device_request 使用同一设备领域执行器，不依赖电脑 CLI 是否运行。

能力目录共 13 个设备操作与 80 个进程操作；目录存在不等于运行时成功。写操作确认、精确 bundle/G/PID、错误与预算仍由实际设备边界验证，不由 MCP 提示替代。
文件/符号/Dump/诊断的大文件资源通过现有源身份校验路径读取；不能把期望代回贴为实际来源。

配置、命令行和 MCP 的现行使用说明由本仓 [`cli/README.md`](cli/README.md) 维护；本仓的权威设备合同是 `contracts/idh-device-v1.json`。
原手机 MCP、dev 与完整进程网页已删除，不留兼容别名或自动降级。独立 TrollStore 产品未随此变更。

参见 [能力解耦](docs/ARCHITECTURE_DECOUPLING_2026-11-28.md) 与 [原生领域/构建边界](docs/NATIVE_DOMAIN_BOUNDARY_2026-11-28.md)。

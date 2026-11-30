# IOSDecryptHub 源码与实现文档索引

聚合工作区优先读 [IDH总索引](../../docs/INDEX.md)，它区分本仓main和当前未合main候选；此页只导航本仓，不声明候选已合入。

| 要查什么 | 先读 | 实现入口 |
|---|---|---|
| 产品边界/真实进度 | [产品架构](PRODUCT_ARCHITECTURE.md)、[进度](PROGRESS.md) | daemon/idh_session_service.m、src/core/main.m |
| 设备服务/现有HTTP-MCP | [设备会话](DEVICE_SESSIONS.md) | daemon/idh_session_http.m、daemon/idh_device_apps.m |
| Manager与scope | [Manager](MANAGER_UI.md) | app/DHRootViewController.m、app/DHConfigStore.m、src/loader.m |
| Hook/Trace/调用流 | [Hook设计](HOOK_AND_TRACE_DESIGN.md)、[live上下文](LIVE_CONTEXT_TRACE.md)、[GCD](FLOW_STATE_AND_GCD.md) | src/core/dh_thunk.m、src/core/dh_flow.m、src/trace/ |
| 打包/仓归属 | [整合说明](REPOSITORY_CONSOLIDATION_2026-11-16.md) | build_deb.sh、Makefile |

文档里设计与实现混排时，先看日期和现状校注，再用指定入口核对。独立检出没有聚合库时按此页定位；不能假设存在候选特有的Mach transport、Device API或CLI应用服务。修改实现后回填相应专题页和此索引。

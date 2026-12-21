# AGENTS.md — idh-cli

## 2026-11-28 用户授权的能力解耦主线

本轮以docs/ARCHITECTURE_DECOUPLING_2026-11-28.md及contracts/idh-device-v1.json为准：设备核心独立于UI/CLI/MCP，CLI对外提供MCP，Manager是精简本机客户端；未来手机UI/AI可复用同一能力接口，但本轮不提前实现。本文旧“手机提供MCP/完整手机分析UI”描述为历史定位，已被该新决策取代。保留设备状态真源、已有能力、真实记录与Frida式信任，不做旧合同兼容。ADH当前UI只读参考，用于电脑面板一致性。


## 2026-11-27 用户裁定：当前越狱版不做旧版本兼容

- 用户明确没有遗留用户/版本；本轮统一重做 Agent、idhjd、Manager 与电脑端的协议和配置，匹配版本同批构建、部署、验收。禁止为旧 IDH 协议、旧配置形态保留回退、双栈或自动转换层；不再等待旧 schema1 客户端兼容审批。
- 不把“取消兼容”扩成删真实记录、丢已有功能或丢安全备份。标准 MCP 互通与应急源码/整包回滚不是旧产品版本兼容层。TrollStore 独立产品边界不变，不把无关产品迁移卷入本轮。
- 新合同未全部通过前不单独上线手机或电脑一侧；旧历史描述只作历史证据，不能驱动新版本自动降级或假称成功。


在 DecryptHub 聚合工作区中修改本仓前，先读 [共享 IDH 产品基线](../../.cursor/rules/idh-product-baseline.mdc)，再对照 [手机端产品架构](../IOSDecryptHub/docs/PRODUCT_ARCHITECTURE.md)、[已验证进度](../IOSDecryptHub/docs/PROGRESS.md) 和本仓 `README.md`。独立检出本仓时，先读 `README.md` 并按当前代码与可用真机证据核对，不猜测缺失的设备端行为。

本仓是 IDH 的设备连接、电脑面板和 MCP 客户端；手机 `idhjd` 才是数据与配置的真源。改电脑端前核对原版实际操作与其后端，不以保留标签、展示摘要、接通一个测试地址或编译通过代替功能验收。保留现有连接和未提交工作；临时预览与真实设备状态分开报告。

## 文档索引闭环（用户明确要求，2026-11-30）

<!-- IDH-DOCS-FIRST -->
聚合工作区先读 [IDH文档总索引](../docs/INDEX.md)，选择正确源码profile，再读对应实现模块页；查找和排障也适用。独立检出时先读 [本仓索引](docs/INDEX.md)。不得把私有候选的实现当成main。

改实现后同步更新模块文档、入口/合同/验证状态和代码映射，跑 IDH/docs/tools/check_idh_docs.py --check。先按索引点读，只有证据不足才扩大搜索；文档任务不无故触发构建/真机全回归。默认不新开子Agent。

## 本仓记忆（开工先读）

在本工作区（`X:/Project/github/DecryptHub-all`）开发时，开工前先读仓根 `MEMORY.md`（本机指针，指向工作区记忆仓库 `memory/repos/idh-cli/MEMORY.md`）；本仓可复用结论写回该账本，不写进本文件。记忆读写规则见工作区 `.cursor/rules/agent-learning.mdc`。

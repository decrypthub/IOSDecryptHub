# AGENTS.md — IOSDecryptHub/cli (`idh` CLI & MCP 网关)

本目录原为独立仓 `decrypthub/idh-cli`，自 2026-12-21 起并入 `IOSDecryptHub/cli/` 统一维护，与手机端共用仓根 `../contracts/idh-device-v1.json`。

## 2026-11-28 用户授权的能力解耦主线

本轮以 `docs/ARCHITECTURE_DECOUPLING_2026-11-28.md` 及 `../contracts/idh-device-v1.json` 为准：设备核心独立于 UI/CLI/MCP，CLI 对外提供 MCP，Manager 是精简本机客户端；未来手机 UI/AI 可复用同一能力接口，但本轮不提前实现。保留设备状态真源、已有能力、真实记录与 Frida 式信任，不做旧合同兼容。

## 2026-11-27 用户裁定：当前越狱版不做旧版本兼容

- 用户明确没有遗留用户/版本；匹配版本同批构建、部署、验收。禁止为旧 IDH 协议、旧配置形态保留回退、双栈或自动转换层。
- 不把“取消兼容”扩成删真实记录、丢已有功能或丢安全备份。标准 MCP 互通与应急源码/整包回滚不是旧产品版本兼容层。TrollStore 独立产品边界不变。
- 新合同未全部通过前不单独上线手机或电脑一侧。

在 DecryptHub 聚合工作区中修改本目录前，先读 [共享 IDH 产品基线](../../../.cursor/rules/idh-product-baseline.mdc)，再对照 [手机端产品架构](../docs/PRODUCT_ARCHITECTURE.md)、[已验证进度](../docs/PROGRESS.md) 和本目录 `README.md`。独立检出主仓时，先读 [../AGENTS.md](../AGENTS.md) 与 `README.md`。

本目录是 IDH 的设备连接和 MCP 客户端；手机 `idhjd` 才是数据与配置的真源。

## 文档索引闭环（用户明确要求，2026-11-30）

<!-- IDH-DOCS-FIRST -->
聚合工作区先读 [IDH文档总索引](../../docs/INDEX.md)，选择正确源码 profile，再读对应实现模块页；查找和排障也适用。独立检出时先读 [本目录索引](docs/INDEX.md) 与 [主仓索引](../docs/INDEX.md)。不得把私有候选的实现当成 main。

改实现后同步更新模块文档、入口/合同/验证状态和代码映射，跑 `IDH/docs/tools/check_idh_docs.py --check`。先按索引点读，只有证据不足才扩大搜索；文档任务不无故触发构建/真机全回归。默认不新开子 Agent。

## 本仓记忆（开工先读）

本目录归属 `IOSDecryptHub` 主仓，开工前读主仓根 [../AGENTS.md](../AGENTS.md) 及 `MEMORY.md` 指针（历史 CLI 记忆见工作区 `memory/repos/idh-cli/MEMORY.md`）。

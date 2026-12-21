# IDH CLI 全分支与最终候选集成 · 2026-11-30

用户明确授权归并全部分支。解决树采用已验收冻结 CLI `421f058d`，与 native `d9dcabd1` 匹配；本轮只附加文档入口，不改变运行源码，不发布 PyPI、产品或手机安装。

- 保留全部原 main、本地任务分支历史。历史 README/模型指令中的旧设备直转无 mutation 门、HTTP MCP 通道描述已由候选当前协议取代，不能原样恢复。
- 同一条持续研发链的分支已在当前候选累计解决；退役双栈/旧 UI 实验保存在父事务，不重新带回当前运行树。

## 合并历史入口

- `refs/heads/codex/idh-capture-layout-20261128`：`8c99f6f69892dc6ff8d3288720a6485cbfe46f6f`。
- `refs/heads/codex/idh-ui-adh-capture-20261128`：`8c99f6f69892dc6ff8d3288720a6485cbfe46f6f`。
- `refs/heads/codex/idh-ui-board-capture-20261128`：`acc1bbf655ef3a9c25e03d504324ee911efdf0e4`。
- `refs/heads/codex/idh-ui-device-help-20261128`：`ed15e40fb08cb36f2b236aabde83b0c4e17fff5d`。
- `refs/heads/codex/idh-ui-lifecycle-20261128`：`8c99f6f69892dc6ff8d3288720a6485cbfe46f6f`。
- `refs/heads/feat/idh-adh-ui-20261128`：`9cef110e4ae58918ef55ce68c0891c23173e47ed`。
- `refs/heads/feat/idh-application-20261128`：`3c050ff3e58fff7c38064c2beac10f69c6f6dd68`。
- `refs/heads/feat/idh-ux-overnight-20261127`：`8c99f6f69892dc6ff8d3288720a6485cbfe46f6f`。
- `refs/heads/main`：`608b5cc3397521d6ef66b75f7865224e9624e6e5`。

## 验证边界

明确 PYTHONPATH 测当前源码；既有冻结包、Windows/Mac 和手机验收不声称本轮重跑。源码集成、安装命令及公开发版是不同状态。

## 原脏工作树保全与冲突解决

以下临时 WIP 的原文件已经逐字节保护，源码差异以已验收冻结候选逐项解决；其旧实现/试验不重新成为当前执行路径。此次合并将原始内容完整纳入 Git 历史，父事务另保留文件快照与补丁。

- `wip/convergence-preserve-20261130-08` / `fa5c48a1db12cf1876d952fa3249be1ac4fd0277`：2 个改动路径，源文件字节保全，当前树采用最终候选与文档入口。
- `wip/convergence-preserve-20261130-09` / `bab4f614001899e9e584cf6455df2e65db248048`：36 个改动路径，源文件字节保全，当前树采用最终候选与文档入口。
- `wip/convergence-preserve-20261130-10` / `137dabeffb5071866ab1dd3be369cff19530b9db`：12 个改动路径，源文件字节保全，当前树采用最终候选与文档入口。
- `wip/convergence-preserve-20261130-11` / `e5121147a23523fa82f9e31ad6503cdf9e6df3c6`：38 个改动路径，源文件字节保全，当前树采用最终候选与文档入口。

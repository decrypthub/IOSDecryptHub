# IDH 全分支与最终候选集成 · 2026-11-30

用户明确授权归并全部分支。此变更只集成源码，不发布产品、不重新安装手机，也不改变既有冻结验收源。

- 已验收冲突解决源：`d9dcabd1dd244d1bed33ddcbdef1d093e41f42fa`。
- 保留原 main 历史：`4095347b4841b79d542f63b9e1ccdb5f3e493bd0`。
- 本次运行源逐文件保持冻结候选；额外修改仅文档与导航入口。历史 main 的旧协议说明由候选当前合同取代，不能把旧文档声称的设备直转无确认门带回当前 CLI-owned MCP。
- 多条本地分支属于同一研发演进链，修复在最终候选中累计集成；合并提交保留这些分支和已提交审查 head 的历史。分支差异中的旧单体、手机 MCP、容器 listener 试验由后续当前领域/Frida IPC/LAN 实现替代，不能盲目恢复。
- 未提交的独立 clear-review 两脚本由父事务完整保全：它们依赖已拆分的旧 `tool_clear_events` 单体与 Mac fixture，当前分层/clear 夹具已演进，不作为产品新能力塞回。旧 container transport 实验已在最终收口撤出，同样不复活。

## 合并历史入口

- `refs/heads/feat/idh-capabilities-20261128`：`92e6b41fc81d125f76d43d9de1d35f846af7f605`。
- `refs/heads/feat/idh-keychain-closeout-20261128`：`73f686e744843491c4a7a1de28e623898d3a4f34`。
- `refs/heads/feat/idh-persistence-20261128`：`c0cadc4db2f92774b1f34b5724d9a663544e6e65`。
- `refs/heads/feat/idh-ux-overnight-20261127`：`77d00db569138c0d231905748025ddc544ce333d`。
- `refs/heads/fix/idh-clear-events-memory-20261128`：`22c34b1e57c258afddaa63272c3fea1a5a7ea6b6`。
- `refs/heads/fix/idh-dladdr-pac-20261128`：`f4052339df0f50fd52201244b26590e9d8921ffa`。
- `refs/heads/fix/idh-export-path-20261128`：`0c6da7d63055c0f3ef80e8c0b1f5558a2e56ab47`。
- `refs/heads/fix/idh-manager-diag-export-20261128`：`b6cd676b77532af4176904da65e88101823d0edb`。
- `refs/heads/fix/idh-manager-filter-a11y-20261128`：`2f46887260b39c248a7b43cce03816af36f129e7`。
- `refs/heads/fix/idh-shared-io-owner-20261128`：`ddd62c5e46f2c99cc066e3e2129d256dd97274cc`。
- `refs/heads/fix/idh-unwind-proc-range-abi-20261128`：`b24419f68022dc3016889f37dc3a5ecf632a9fc6`。
- `refs/heads/main`：`4095347b4841b79d542f63b9e1ccdb5f3e493bd0`。
- `refs/heads/test/idh-v23-owned-fixture-20261128`：`272dbaa1215542c1fdc94d05b5be90d14cf703b5`。
- `detached:X:/Project/github/DecryptHub-all/.worktrees/idh-export-review-20261128`：`b79419fbc3d7bcf3d2bcff1e31c1380e7664dab2`。
- `detached:X:/Project/github/DecryptHub-all/.worktrees/idh-independent-clear-recheck-r2-ce06108-20261128`：`5f6164748a7549d47c2a7dbe231c2ec5a9447d3e`。
- `detached:X:/Project/github/DecryptHub-all/.worktrees/idh-independent-clear-recheck-r3-71fec629-20261128`：`a6d179a7cd456d6e34a0a62ad77f532ecd9e8f2c`。
- `detached:X:/Project/github/DecryptHub-all/.worktrees/idh-independent-clear-recheck-r4-f9528b6-20261128`：`cb461f45823f90c0309e29958032d7f0afc8f694`。
- `detached:X:/Project/github/DecryptHub-all/.worktrees/idh-independent-clear-recheck-r5-e3914d28-20261128`：`e342eb9ef4bb6c6e845eb9d0a745948264907da3`。
- `detached:X:/Project/github/DecryptHub-all/.worktrees/idh-independent-clear-review-4650572-20261128`：`4650572d901f405bcc45410596a003b24151751b`。
- `detached:X:/Project/github/DecryptHub-all/.worktrees/idh-independent-final-corrections-fbad1b7-20261128`：`9753f192a16b184e51e7126ba1a83b1844825cd6`。
- `detached:X:/Project/github/DecryptHub-all/.worktrees/idh-independent-ui-abi-review-20261128`：`7fa376ee6d6ec529927afc1a2e318317de1ad221`。
- `detached:X:/Project/github/DecryptHub-all/.worktrees/idh-lan-arch-20261128`：`22c34b1e57c258afddaa63272c3fea1a5a7ea6b6`。
- `detached:X:/Project/github/DecryptHub-all/.worktrees/idh-lan-final-native-20261128`：`22c34b1e57c258afddaa63272c3fea1a5a7ea6b6`。
- `detached:X:/Project/github/DecryptHub-all/.worktrees/idh-lan-network-20261128`：`22c34b1e57c258afddaa63272c3fea1a5a7ea6b6`。
- `detached:X:/Project/github/DecryptHub-all/.worktrees/idh-phase30-handlers-20261128`：`a4cda2a8242d2b64455d11ae05de6509980b3fc4`。
- `detached:X:/Project/github/DecryptHub-all/.worktrees/idh-shared-io-review-20261128`：`ddd62c5e46f2c99cc066e3e2129d256dd97274cc`。

## 验证边界

- 候选同字节校验、CLI 明确源码路径测试、文档索引检查由本轮事务保存命令与输出。
- 原生完整包/双机/回滚验收复用冻结源既有证据，未声称重新跑过。
- 本机状态与新 Release、PyPI、APT、手机实际安装必须分别报告。

## 原脏工作树保全与冲突解决

以下临时 WIP 的原文件已经逐字节保护，源码差异以已验收冻结候选逐项解决；其旧实现/试验不重新成为当前执行路径。此次合并将原始内容完整纳入 Git 历史，父事务另保留文件快照与补丁。

- `wip/convergence-preserve-20261130-02` / `bf046062548647924dc4815ce90b3f4543a3e0c7`：2 个改动路径，源文件字节保全，当前树采用最终候选与文档入口。
- `wip/convergence-preserve-20261130-03` / `f5f5371ac5bdde90ce0f1d4f74e34bf9740807ca`：2 个改动路径，源文件字节保全，当前树采用最终候选与文档入口。
- `wip/convergence-preserve-20261130-04` / `d11dfa84efa1a984b07d7e3910a7024fbfdbed40`：119 个改动路径，源文件字节保全，当前树采用最终候选与文档入口。
- `wip/convergence-preserve-20261130-05` / `732116838d90e09abed5aaef1f04e77557064c58`：152 个改动路径，源文件字节保全，当前树采用最终候选与文档入口。
- `wip/convergence-preserve-20261130-06` / `acbcee4aa17602379e7267de85025dd58e14f474`：19 个改动路径，源文件字节保全，当前树采用最终候选与文档入口。
- `wip/convergence-preserve-20261130-07` / `d70822fe793af2a4a5e831913e8be098a2f07c40`：1 个改动路径，源文件字节保全，当前树采用最终候选与文档入口。

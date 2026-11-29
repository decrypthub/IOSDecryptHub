# 独占 Keychain 真机夹具

仅测试源码，不链接进产品。`closeout_fixture.m` 同时支持新独占 App 与显式授权的已有自有宿主 helper；任何版本都不在 constructor/main 自动加载 Agent、不在 constructor 操作 Keychain。

## 构建

在既有授权 Mac、全新输出目录中执行：

```sh
sh tests/build_closeout_fixture.sh OUT_APP app
sh tests/build_closeout_fixture.sh OUT_HELPER helper
```

App 只有自己的精确 application-identifier 和一个相同的 Keychain access group，没有通配/共享 group、platform/no-sandbox 权限。Helper 是正常 MH_BUNDLE，无额外 entitlement；必须先取得对具体宿主及测试条目的明确授权，不通过加权限或改签名信任规避平台拒绝。安装不能覆盖既有宿主或正在执行的 inode，同一 bundle 不应在应用扫描目录保留两个副本。

## 显式入口

App URL scheme 为 `idhcloseout-20261128`，支持 `://stage?value=seed|update|delete|absent`、`://crypto?value=INPUT`、`://leaf?value=INPUT`、`://file?value=INPUT`、`://system?value=TAG`、`://network?value=OWNED_URL`。`://load-agent` 只是显式测试动作，不证明 Loader 自动注入正常。

App 类 `IDHCloseoutFixture` 与 helper 类 `IDHAuthorizedKeychainCloseout20261128` 提供 `+fixtureInfo`、`+runStage:`、`+runCrypto:`、`+runLeafCrypto:` 等。当前进程调用必须绑定实际设备、bundle、PID/G，写操作明确确认。

- 新 App 的 service 为 `org.decrypthub.idhcloseout.20261128.security`，account 为 `owned-single-account-20261128`，每次查询都额外指定其独占 group。
- 已有宿主 helper 的唯一 service 为 `org.decrypthub.closeout.authorized.148.20261128.01`，account 为 `owned-explicit-20261128-01`。每个 Add/Copy/Update/Delete 字典同时限定 service + account + generic-password class，不枚举，不修改 access group，不写宿主文件。
- `seed` 首次精确查询必须返回 `errSecItemNotFound`；任何碰撞立即停止，不删除预存在条目。随后 Add/Copy；`update` Update/Copy；`delete` Delete/Copy，最终必须 NotFound。
- 输入分别为 UTF-8 `IDH_CLOSEOUT_SECURITY_INITIAL_20261128` 与 `IDH_CLOSEOUT_SECURITY_UPDATED_20261128`，均 38 字节。输出保留原始状态码及 hex/Base64，不把失败记为通过。

## 验证边界

同一输入对照 scope OFF 的无 Agent 基线、ON 的实际 Agent、恢复 OFF 后的再次执行；Agent 当前 PID/G 的事件、设备归档和真实 CLI 逐条按 sourceSeq/时间/API/字节对照。归档投影没有 G 时不能补造字段，应以当前代绑定 `get_event` 的真实回执另证来源。

`list_keychain_items` 仍是无过滤的产品枚举工具：禁止在已有宿主运行。本夹具仅在新 App 的独占 group 已证实且没有任何其它条目时验证该枚举；已有宿主 helper 永远不调用枚举。

`runLeafCrypto:` 明确导入并实际执行 SHA224/SHA384、SHA1 与 SHA224 流式、HMAC 流式原生调用；其 forwarding-original readiness 不是 import 覆盖率或命中计数。输出应另用独立实现复算，不能为消掉历史 hookFails 改计数。

2026-11-28 当前 2.0.0 合同3验证中，新独占 App 在 RootHide 普通沙盒内对模式标记/socket 的 lstat 实返 EPERM，显式加载 Agent 也没有形成在线代。这条失败保留，不能由其它宿主的 Keychain 成功替代。经明确授权后在既有自有 Demo 加载 helper 的闭环是另一条验证路径。Helper 从临时目录映射被系统 sandbox 拒绝时应保留原错误，按正规可执行库位置安装新独占副本，而不是扩大权限。

最后精确清理唯一测试项、恢复完整 scope/settings/revision；临时 ObjC Hook 要 hard restore 原 IMP 并核验无活动 Hook/在途调用。retired 审计槽与已注册 helper 类可能保留到宿主自然退出，不通过重启用户宿主掩盖残留。原始物理记录不进 Git，保留在本机受控证据目录。

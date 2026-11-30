# Agent 回环与 daemon 显式 LAN 门禁

## 职责与合同

- `src/server/http_server.m` 的 `try_bind` 只绑定 `127.0.0.1`，`dh_listen_remote_enabled` 恒为 NO；Agent 不读取 `IDHSessionRemotePath`，不是第二个 LAN 入口。
- `daemon/idhjd.m` 将持久化的显式 LAN 意图交给 `IDHHTTPListener`，并原样传递 `remoteListenChange(enabled)`。默认无标记时回环；显式 ON 才允许 `0.0.0.0`。
- `daemon/idh_http_listener.inc.m` 的 `openListenerRemote:` 保留 ON/OFF 两条绑定分支；OFF 断开远端连接并保留本机，失败 ON 只回退/重试回环。
- 手机显式开启 LAN 后，电脑 CLI 仍可直调 daemon 的 `idh.device/1` 及经目标/代际围栏代理的进程资源。没有删除 LAN、增加配对审批或恢复手机 MCP。

## 门禁与可复现反例

```sh
bash tests/verify_architecture.sh
python3 -B tests/http_listener_boundary_test.py --self-test
make test-http-listener
```

架构门不再要求 Agent 复用 daemon 的 LAN 标记，而是禁止该引用，调用新的跨平台源码检查。检查命中 `try_bind`、实际传给 `bind` 的地址、daemon 启动意图/开关转发和失败关闭路径；先去掉注释，不能靠保留无效回环字样蒙混通过。源码门禁为有意的 fail-closed 拼写/结构约束，不是通用 ObjC 语义分析。

`--self-test` 在临时目录复制四个监听责任文件，逐一注入并拒绝九种反例：Agent 全接口/条件 LAN/读标记，daemon 无条件 ANY/永久回环/启动强制 ON/忽略 OFF/失败 ON 自动重开 LAN/OFF 不断开远端。反例不修改生产文件。永久回环的 daemon 也必须失败，防止以删掉电脑 LAN 能力换绿灯。

`tests/http_listener_test.py` 在 macOS 编译实际生产控制器，由 `tests/http_listener_test.m` 通过真实 TCP 检验默认回环、ON 接受 LAN、OFF 拒绝新连接/断开旧远端但保留本机、30 次切换、FD 与端口冲突恢复。无 macOS Foundation 或无非回环 IPv4 时返回 77（SKIP），不能当成运行通过。完整包验证 workflow 已接入此既有入口；是否实际执行以 exact run 日志为准。

## 本次验证边界（2026-11-30）

冻结基线 `21f676ff` 的架构门为 `PASS=44 FAIL=1`、exit 1，唯一失败是旧“进程工具复用 idhjd 的标记常量”。本次不改运行网络实现；静态门禁、回滚、独立反例与完整包 CI 分开记录。Windows 的源码/隔离夹具通过不能证明 macOS 编译、完整 deb 或真机网络通过；不操作手机、发布、合并或更新 APT。

[返回源码索引](INDEX.md) · [进度](PROGRESS.md)

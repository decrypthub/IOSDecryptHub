# 自有 closeout fixture 的正常定向安装

仅供 `org.decrypthub.idhcloseout.20261128`，固定安装目录
`/var/jb/Applications/IDHCloseoutFixture20261128v2.app`。不是任意 App 安装器；
不启动默认业务 App，不停止其他 App，不重启服务、不改系统缓存、不接触 Keychain。

## 安装路径

1. 在 Mac 上构建、正常签名本 fixture。源 `.app` 必须已通过
   `codesign --verify --deep --strict`，包含正确 bundle identifier、当前最小系统 15.0
   和现有 normal-container entitlement 集。工具只校验，不重签、不增删 entitlement。
2. 运行 `python3 package_normal_fixture.py SIGNED_APP FRESH_PACKAGE_DIR`。
   它仅封装三个签名文件及 `_CodeSignature` 目录，生成确定性 USTAR、SHA 清单和 manifest；
   拒绝 AppleDouble、额外资源、链接、错误 bundle、错误权限及签名错误。
   不使用会隐式注入 AppleDouble 的 Mac 目录归档/覆盖安装方式。
3. 通过已授权的环境传输整个 package 以及 `install_normal_fixture.sh` 到该测试手机的
   专属临时目录。连接参数只从本机记忆读取，不写入脚本/文档。
4. 调用已授权 launcher 的 `kill_app`，参数只能是上述 bundle。安装器自身不终止进程；
   目标仍运行会返回 75。然后在手机运行 `sh INSTALLER PHONE_PACKAGE_DIR`。
   安装器校验成员、SHA 和现有 0:0/0755/0644 权限，异常直接拒绝，绝不以 chmod/chown 修绿。
   当前已安装的签名候选目录必须存在。写前保存完整 before.tar 和 SHA；仅已知的
   `._IDHCloseoutFixture` 会被移到备份目录，不删除未知资源或跨目标清理。
5. 安装器仅解包签名原字节、复核 SHA，并执行这个目录的 `uicache -p`。
   它不将注册成功冒充启动成功。调用同一 launcher 的 `launch_app`，只指定该 bundle，
   再核对 frontmost、PID、UID 501、User 注册、原数据容器及不变 entitlement。

缺少本 fixture、构建/签名环境或已授权连接时应明确 SKIP；不能假 PASS 或自动换目标。
包目录的 `last-install-workdir` 和 stdout 给出精确备份目录，保留回退证据。
回退时也必须先仅停止此 fixture、校验备份 SHA，再仅恢复这个目录并定向注册；
禁止全局 uicache、服务重启、权限放宽或清空数据容器。

## 2026-11-29 实测边界

- 初始匹配候选的 launch 返回 LSApplicationWorkspace NO。
- 精确恢复已备份原件、定向注册后原件可启动；重新安装清洁匹配候选也可启动。
  候选可执行文件仍是同一 SHA，并非将旧版留在设备冒充修好。
- 旧安装残留 AppleDouble 会令 Mac strict 资源封签检查失败；仅去掉它可恢复 strict 检查。
  但再次补回该文件未重现运行时拒绝，因此**不能唯一归因**初始 LS NO；注册/签名状态
  的具体系统内因仍未证实。不得把此反证隐藏成“AppleDouble 唯一根因 PASS”。
- 本安装器实装 exit 0；随后冷停确认目标进程消失，再冷启动确认前台成功。
  已累计观察三次冷启动，UID/GID 501、User、原容器和 entitlement 均未改变。
- 未做容器外写入或 Keychain 行为探针；不将签名/进程元数据等同于完整沙盒渗透验收。

此文件和两个助手是独立补丁；不改 Agent/daemon/Manager 产品源码或本 fixture 可执行文件。

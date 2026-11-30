# root-only Darwin / iOS 传输权限测试

`sandbox_transport_runtime_test.m` include **实际生产 helper**，不复制替代算法、不 fake UID0/getpeereid。源码参数是 `IDH_SANDBOX_TRANSPORT_SOURCE`。不链接 ipc.m；测试自己定义相对路径常量，随后在专属 `mkdtemp` 根目录 chdir，绑定自己的真实 root AF_UNIX listener。测试根目录之外不写；不访问生产 socket、service 或 Applications。

## root 的精确编译命令

在 root 的新隔离 Mac 工作目录执行，先按 SHA 复制测试和选定生产源码。`N4` / `NN` / `OLD` 是对应 Mac 隔离路径，不是共享树。

```sh
set -eu
N4=/ABS/isolated-current-native
NN=/ABS/isolated-network-tests
OLD=/ABS/exact-baseline/daemon/idh_container_transport.m
OUT=/ABS/new-transport-evidence
mkdir -p "$OUT"
TEST="$NN/tests/sandbox_transport_runtime_test.m"
for LABEL in baseline modified; do
  SOURCE="$N4/daemon/idh_container_transport.m"
  [ "$LABEL" != baseline ] || SOURCE="$OLD"
  xcrun --sdk macosx clang -std=gnu11 -fobjc-arc -fblocks \
    -Wall -Wextra -Werror -I "$N4/daemon" \
    "-DIDH_SANDBOX_TRANSPORT_SOURCE=\"$SOURCE\"" \
    -framework Foundation "$TEST" -o "$OUT/transport-$LABEL-macos"
  # 普通 Mac 用户必须 exit77/SKIP，不可假装 UID0。root 自行选择既有授权执行路径。
done

SDK=$(xcrun --sdk iphoneos --show-sdk-path)
for LABEL in baseline modified; do
  SOURCE="$N4/daemon/idh_container_transport.m"
  [ "$LABEL" != baseline ] || SOURCE="$OLD"
  for ARCH in arm64 arm64e; do
    xcrun --sdk iphoneos clang -std=gnu11 -arch "$ARCH" -isysroot "$SDK" \
      -miphoneos-version-min=15.0 -fobjc-arc -fblocks -Wall -Wextra -Werror \
      -I "$N4/daemon" "-DIDH_SANDBOX_TRANSPORT_SOURCE=\"$SOURCE\"" \
      -Wl,-no_fixup_chains -framework Foundation "$TEST" \
      -o "$OUT/transport-$LABEL-$ARCH"
  done
  xcrun lipo -create "$OUT/transport-$LABEL-arm64" "$OUT/transport-$LABEL-arm64e" \
    -output "$OUT/transport-$LABEL-ios"
done
```

root 按**既有批准的诊断签名与 installed-bootstrap 执行路径**签名/执行同一个胖二进制；不要在 `/tmp` 直接执行并把 RootHide 137 当测试回归，不新增 App entitlement 或改 App/系统目录权限。每条实际命令保存 argv、输入、stdout、stderr、exit；首个失败不覆盖。

## 真实测试与边界

- 初始实际 geteuid 不为 0：不创建任何 fixture，`SKIP` / exit77。
- root 初始化 umask0077；真实 helper 创建 `.idh3` 后必须 UID0 / 0755。
- fork 子进程真正 setgroups/setgid/setuid 到 501，再建立 socket。客户端 getpeereid=0，root accept getpeereid=501；没有 fake 根身份。
- UID501 实际尝试 rename/unlink/移出 `s`，应拒绝；canary 字节、dev/inode、UID501、0600、link count 保全。
- 预存 UID501 `.idh3` 目录、普通文件、符号链接不能被删除/chmod/跟随。
- UID501 整体 rename root directory 后，用原 held dirfd 撤销旧 alias；替换的 UID501 同名目录不能被采用/改权限。
- 600 轮 root publish/unpublish 与 UID501 真实目录 rename 并发，保留 canary 的字节、inode、权限与 link count；没有实际 rename 就 SKIP 而非 PASS。
- **确定性攻击 barrier**：测试编译期重命名 `mkdirat` / `renameatx_np` leaf。wrapper 先调用真实 mkdirat 或在真实 renameatx_np 前，用 pipe 暂停；真实 UID501 子进程把另一个 root0700 合成私有目录移入 `.idh3`；然后真实生产逻辑继续。旧 mkdir→open→fchmod 版应暴露 mode0700 被放宽/501 可读；新 staging+RENAME_EXCL 版应保留 mode0700、拒绝读取。叶子 syscall、权限、rename、canary 都是真实的，不是替代算法。
- 若当前生产不再走这两种 leaf，barrier 未命中明确 SKIP；不能推断攻击已覆盖。

只有 `fail=0 && skip=0` 才 exit0；任意失败 exit1，缺必需条件/未命中用 exit77。fixture 根目录始终打印并保留，不做递归清理。

**这仍不是 App sandbox 验收**：UID501 子进程不是通过正常 App launcher 得到的真实沙盒 App。它证明 POSIX/内核 peer credentials；两机正常 App HOME/容器映射/沙盒连接还要由 root 独立实测。

## 真正旧版来源

root 提供原件：`X:/Project/github/DecryptHub-all/IDH/_scratch/idh-closeout-20261128-01/lan-finalization-20261128-01/container-transport-before-staging.m`。

SHA256 `dc432fb9e07c2304f1f34f079c5b260bcb1869b7277165c62b5c8cb55219b967`，6471 B。逐字节副本与相对依赖位于 `network-evidence/transport-runtime/baseline/`。我最先保存的 `idh_container_transport.pre-staging.m` 名字有误，它已是新版；metadata 有显式更正，**不得**当旧反例。

## 可选的最小生产测试接口建议（未擅改 N4）

若 root 要测真实 refresh/discovery 故障与容器轮换，建议把当前函数体原样抽为 `static IDHRefreshContainerTransportAt(NSArray *scope, NSString *base)`，公开 `IDHRefreshContainerTransport` 只传现有固定 Applications base。测试 include 后传专属目录；再以测试作用域的目录列举/pread 叶子注入失败。这样不碰真实 Apps、不替换算法、不开放新产品 API。

还要补一个生命周期检查：成功 listing 中旧 HOME 已确认消失/换 inode时，应撤销并关闭原 retained fd；不能把“未知保留”变成每次容器轮换永久积累 fd。该项当前测试不调用硬编码真实 Applications 的 refresh，未冒称覆盖。

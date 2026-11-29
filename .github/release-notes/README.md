# release-notes

发版说明目录。文件名必须是 **`<版本号>.md`**（不带 `v`），例如 `1.28.50.md`。

**2026-11-29 校注——现行发布流程**：仓内**没有**可执行的 `release.yml`（`.github/workflows/` 只有 `build.yml` 与 `native-control.yml`，二者只做构建与门禁验证，不创建 Release）；`scripts/publish_release.sh` 是早期单 dylib 资产的遗产发布器，不是整包 / APT 发布闭环，不要把它当现行流程引用。现行实际流程是人工发布：

1. CI（`build.yml` / `native-control.yml`）构建并验证完整包；
2. 发版人按本目录的 `<版本号>.md` 手工创建 GitHub Release，上传 rootless / RootHide 两份 deb 与 `SHA256SUMS`；
3. APT 索引（`Packages` / `Release` / 签名）在仓外生成并发布到 `https://ios.decrypthub.com`，本仓 `repo/` 只存签名公钥。

所以这个目录的作用是**给人工发版提供文案**：发版前把 `<版本号>.md` 放进这个目录一起提交，创建 Release 时正文直接采用它。

写法参考最近正式 Release（`gh release view v1.28.50`），建议分「新增与修复 / 验证 / 安装与边界」几段，
并把真机验证结果写进「验证」段。

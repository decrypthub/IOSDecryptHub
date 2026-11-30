# Manager 状态诊断：文件导出而非分享活动枚举

独立点击的实际 iOS IPS 表明，原导出进入 `UIActivityViewController` 后，
故障线程位于 SharingUI 的 AirDrop activity image → IconServices → CoreImage
GLContext 路径。它不是当前证据下的 JSON 序列化异常；也不能由此宣称已确定
底层系统/PAC/OpenGL 根因。本修正只将本来就是单个 JSON 的动作，改用标准
`UIDocumentPickerViewController(initForExportingURLs:asCopy:YES)`。
不禁用系统服务、不更改越狱环境、不隐藏导出功能，不添加协议或认证层。

## 保留的实际行为

- `deviceStatus`、`readError`、`installedVersion` 仍是原始快照，原子写入唯一临时
  JSON；不包含采集 payload，不改设置/历史记录。
- 源 URL 与 picker 持有到当前 picker 完成/取消；重复点击和过期/外来回调不能
  替换或清除当前导出。以 copy 模式导出，不删除用户选择的目的文件。
- 成功/取消在原连接行显示明确结果，并发出可访问性通知；缺失临时目录、JSON/
  原子写入错误、空保存回执和临时源清理错误均显示错误，不静默返回。
- 只清理本次唯一临时源；已不存在不误报清理失败，真实权限错误不隐藏。

## 主机夹具与边界

```sh
python3 -B tests/manager_diagnostic_export_test.py \
  --artifacts "$(mktemp -d /tmp/idh-manager-diagnostic-XXXXXXXX)/results"
```

要求非 root macOS。夹具原样抽取实际 tap、export、result/error 与 delegate 方法。
Foundation JSON、原子写入、读回、chmod 后的权限拒绝、源清理均是真实 I/O；
目录发现仅映射到新建 `/tmp/idh-manager-diagnostic-*`，绝不写实际用户 Documents。
UIKit 呈现/文件选择/系统复制完成回调是明确的测试 doubles，不运行 AirDrop，
不模拟原 SIGSEGV，也不证明 UIKit 原生渲染或设备文件提供者可用。
旧 handler 的主机负例只证明它实际选了分享路径，不冒充重现 GLContext 崩溃。

真实 UIKit 的 arm64/arm64e 整文件编译另行记录。完整包仍由主执行者统一构建，
两机都必须实际点导出、取消、再次导出并保存到文件，再核验 JSON 与原状态快照
及临时源生命周期。完成这些之前不得标记物理修复 PASS。

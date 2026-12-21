# Keychain 与沙盒文件取证

适用场景：排查 App 在本地持久化的密钥、Token、证书、设备指纹、SQLite/Plist 缓存与临时文件，并与运行时读写行为建立对应关系。

## 1. Keychain：时点枚举与 Hook 观测互补

1. **存量盘点**：调用 `list_keychain_items` 枚举当前进程权限组内可读的 Keychain 条目（`genp`、`inet`、`cert`、`keys` 等）。
2. **动态追踪**：调用 `query_events` 查看 `Keychain` 分类事件，捕捉 `SecItemAdd` / `SecItemCopyMatching` / `SecItemUpdate` / `SecItemDelete` 的实时读写调用栈。
3. **已知边界须主动提醒用户**：
   - Secure Enclave 私钥硬件隔离，无法导出明文私钥，只能观测签名/加解密调用（`SecKey*`）；
   - 当 App 使用 `kSecMatchLimitAll` + `kSecReturnData` 一次性批量读取多条 Keychain 记录时，Hook 事件可能仅展开首条明文，需结合 `list_keychain_items` 互证；
   - 越狱环境下受 `securityd` 权限组约束，只能枚举当前目标 App 自身 entitlement 允许访问的条目。

## 2. 沙盒文件：区分“文件浏览”与“文件 Hook 事件”

1. **主动查看目录与内容**：使用 `list_files`、`read_file` 浏览 App 沙盒（`Documents`、`Library/Preferences`、`Library/Application Support`、`Caches`、`tmp`）。
2. **动态文件访问审计**：用 `query_events` 查文件/系统分类，看清业务流程实际 `open` / `write` / `unlink` / `rename` 的精确路径与调用栈（注意系统高频噪声，先按路径关键字过滤）。
3. 发现疑似加密的本地配置或数据库时，把文件路径与同时间窗的加密事件（`query_events`）或 `hook_file` 调用栈对照，确认加解密密钥来源。

## 3. 证据导出与敏感数据保护

- 需要离线保留证据时，经用户确认后调用 `idh_export_events`（`allow_mutation=true`），按 `bundleId`、分类与 `afterSeq`/`untilSeq` 导出最小必要范围。
- 导出文件可能包含真实密钥、Token、明文和用户数据：提示用户在本地妥善保管，切勿直接提交到代码仓或公开分享。

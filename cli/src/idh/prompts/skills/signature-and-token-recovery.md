# 接口签名与 Token 算法定位闭环

适用场景：需要还原请求头/请求体中的签名（如 `sig`、`sign`、`X-Sign`、`token`）或加密参数生成逻辑，产出可离线复算的脚本。

## 1. 先建立最小可复现证据，不要一上来反汇编全镜像

1. 用 `idh_list_processes` 确认目标 App 的 `bundleId` 与当前 `processGeneration`（App 重启后必须重新获取，不能复用旧代际）。
2. 让用户或测试流程在 App 内触发 1 次目标接口，用 `idh_call_operation` 调用 `query_events`（先看 `category:"net"`）定位目标 URL、请求头、请求体以及时间戳 / `seq`。
3. 记住本次请求的 `seq` 或关键字段字面量，作为锚点。

## 2. 同时间窗关联密码学原语

1. 调用 `correlate_request` 获取目标网络请求前后的加解密、摘要、HMAC、Keychain 事件。
2. **因果边界**：`correlate_request` 只证明“同时间窗共现”，不是因果证明。必须核对以下至少一项才可确认因果链：
   - 共享应用层调用栈帧（`symbolicate` 核对主程序或 SDK 帧）；
   - 同一线程 ID，或通过 `async-causal-chain` 技能确认的显式异步调度边；
   - 静态反汇编确认的直接调用路径；
   - 或输出值（hex/base64）与请求签名/密文字节直接匹配。
3. 未满足以上条件时，必须明确标注为“同窗共现、未验证因果”。

## 3. 回到调用点与参数语义

1. 对命中的加密/摘要事件调用 `get_event` 拿到完整 `input` / `output` / `key` / `iv` / 调用栈。
2. 对栈中应用层地址调用 `symbolicate`：检查 `symbol_source` 与 `confidence`；`dladdr_nearest` / 低置信度只当线索，不当真实函数名。
3. 对候选函数调用 `disassemble_function`（优先用返回的 `resolved_start`）或 `analyze_function`，确认输入拼接顺序、固定盐值（salt）、编码方式（hex 大小写 / Base64 / URL encode）。
4. 若标准加密分类全空但网络层已有签名或密文，转读 `static-linked-crypto` 技能（排查静态链接库或自研算法）。

## 4. 离线复算与多样本闭环（必须完成）

1. 根据提取到的算法、密钥、盐值与拼接规则编写独立 Python 复算脚本。
2. **单样本一致不够**：至少抓取 **2～3 次**不同参数/时间戳/nonce 的真实请求，全部离线复算逐字节一致。
3. 若出现某字段随请求变化且来源不明，检查 `list_keychain_items`、本地配置文件（`list_files` / `read_file`）或动态 Hook 参数构造点（见 `dynamic-hook-and-trace`）。
4. 输出结论时严格区分**已实证事实**（附带工具名 + 事件 `seq`/地址）与**推断假设**。

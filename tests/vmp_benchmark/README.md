# IDH Cross-Platform Compiled VMP Benchmark (iOS ARM64 Mirror)

本目录为 `ADH/AndroidDecryptHub/vmp-benchmark/` 的 iOS ARM64 镜像副本，共享同一份 C99 / ARM64 汇编核心实现与 Python Ground-Truth Oracle（`tools/vmp_cc.py`），并额外提供 Objective-C 桥接类 `src/IDHVmpBenchmark.m` 以便集成到测试 App 或通过 `idh` 的 `objc_call` / `hook_method` / `hook_inline` / `trace_function` 实测。

## 在 macOS 构建（需要 Xcode iOS SDK）

```bash
cd IDH/IOSDecryptHub/tests/vmp_benchmark
make -f Makefile.ios
# 产物: build/libidhvmp_bench.dylib
```

## 重点验证场景（对应 IDH 2026-12-27 VMP 升级）

1. **L2 `vmp_x30_dispatch` 危险预检**：对 `vmp_x30_dispatch` 或 `vmp_l2_x30_vm_asm` 调用 `hook_inline` / `trace_live_arm` / `trace_function` 时，IDH 应在安装前由 `analysis_check_vmp_dispatcher_hazard()` 主动拒绝并指引使用 `idh analyze-binary` / `idh emu-run`，避免 QBDI 重写 `x30` 导致 App 崩溃；
2. **L2 151KB 白盒 AES LUT 与 `x30-ret-table` 分析**：`idh analyze-binary` 直接识别 `x30` 分发器与 151,552 B 白盒表；`idh analyze-trace --track-simd` 支持 512 KiB 白盒表聚合与 SIMD/NEON 污点追踪；
3. **L3 匿名堆加密 VM 仿真与密钥提取**：`idh emu-run --scan-aes` 在 PC 端零崩溃仿真 L1–L3 并自动捕获运行时展开的 AES-128 密钥调度表。

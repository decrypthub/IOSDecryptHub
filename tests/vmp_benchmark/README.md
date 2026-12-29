# IDH Self-Contained Compiled VMP Benchmark (ARM64)

本目录为 `IOSDecryptHub` 仓内自包含的 ARM64 编译型 VMP 基准套件（L1–L4），包含 C99 / ARM64 汇编实现、Python Ground-Truth Oracle（`tools/vmp_cc.py`）、按需自举构建器（`tools/ensure_bench_binary.py`）与 Objective-C 桥接类 `src/IDHVmpBenchmark.m`，不依赖任何外部兄弟仓库。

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

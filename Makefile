# IOSDecryptHub — 完整源码仓
#
# 本仓同时包含:
#   * 运行时分析引擎 dylib 的全部源码 (src/, 含第三方 fishhook / Capstone)
#   * 越狱加载器 (src/loader.m)、管理器 App (app/)、updater daemon (daemon/)
#   * 打包脚本 (build_deb.sh) 与发布产物 (vendor/)
#
# ---------- 常用命令 ----------
#   make                       编译越狱 rootless 引擎 (arm64)
#   make VARIANT=rootless      编译越狱变体 (arm64) —— deb 包里的引擎
#   make dist                  产出带版本号的 decrypt_helper-<version>.dylib
#   make deb                   打 rootless + roothide 两个越狱 deb
#   make test-updater          整包更新边界回归测试 (macOS，无需网络)
#
# 也可在 Linux/WSL 交叉编译: 需设置 IOS_SDK 指向 iPhoneOS SDK,
# CROSS_CC 指向支持 Apple target 的 clang, 然后 make linux。
#
# 依赖: macOS + Xcode (xcrun); 打 deb 另需 dpkg-deb / ldid / install_dylib

VERSION := 2.0.0
# Actual bundled QBDI and Swift fixtures require iOS15; do not claim iOS14.
PACKAGE_MIN_IOS := 15.0
TARGET  := decrypt_helper.dylib
.DEFAULT_GOAL := all
.PHONY: test-http-listener
test-http-listener:
	@python3 -B tests/http_listener_test.py; result=$$?; [ "$$result" = 77 ] || exit $$result

.PHONY: test-agent-heartbeat
test-agent-heartbeat:
	@python3 -B tests/agent_heartbeat_transport_test.py $(if $(IDH_SDK_ROOT),--sdk-root "$(IDH_SDK_ROOT)",)

.PHONY: test-agent-saturation
test-agent-saturation:
	@python3 -B tests/agent_heartbeat_transport_test.py --saturation $(if $(IDH_SDK_ROOT),--sdk-root "$(IDH_SDK_ROOT)",)

.PHONY: test-dump-source-fence
test-dump-source-fence:
	@python3 -B tests/dump_source_fence_test.py

.PHONY: test-process-resource-fence
test-process-resource-fence:
	@python3 -B tests/process_resource_fence_test.py

.PHONY: test-device-api
test-device-api:
	@if ! command -v xcrun >/dev/null 2>&1; then echo "SKIP: device API contract requires macOS Foundation"; else \
		mkdir -p build && xcrun clang -fobjc-arc -fblocks -Wall -Wextra -Werror -framework Foundation -framework CoreFoundation tests/device_api_contract_test.m daemon/idh_device_api.m -o build/device_api_contract_test && \
		./build/device_api_contract_test && \
		python3 -B tests/capability_validation_test.py && \
		python3 -B tests/device_service_test.py && python3 -B tests/process_control_test.py && \
		xcrun clang -Wall -Wextra -Werror -Isrc/core tests/capability_transport_test.c src/core/dh_health.c -o build/capability_transport_test && ./build/capability_transport_test; fi

.PHONY: test-capability-contract
test-capability-contract:
	@if ! command -v xcrun >/dev/null 2>&1; then echo "SKIP: capability contract requires macOS Foundation"; else \
		mkdir -p build && xcrun clang -fobjc-arc -fblocks -Wall -Wextra -Werror -framework Foundation -framework CoreFoundation tests/capability_result_contract_test.m -o build/capability_result_contract_test && \
		./build/capability_result_contract_test; fi

.PHONY: test-manager-surface
test-manager-surface:
	@python3 -B tests/manager_surface_test.py

.PHONY: test-hook-runtime test-hook-ios-build test-unwind-runtime test-flow-runtime
.PHONY: test-capture-policy

.PHONY: test-webkit-probe
test-webkit-probe:
	@if [ "$$(uname -s)" != Darwin ]; then echo "SKIP: WebKit task state fixture needs macOS Foundation"; else python3 -B tests/webkit_probe_state_test.py; fi

.PHONY: test-dlsym-redirect
test-dlsym-redirect:
	@if [ "$$(uname -s)" != Darwin ]; then echo "SKIP: dlsym fixtures need Darwin toolchain"; else \
		mkdir -p build && \
		xcrun clang -std=c11 -Wall -Wextra -Werror -Isrc/core src/core/dh_dlsym_redirect.c src/core/dh_capture_bindings.c tests/dlsym_redirect_test.c -o build/dlsym_redirect_test && \
		./build/dlsym_redirect_test; \
	fi

.PHONY: test-capture-bindings
test-capture-bindings:
	@if [ "$$(uname -s)" != Darwin ]; then echo "SKIP: receipt fixtures need macOS Foundation/runtime"; else \
		mkdir -p build && \
		xcrun clang -fobjc-arc -Wall -Wextra -Werror -Isrc/core -framework Foundation src/core/dh_capture.c src/core/dh_capture_bindings.c src/core/dh_capture_schema.m src/core/dh_capture_runtime.m tests/capture_bindings_test.m -o build/capture_bindings_test && \
		./build/capture_bindings_test; \
	fi

.PHONY: test-startup-policy
test-startup-policy:
	@if [ "$$(uname -s)" != Darwin ]; then echo "SKIP: startup fixtures need macOS Foundation/runtime"; else \
		mkdir -p build && \
		xcrun clang -fobjc-arc -fblocks -Wall -Wextra -Werror -framework Foundation tests/session_startup_budget_test.m src/session/idh_mach_transport.c -o build/session_startup_budget_test && \
		./build/session_startup_budget_test && \
		xcrun clang -fobjc-arc -Wno-incomplete-implementation -Isrc/core -framework Foundation src/core/dh_capture.c src/core/dh_capture_bindings.c src/core/dh_health.c src/core/dh_spoof.m src/hooks/behavior/hook_spoof_objc.m tests/spoof_runtime_activation_test.m -o build/spoof_runtime_activation_test && \
		./build/spoof_runtime_activation_test; \
	fi

.PHONY: test-product-contract
test-product-contract:
	@if [ "$$(uname -s)" != Darwin ]; then echo "SKIP: product contract fixture needs macOS Foundation"; else \
		mkdir -p build && \
		xcrun clang -fobjc-arc -Wall -Wextra -Werror -DDH_VERSION_STR=\"$(VERSION)\" -DIDH_MIN_SUPPORTED_IOS=\"$(PACKAGE_MIN_IOS)\" -framework Foundation tests/product_contract_test.m -o build/product_contract_test && \
		./build/product_contract_test; \
	fi

.PHONY: test-session-contract
test-session-contract:
	@if [ "$$(uname -s)" != Darwin ]; then echo "SKIP: session contract fixtures need macOS Foundation"; else \
		mkdir -p build && \
		xcrun clang -fobjc-arc -fblocks -Wall -Wextra -Werror -framework Foundation -framework CoreFoundation tests/capability_result_contract_test.m -o build/capability_result_contract_test && \
		./build/capability_result_contract_test && \
		xcrun clang -fobjc-arc -fblocks -Wall -Wextra -Werror -framework Foundation -framework CoreFoundation src/session/idh_session_ipc.m src/session/idh_mach_transport.c tests/session_frame_contract_test.m -o build/session_frame_contract_test && \
		./build/session_frame_contract_test; \
	fi


# Self-owned digest vectors; no devices or running App processes are touched.
test-capture-policy:
	@if [ "$$(uname -s)" != Darwin ]; then echo "SKIP: capture runtime fixture needs macOS CommonCrypto"; else \
		mkdir -p build && \
		xcrun clang -std=c11 -Wall -Wextra -Werror -pthread src/core/dh_capture.c tests/capture_digest_policy_test.c -o build/capture_policy_test && \
		./build/capture_policy_test build/capture-policy-test.conf && \
		xcrun clang -fobjc-arc -Wno-deprecated-declarations -Wno-incomplete-implementation -Isrc/core -Isrc/server -framework Foundation src/core/dh_capture.c src/core/dh_capture_bindings.c tests/digest_capture_runtime_test.m -o build/digest_capture_runtime_test && \
		./build/digest_capture_runtime_test build/digest-runtime-test.conf; \
	fi

.PHONY: test-capture-operations
# Self-owned CommonCrypto wrapper fixtures; no physical installation claim.
test-capture-operations:
	@if [ "$$(uname -s)" != Darwin ]; then echo "SKIP: crypto operation fixtures need macOS CommonCrypto"; else \
		mkdir -p build && \
		xcrun clang -std=c11 -Wall -Wextra -Werror -pthread src/core/dh_capture.c tests/capture_operation_policy_test.c -o build/capture_operation_policy_test && \
		./build/capture_operation_policy_test build/capture-operation-policy.conf && \
		xcrun clang -fobjc-arc -Wno-deprecated-declarations -Wno-incomplete-implementation -Isrc/core -framework Foundation src/core/dh_capture.c src/core/dh_capture_bindings.c tests/crypto_operation_capture_test.m -o build/crypto_operation_capture_test && \
		./build/crypto_operation_capture_test build/crypto-operation-test.conf; \
	fi

.PHONY: test-app-settings
test-app-settings:
	@if [ "$$(uname -s)" != Darwin ]; then echo "SKIP: capture settings fixture needs macOS Foundation"; else \
		mkdir -p build && \
		xcrun clang -fobjc-arc -Wall -Wextra -Werror -Isrc/core -framework Foundation src/core/dh_capture_schema.m src/core/dh_app_settings_schema.m daemon/idh_app_settings.m tests/app_settings_test.m -o build/app_settings_test && \
		./build/app_settings_test build/app-settings-test.json && \
		xcrun clang -fobjc-arc -Wno-incomplete-implementation -Isrc/core -framework Foundation src/core/dh_capture.c src/core/dh_health.c src/core/dh_capture_schema.m src/core/dh_app_settings_schema.m src/core/dh_capture_runtime.m src/core/dh_capture_bindings.c src/core/dh_noise.m src/core/dh_spoof.m src/core/dh_app_settings_runtime.m tests/app_settings_runtime_test.m -o build/app_settings_runtime_test && \
		./build/app_settings_runtime_test; \
	fi
.PHONY: test-operation-runtime test-unwind-recipes test-unwind-recipes-ios-build
.PHONY: test-swift-runtime test-dispatch-entry-runtime
.PHONY: test-control-runtime test-control-breakpoint-forward

CONTROL_MIG_SRC := build/control-mig/dh_control_mach.c
CONTROL_MIG_CLIENT_SRC := build/control-mig/dh_control_mach_client.c build/control-mig/dh_control_exc_client.c
$(CONTROL_MIG_SRC): tools/gen_control_mig.py
	python3 tools/gen_control_mig.py
$(CONTROL_MIG_CLIENT_SRC): $(CONTROL_MIG_SRC)
	@test -f "$@" || python3 tools/gen_control_mig.py
build/control-mig/dh_fixture64_mach.c: tools/gen_control_mig.py
	python3 tools/gen_control_mig.py --prefix dh_fixture64
build/control-mig/dh_fixture32_mach.c: tools/gen_control_mig.py
	python3 tools/gen_control_mig.py --prefix dh_fixture32 --protocol exc

test-hook-runtime test-hook-ios-build test-unwind-runtime test-flow-runtime test-operation-runtime test-unwind-recipes test-unwind-recipes-ios-build test-swift-runtime test-dispatch-entry-runtime test-control-runtime: $(CONTROL_MIG_SRC) $(CONTROL_MIG_CLIENT_SRC)

HOOK_TEST_CFLAGS = -DDH_VARIANT=$(DH_VARIANT_NUM)
HOOK_TEST_SRC := tests/hook_runtime_test.m src/core/dh_thunk.m src/core/dh_call_context.c src/core/dh_event.m src/core/dh_flow_swift.m src/core/dh_flow_dispatch.m \
    src/core/dh_hook_selftest.m src/core/dh_live_selftest.m src/core/dh_unwind.m src/trace/qbdi_live.m src/trace/qbdi_control.m src/trace/qbdi_control_selftest.mm src/core/dh_flow.m src/core/dh_flow_sources.m src/core/dh_flow_timers.m src/core/dh_flow_operations.m src/core/dh_flow_operation_selftest.m src/core/dh_flow_selftest.m src/core/dh_flow_cxx.mm \
    src/core/log_store.m src/core/dh_capture.c src/core/dh_noise.m src/core/dh_health.c src/core/dh_capability.c \
    src/core/fishhook.c src/core/dh_capture_bindings.c src/server/dh_log_json.m src/trace/dh_control_breakpoint.m $(CONTROL_MIG_SRC) $(CONTROL_MIG_CLIENT_SRC)

# 按扩展名区分 C / ObjC / ObjC++；全局 -ObjC 会把 C++ 异常 fixture 误编为 ObjC。

test-hook-runtime:
	@mkdir -p build
	clang -std=gnu11 -Isrc/core tests/hook_context_test.c src/core/dh_call_context.c -lpthread -o build/hook_context_test
	./build/hook_context_test
	clang $(HOOK_TEST_CFLAGS) -fobjc-arc -O1 -g -DDH_HAVE_INLINE=0 -Isrc/core -Isrc/server -framework Foundation $(HOOK_TEST_SRC) -lc++ -o build/hook_runtime_test
	python3 tests/run_hook_runtime_test.py build/hook_runtime_test

test-unwind-runtime:
	@mkdir -p build
	clang $(HOOK_TEST_CFLAGS) -fobjc-arc -O1 -g -DDH_HAVE_INLINE=0 -Isrc/core -Isrc/server -framework Foundation tests/unwind_runtime_test.m $(filter-out tests/hook_runtime_test.m,$(HOOK_TEST_SRC)) -lc++ -o build/unwind_runtime_test
	python3 tests/run_unwind_runtime_test.py build/unwind_runtime_test

test-operation-runtime:
	@mkdir -p build
	clang $(HOOK_TEST_CFLAGS) -fobjc-arc -O1 -g -DDH_HAVE_INLINE=0 -Isrc/core -Isrc/server -framework Foundation tests/operation_runtime_test.m $(filter-out tests/hook_runtime_test.m,$(HOOK_TEST_SRC)) -lc++ -o build/operation_runtime_test
	python3 tests/run_unwind_runtime_test.py build/operation_runtime_test

# Optional native host dependency: tools/build_dobby_macos.sh, separate from
# the iOS product libraries. The fixture library is loaded only by selftest.
test-swift-runtime:
	@if [ "$$(uname -m)" != arm64 ] || [ ! -f vendor/dobby/lib/macos-arm64/libdobby.a ]; then \
		echo "SKIP: native arm64 macOS Dobby unavailable; run tools/build_dobby_macos.sh"; \
	else \
		mkdir -p build && \
		xcrun swiftc -swift-version 5 -parse-as-library -O -emit-library -module-name IDHSwiftFixtures -target arm64-apple-macos12.0 tests/fixtures/IDHSwiftFixtures.swift -o build/IDHSwiftFixtures.dylib && \
		clang $(HOOK_TEST_CFLAGS) -fobjc-arc -O2 -g -DDH_HAVE_INLINE=1 -DDH_HAVE_QBDI=0 -Isrc/core -Isrc/server -Ivendor/dobby/include -framework Foundation tests/swift_runtime_test.m $(filter-out tests/hook_runtime_test.m,$(HOOK_TEST_SRC)) vendor/dobby/lib/macos-arm64/libdobby.a -lc++ -o build/swift_runtime_test && \
		python3 tests/run_unwind_runtime_test.py build/swift_runtime_test; \
	fi

test-dispatch-entry-runtime:
	@mkdir -p build
	clang -std=c11 -Wall -Wextra -Werror -Isrc/core tests/dispatch_callout_abi_test.c -o build/dispatch_callout_abi_test
	./build/dispatch_callout_abi_test
	@if [ "$$(uname -m)" != arm64 ] || [ ! -f vendor/dobby/lib/macos-arm64/libdobby.a ]; then \
		echo "SKIP: native arm64 macOS Dobby unavailable; run tools/build_dobby_macos.sh"; \
	else \
		mkdir -p build && \
		clang $(HOOK_TEST_CFLAGS) -fobjc-arc -O2 -g -DDH_HAVE_INLINE=1 -DDH_HAVE_QBDI=0 -Isrc/core -Isrc/server -Ivendor/dobby/include -framework Foundation tests/dispatch_entry_runtime_test.m $(filter-out tests/hook_runtime_test.m,$(HOOK_TEST_SRC)) vendor/dobby/lib/macos-arm64/libdobby.a -lc++ -o build/dispatch_entry_runtime_test && \
		python3 tests/run_unwind_runtime_test.py build/dispatch_entry_runtime_test; \
	fi

test-unwind-recipes:
	@mkdir -p build
	clang -std=c11 -Wall -Wextra -Werror -Isrc/core tests/unwind_recipe_test.c -o build/unwind_recipe_test
	./build/unwind_recipe_test
	clang $(HOOK_TEST_CFLAGS) -fobjc-arc -O1 -g -DDH_HAVE_INLINE=0 -Isrc/core -Isrc/server -framework Foundation tests/unwind_recipe_runtime_test.m $(filter-out tests/hook_runtime_test.m,$(HOOK_TEST_SRC)) -lc++ -o build/unwind_recipe_runtime_test
	python3 tests/run_unwind_runtime_test.py build/unwind_recipe_runtime_test

test-unwind-recipes-ios-build:
	@mkdir -p build
	xcrun --sdk iphoneos clang $(HOOK_TEST_CFLAGS) -arch arm64e -miphoneos-version-min=14.0 -fobjc-arc -O1 -g -DDH_HAVE_INLINE=0 -Isrc/core -Isrc/server -framework Foundation tests/unwind_recipe_runtime_test.m $(filter-out tests/hook_runtime_test.m,$(HOOK_TEST_SRC)) -lc++ -o build/unwind_recipe_runtime_test_ios
	ldid -S build/unwind_recipe_runtime_test_ios

test-hook-ios-build:
	@mkdir -p build
	xcrun --sdk iphoneos clang $(HOOK_TEST_CFLAGS) -arch arm64 -arch arm64e -miphoneos-version-min=14.0 -isysroot $(shell xcrun --sdk iphoneos --show-sdk-path) \
	    -fobjc-arc -O1 -g -DDH_HAVE_INLINE=0 -Isrc/core -Isrc/server -framework Foundation $(HOOK_TEST_SRC) -lc++ -o build/hook_runtime_test_ios
	ldid -S build/hook_runtime_test_ios

test-flow-runtime:
	@mkdir -p build
	clang $(HOOK_TEST_CFLAGS) -fobjc-arc -O1 -g -DDH_HAVE_INLINE=0 -Isrc/core -Isrc/server -framework Foundation tests/flow_runtime_test.m $(filter-out tests/hook_runtime_test.m,$(HOOK_TEST_SRC)) -lc++ -o build/flow_runtime_test
	python3 tests/run_unwind_runtime_test.py build/flow_runtime_test

# Separate native dependencies; never substitute a host archive into iOS.
test-control-runtime:
	@if [ "$$(uname -m)" != arm64 ] || [ ! -f vendor/dobby/lib/macos-arm64/libdobby.a ] || [ ! -f vendor/qbdi/macos-arm64/lib/libQBDI.a ]; then \
		echo "SKIP: native macOS Dobby/QBDI unavailable; run tools/build_dobby_macos.sh and tools/build_qbdi_macos.sh"; \
	else \
		mkdir -p build && \
		clang -arch arm64 -dynamiclib -fobjc-arc -O1 -g -Isrc/trace tests/fixtures/IDHControlNativeFixtures.mm -lc++ -Wl,-install_name,@loader_path/IDHControlNativeFixtures.dylib -o build/IDHControlNativeFixtures.dylib && \
		clang -arch arm64 -dynamiclib -fobjc-arc -O1 -g -Isrc/trace -framework Foundation tests/fixtures/IDHControlFixtures.mm build/IDHControlNativeFixtures.dylib -lc++ -Wl,-install_name,@loader_path/IDHControlFixtures.dylib -o build/IDHControlFixtures.dylib && \
		clang $(HOOK_TEST_CFLAGS) -arch arm64 -fobjc-arc -O1 -g -DDH_HAVE_INLINE=1 -DDH_HAVE_QBDI=1 -Isrc/core -Isrc/server -Isrc/trace -Ivendor/dobby/include -Ivendor/qbdi/macos-arm64/include -framework Foundation tests/control_runtime_test.m $(filter-out tests/hook_runtime_test.m,$(HOOK_TEST_SRC)) src/trace/qbdi_trace.m vendor/dobby/lib/macos-arm64/libdobby.a vendor/qbdi/macos-arm64/lib/libQBDI.a -lc++ -o build/control_runtime_test && \
		python3 tests/run_control_runtime_test.py build/control_runtime_test && $(MAKE) test-control-breakpoint-forward; \
	fi

test-control-breakpoint-forward: $(CONTROL_MIG_SRC) $(CONTROL_MIG_CLIENT_SRC) build/control-mig/dh_fixture64_mach.c build/control-mig/dh_fixture32_mach.c
	clang -arch arm64 -fobjc-arc -O1 -g -Isrc/core -Isrc/trace -framework Foundation tests/control_breakpoint_forward_test.m src/trace/dh_control_breakpoint.m $(CONTROL_MIG_SRC) $(CONTROL_MIG_CLIENT_SRC) build/control-mig/dh_fixture64_mach.c build/control-mig/dh_fixture32_mach.c -o build/control_breakpoint_forward_test
	python3 tests/run_control_breakpoint_forward_test.py build/control_breakpoint_forward_test

# Capstone 反汇编库源文件（仅 ARM/ARM64 架构）
CAPSTONE_SRC := src/core/capstone/cs.c \
                src/core/capstone/utils.c \
                src/core/capstone/SStream.c \
                src/core/capstone/MCInst.c \
                src/core/capstone/MCInstrDesc.c \
                src/core/capstone/MCRegisterInfo.c \
                src/core/capstone/Mapping.c \
                src/core/capstone/arch/ARM/ARMDisassembler.c \
                src/core/capstone/arch/ARM/ARMInstPrinter.c \
                src/core/capstone/arch/ARM/ARMMapping.c \
                src/core/capstone/arch/ARM/ARMModule.c \
                src/core/capstone/arch/AArch64/AArch64BaseInfo.c \
                src/core/capstone/arch/AArch64/AArch64Disassembler.c \
                src/core/capstone/arch/AArch64/AArch64InstPrinter.c \
                src/core/capstone/arch/AArch64/AArch64Mapping.c \
                src/core/capstone/arch/AArch64/AArch64Module.c

SRC     := src/trace/dh_control_breakpoint.m $(CONTROL_MIG_SRC) $(CONTROL_MIG_CLIENT_SRC) src/core/fishhook.c \
           src/core/dh_health.c \
           src/core/dh_capture.c \
           src/core/dh_capture_schema.m src/core/dh_app_settings_schema.m \
           src/core/dh_capture_runtime.m src/core/dh_capture_bindings.c \
           src/core/dh_app_settings_runtime.m \
           src/core/dh_capability.c \
           src/core/dh_thunk.m \
           src/core/dh_call_context.c \
           src/core/dh_event.m \
           src/core/dh_flow_swift.m src/core/dh_flow_dispatch.m \
           src/core/dh_hook_selftest.m src/core/dh_live_selftest.m src/core/dh_unwind.m src/trace/qbdi_live.m src/trace/qbdi_control.m src/trace/qbdi_control_selftest.mm src/core/dh_flow.m src/core/dh_flow_sources.m src/core/dh_flow_timers.m src/core/dh_flow_operations.m src/core/dh_flow_operation_selftest.m src/core/dh_flow_selftest.m src/core/dh_flow_cxx.mm \
           src/core/dh_noise.m \
           src/core/dh_spoof.m \
           src/core/dh_symtab.c \
           src/core/dh_dlsym_redirect.c \
           src/core/log_store.m \
           src/core/zip_writer.c \
           src/core/macho_dump.m \
           src/core/dump_manager.m \
           src/core/dh_files.m \
           src/core/analysis.m \
           src/hooks/crypto/hook_digest.m \
           src/hooks/crypto/hook_hmac.m \
           src/hooks/crypto/hook_symmetric.m \
           src/hooks/crypto/hook_asymmetric.m \
           src/hooks/crypto/hook_kdf.m \
           src/hooks/crypto/hook_evp.m \
           src/hooks/behavior/hook_file.m \
           src/hooks/behavior/hook_system.m \
           src/hooks/behavior/hook_keychain.m \
           src/hooks/behavior/hook_env.m \
           src/hooks/behavior/hook_spoof_objc.m \
           src/hooks/behavior/hook_dyld.m \
           src/hooks/behavior/hook_network.m \
           src/hooks/behavior/hook_webkit.m \
           src/server/http_server.m \
           src/server/dh_host_app_icon.m \
           src/core/dh_capability_dispatch.m \
           src/core/capabilities/dh_capability_analysis.m \
           src/core/capabilities/dh_capability_symbols.m \
           src/core/capabilities/dh_capability_objc.m \
           src/core/capabilities/dh_capability_memory.m \
           src/core/capabilities/dh_capability_events.m \
           src/core/capabilities/dh_capability_hooks.m \
           src/core/capabilities/dh_capability_flow.m \
           src/core/capabilities/dh_capability_state.m \
           src/core/capabilities/dh_capability_resources.m \
           src/core/capabilities/dh_capability_catalog.m \
           src/trace/qbdi_trace.m \
           src/server/dh_log_json.m \
           src/core/main.m \
           $(CAPSTONE_SRC)

FRAMEWORKS := -framework Foundation -framework UIKit -framework CoreGraphics -framework Security

# Capstone 编译宏 (缺一不可, 否则运行时失败):
#   CAPSTONE_USE_SYS_DYN_MEM — 用系统 malloc/free, 否则 cs_open 返回 CS_ERR_MEMSETUP
#   CAPSTONE_HAS_ARM / _ARM64 — 注册 ARM/AArch64 架构, 否则 cs_open 返回 CS_ERR_ARCH
CAPSTONE_DEF := -DCAPSTONE_USE_SYS_DYN_MEM -DCAPSTONE_HAS_ARM -DCAPSTONE_HAS_ARM64
VERSION_DEF := -DDH_VERSION_STR=\"$(VERSION)\"

# ---------- 唯一产品：越狱 rootless / RootHide ----------
# 数字身份保持原 ABI，不再构建 dev / TrollStore 产品。
VARIANT ?= rootless
ARCH := arm64
MIN_IOS := $(PACKAGE_MIN_IOS)
ifeq ($(VARIANT),rootless)
    DH_VARIANT_NUM := 2
else ifeq ($(VARIANT),roothide)
    DH_VARIANT_NUM := 3
else
    $(error 未知 VARIANT=$(VARIANT); 本仓仅支持 rootless / roothide)
endif
SRC += src/core/dh_session_agent.m src/session/idh_session_ipc.m src/session/idh_mach_transport.c
SESSION_DEF := -DDH_DEVICE_SESSIONS=1

# ---------- 1) iOS 真机 dylib (默认 target) ----------
SDK     := $(shell xcrun --sdk iphoneos --show-sdk-path 2>/dev/null)
CC      := $(shell xcrun --find clang)
ARCHS   ?= $(ARCH)
ARCH_FLAGS := $(foreach A,$(ARCHS),-arch $(A))
INCLUDES := -Isrc/core -Isrc/core/capstone/include -Isrc/hooks/crypto -Isrc/hooks/behavior -Isrc/server -Isrc/core/capabilities \
            -Ivendor/dobby/include -Ivendor/qbdi/include

# 依赖脚本分别编译真实 ABI 切片并 lipo 合并；缺任一请求切片在链接前失败。
VENDOR_DEF  := -DDH_HAVE_INLINE=1 -DDH_HAVE_QBDI=1
VENDOR_LIBS := vendor/dobby/lib/libdobby.a vendor/qbdi/lib/libQBDI.a -lc++

CFLAGS  := $(ARCH_FLAGS) \
           -isysroot $(SDK) \
           -miphoneos-version-min=$(MIN_IOS) \
           -dynamiclib \
           -install_name @executable_path/$(TARGET) \
           -fobjc-arc \
           -Wall -Wno-deprecated-declarations -Wno-nullability-completeness \
           -O2 \
           $(INCLUDES) \
           $(CAPSTONE_DEF) \
           $(VERSION_DEF) \
           $(VENDOR_DEF) \
           -DDH_VARIANT=$(DH_VARIANT_NUM) \
           $(SESSION_DEF) \
           $(FRAMEWORKS)

all: $(TARGET)

$(TARGET): $(SRC) Makefile
	@if [ -z "$(SDK)" ]; then echo "❌ 没找到 iPhoneOS SDK (xcrun --sdk iphoneos)"; exit 1; fi
	@for lib in vendor/dobby/lib/libdobby.a vendor/qbdi/lib/libQBDI.a; do \
		xcrun lipo "$$lib" -verify_arch $(ARCHS) || exit 1; done
	@echo "[*] 编译 iOS dylib (VARIANT=$(VARIANT), archs=$(ARCHS), min=$(MIN_IOS))..."
	$(CC) $(CFLAGS) $(SRC) $(VENDOR_LIBS) -o $(TARGET)
	@echo "✅ $(TARGET)"

# ---------- 2) Linux 交叉编译 (WSL) ----------
# 需自备 iPhoneOS SDK 与支持 Apple target 的 clang:
#   export IOS_SDK=/path/to/iPhoneOS17.x.sdk
#   export CROSS_CC=/path/to/clang
linux:
	@if [ -z "$(IOS_SDK)" ] || [ -z "$(CROSS_CC)" ]; then \
		echo "❌ 需设置 IOS_SDK (iPhoneOS SDK 路径) 和 CROSS_CC (支持 Apple target 的 clang)"; exit 1; fi
	@echo "[*] Linux 交叉编译 (VARIANT=$(VARIANT))..."
	$(CROSS_CC) $(ARCH_FLAGS) -isysroot $(IOS_SDK) -miphoneos-version-min=$(MIN_IOS) \
		-dynamiclib -install_name @executable_path/$(TARGET) \
		-fobjc-arc -Wall -Wno-deprecated-declarations -Wno-nullability-completeness \
		-O2 $(INCLUDES) $(CAPSTONE_DEF) $(VERSION_DEF) $(VENDOR_DEF) -DDH_VARIANT=$(DH_VARIANT_NUM) $(SESSION_DEF) $(FRAMEWORKS) \
		$(SRC) $(VENDOR_LIBS) -o $(TARGET)
	@echo "✅ $(TARGET) (linux cross)"

# ---------- 3a) macOS 灰度测试 ----------
MAC_TARGET := decrypt_helper.mac.dylib
MAC_SDK    := $(shell xcrun --sdk macosx --show-sdk-path 2>/dev/null)
MAC_ARCH   := $(shell uname -m)
MAC_MIN    := 12.0
MAC_CFLAGS := -target $(MAC_ARCH)-apple-macos$(MAC_MIN) \
              -isysroot $(MAC_SDK) \
              -dynamiclib \
              -install_name @executable_path/$(MAC_TARGET) \
              -fobjc-arc \
              -Wall -Wno-deprecated-declarations -Wno-nullability-completeness \
              -O0 -g \
              $(INCLUDES) \
              $(CAPSTONE_DEF) \
              $(VERSION_DEF) \
              -DDH_VARIANT=$(DH_VARIANT_NUM) $(SESSION_DEF) \
              -DDH_HAVE_INLINE=0 -DDH_HAVE_QBDI=0 \
              -framework Foundation -framework CoreGraphics -framework Security

mac: $(MAC_TARGET)

$(MAC_TARGET): $(SRC) Makefile
	@if [ -z "$(MAC_SDK)" ]; then echo "❌ 没找到 macOS SDK"; exit 1; fi
	@echo "[*] macOS 编译 (arch=$(MAC_ARCH))..."
	$(CC) $(MAC_CFLAGS) $(SRC) -o $(MAC_TARGET)
	@echo "✅ macOS dylib: $(MAC_TARGET)"

# ---------- 3b) iOS Simulator ----------
SIM_TARGET := decrypt_helper.sim.dylib
SIM_SDK    := $(shell xcrun --sdk iphonesimulator --show-sdk-path 2>/dev/null)
SIM_ARCH   := $(shell uname -m)
SIM_MIN    := 14.0
SIM_CFLAGS := -target $(SIM_ARCH)-apple-ios$(SIM_MIN)-simulator \
              -isysroot $(SIM_SDK) \
              -dynamiclib \
              -install_name @executable_path/$(SIM_TARGET) \
              -fobjc-arc \
              -Wall -Wno-deprecated-declarations -Wno-nullability-completeness \
              -O0 -g \
              $(INCLUDES) \
              $(CAPSTONE_DEF) \
              $(VERSION_DEF) \
              -DDH_VARIANT=$(DH_VARIANT_NUM) $(SESSION_DEF) \
              -DDH_HAVE_INLINE=0 -DDH_HAVE_QBDI=0 \
              $(FRAMEWORKS)

sim: $(SIM_TARGET)

$(SIM_TARGET): $(SRC) Makefile
	@if [ -z "$(SIM_SDK)" ]; then echo "❌ 没找到 iPhoneSimulator SDK"; exit 1; fi
	@echo "[*] iOS Simulator 编译 (arch=$(SIM_ARCH), min=$(SIM_MIN))..."
	$(CC) $(SIM_CFLAGS) $(SRC) -o $(SIM_TARGET)
	codesign -s - -f $(SIM_TARGET) 2>/dev/null || true
	@echo "✅ simulator dylib: $(SIM_TARGET)"

# ---------- 4) 发布产物: 带版本号的 dylib ----------
# 仅构建越狱身份的诊断 dylib；面向用户仍交付完整 deb。
# 文件名与 install_name(LC_ID) 都带版本; inject.sh 从文件名推导 LC_LOAD_DYLIB, 故注入仍自洽。
DIST_DYLIB := decrypt_helper-$(VERSION).dylib
dist: $(TARGET)
	cp $(TARGET) $(DIST_DYLIB)
	install_name_tool -id @executable_path/$(DIST_DYLIB) $(DIST_DYLIB)
	@echo "✅ 发布产物: $(DIST_DYLIB) (VARIANT=$(VARIANT))"

# ---------- 5) 越狱 deb 包 (rootless / roothide) ----------
# 引擎在本仓编译 → 落进 vendor/dylib/<variant>/ → 交给 build_deb.sh 打包。
# 每个 deb 包编自己的引擎变体, 架构也各按环境: rootless=arm64, roothide=arm64+arm64e。
# (1.27.5 及之前 roothide 包用的也是 rootless 变体引擎, 于是包内 version.plist 写
#  roothide 而引擎自报 rootless, 两者矛盾; 现已修正为各自对应的变体。)
.PHONY: stage-rootless stage-roothide

stage-rootless:
	@echo "[*] 编译引擎 (VARIANT=rootless, archs=arm64) → vendor/dylib/rootless"
	$(MAKE) -B VARIANT=rootless ARCHS=arm64 all
	mkdir -p vendor/dylib/rootless
	cp $(TARGET) vendor/dylib/rootless/$(TARGET)

stage-roothide:
	@echo "[*] 编译引擎 (VARIANT=roothide, archs=arm64 arm64e) → vendor/dylib/roothide"
	$(MAKE) -B VARIANT=roothide ARCHS="arm64 arm64e" all
	mkdir -p vendor/dylib/roothide
	cp $(TARGET) vendor/dylib/roothide/$(TARGET)

deb-rootless: stage-rootless
	@chmod +x build_deb.sh
	./build_deb.sh rootless

deb-roothide: stage-roothide
	@chmod +x build_deb.sh
	./build_deb.sh roothide

deb:
	$(MAKE) deb-rootless
	$(MAKE) deb-roothide

# 在 macOS 验证源版本选择与旧引擎覆盖请求拒绝；无需网络或设备。
test-package-update:
	@mkdir -p build/tests
	xcrun clang -fobjc-arc -Wall -Isrc -framework Foundation tests/package_update_test.m -o build/tests/package_update_test
	./build/tests/package_update_test

test-updater: test-package-update
	bash tests/updater_sim_test.sh

clean:
	rm -f $(TARGET) $(MAC_TARGET) $(SIM_TARGET) decrypt_helper-*.dylib
	rm -f vendor/dylib/rootless/$(TARGET) vendor/dylib/roothide/$(TARGET)
	rm -rf build/

.PHONY: all linux mac sim dist clean deb deb-rootless deb-roothide test-updater test-package-update

.PHONY: test-webkit-probe-bridge
test-webkit-probe-bridge:
	@python3 -B tests/webkit_probe_bridge_test.py

.PHONY: test-capability-execution-scope
test-capability-execution-scope:
	@python3 -B tests/capability_execution_scope_test.py

.PHONY: test-local-log-controls
test-local-log-controls:
	@python3 -B tests/local_log_controls_test.py

.PHONY: test-log-persistence
test-log-persistence:
	@python3 -B tests/log_persistence_test.py

.PHONY: test-capability-domains
test-capability-domains:
	@bash tests/verify_architecture.sh

.PHONY: test-device-test-client
test-device-test-client:
	@python3 -B tests/device_test_client_test.py

.PHONY: test-mach-transport
test-mach-transport:
	@python3 -B tests/mach_transport_contract_test.py

.PHONY: test-pathless-host
test-pathless-host:
	@python3 -B tests/run_pathless_host_tests.py

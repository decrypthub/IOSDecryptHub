// analysis.m — 二进制分析实现
//
// capstone 反汇编 + vm_read_overwrite 安全读内存 + macho_dump 镜像枚举

#import <Foundation/Foundation.h>
#import <mach/mach.h>
#include <dlfcn.h>
#include <time.h>
#define ANALYSIS_SCAN_TIME_BUDGET_NS (7000ULL * 1000000ULL)
#include <string.h>
#include <libgen.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <mach-o/getsect.h>
#include <mach-o/compact_unwind_encoding.h>
#include <pthread.h>
#include "capstone/capstone.h"
#include "analysis.h"
#include "macho_dump.h"
#include "dh_macho_sections.h"

#include <os/proc.h>
#include <TargetConditionals.h>
#if defined(__arm64e__)
#include <ptrauth.h>
#endif

// ARM64e PAC 剥离 (IDH-03): arm64e 原生走 ptrauth_strip (按硬件 T0SZ=25 精准剥离 [63:39]);
// iOS arm64 兼容切片按 39-bit 用户态 VA (T0SZ=25) 剥离高 PAC 位; macOS 保持 48-bit。
static inline uint64_t strip_pac(uint64_t p) {
#if defined(__arm64e__)
    return (uint64_t)(uintptr_t)ptrauth_strip((void *)(uintptr_t)p, ptrauth_key_asia);
#elif !TARGET_OS_OSX
    if ((p >> 48) == 0xFFFFULL) return p;
    return p & 0x0000007FFFFFFFFFULL;
#else
    if ((p >> 48) == 0xFFFFULL) return p;
    return p & 0x0000FFFFFFFFFFFFULL;
#endif
}

#define ANALYSIS_MAX_READ      (64 * 1024)       // 单次反汇编读取上限
#define ANALYSIS_MAX_MEM_READ  (256 * 1024)      // read_memory 单次读内存上限
#define ANALYSIS_MAX_SEARCH (256 * 1024 * 1024)  // search_memory 范围上限
#define ANALYSIS_MAX_XREF_SCAN (48ULL * 1024 * 1024)
// xref 默认窗口: 之前默认就是上限 48MB, 在 2~3GB 内存设备上单次 calloc 48MB 很容易把宿主顶到
// jetsam 阈值(实测单次 256MB 扫描会让系统可用内存掉 56MB)。默认降到 8MB, 需要更大窗口时显式传
// scan_size, 并受下面的可用内存检查约束。
#define ANALYSIS_DEFAULT_XREF_SCAN (8ULL * 1024 * 1024)
// 分配快照前必须留出的安全余量: 宿主 App 自身、系统与并发 hook 都需要内存。
#define ANALYSIS_SNAPSHOT_RESERVE  (64ULL * 1024 * 1024)

// 宿主进程剩余可用内存 (iOS 13+)。0 表示未知(不拦截)。
// 注意: os_proc_available_memory 在 macOS 上被标记为 unavailable, 不能只在运行时判断,
// 必须用编译期分支 —— 否则 macOS 夹具 / 二进制分析测试 直接编译失败。
static uint64_t analysis_available_memory(void) {
#if TARGET_OS_OSX
    return 0;   // macOS: 无此 API, 视为未知
#else
    if (__builtin_available(iOS 13.0, *)) {
        return (uint64_t)os_proc_available_memory();
    }
    return 0;
#endif
}

// ============================================================
// Capstone 反汇编
// ============================================================

// 把 arch 字符串映射成 capstone 的 (arch, mode); 未识别时回退 arm64。
static void arch_to_cs(const char *arch, cs_arch *out_arch, cs_mode *out_mode) {
    cs_arch a = CS_ARCH_ARM64;
    cs_mode m = CS_MODE_ARM;
    if (arch) {
        if (strcmp(arch, "arm") == 0)        { a = CS_ARCH_ARM;   m = CS_MODE_ARM; }
        else if (strcmp(arch, "thumb") == 0) { a = CS_ARCH_ARM;   m = CS_MODE_THUMB; }
        // "arm64"/"aarch64"/其它 → 默认 arm64
    }
    *out_arch = a;
    *out_mode = m;
}

static void copy_text(char *out, size_t len, const char *value) {
    if (!out || len == 0) return;
    if (!value) value = "";
    strncpy(out, value, len - 1);
    out[len - 1] = '\0';
}

static const char *arm64_shift_name(arm64_shifter shift) {
    switch (shift) {
        case ARM64_SFT_LSL: return "lsl";
        case ARM64_SFT_MSL: return "msl";
        case ARM64_SFT_LSR: return "lsr";
        case ARM64_SFT_ASR: return "asr";
        case ARM64_SFT_ROR: return "ror";
        default: return "";
    }
}

static const char *arm64_ext_name(arm64_extender ext) {
    switch (ext) {
        case ARM64_EXT_UXTB: return "uxtb";
        case ARM64_EXT_UXTH: return "uxth";
        case ARM64_EXT_UXTW: return "uxtw";
        case ARM64_EXT_UXTX: return "uxtx";
        case ARM64_EXT_SXTB: return "sxtb";
        case ARM64_EXT_SXTH: return "sxth";
        case ARM64_EXT_SXTW: return "sxtw";
        case ARM64_EXT_SXTX: return "sxtx";
        default: return "";
    }
}

static const char *arm_shift_name(arm_shifter shift) {
    switch (shift) {
        case ARM_SFT_ASR: return "asr";
        case ARM_SFT_LSL: return "lsl";
        case ARM_SFT_LSR: return "lsr";
        case ARM_SFT_ROR: return "ror";
        case ARM_SFT_RRX: return "rrx";
        case ARM_SFT_ASR_REG: return "asr_reg";
        case ARM_SFT_LSL_REG: return "lsl_reg";
        case ARM_SFT_LSR_REG: return "lsr_reg";
        case ARM_SFT_ROR_REG: return "ror_reg";
        case ARM_SFT_RRX_REG: return "rrx_reg";
        default: return "";
    }
}

static void copy_reg_name(csh handle, unsigned int reg, char out[16]) {
    copy_text(out, 16, reg ? cs_reg_name(handle, reg) : "");
}

static void copy_arm64_operand(csh handle, const cs_arm64_op *src, AnalysisOperand *dst) {
    dst->raw_type = (uint16_t)src->type;
    dst->access = src->access;
    copy_text(dst->shift, sizeof(dst->shift), arm64_shift_name(src->shift.type));
    dst->shift_value = (uint8_t)(src->shift.value > UINT8_MAX ? UINT8_MAX : src->shift.value);
    copy_text(dst->extender, sizeof(dst->extender), arm64_ext_name(src->ext));
    switch (src->type) {
        case ARM64_OP_REG:
            dst->type = AnalysisOperandRegister;
            copy_reg_name(handle, src->reg, dst->reg);
            break;
        case ARM64_OP_IMM:
        case ARM64_OP_CIMM:
            dst->type = AnalysisOperandImmediate;
            dst->immediate = src->imm;
            break;
        case ARM64_OP_MEM:
            dst->type = AnalysisOperandMemory;
            copy_reg_name(handle, src->mem.base, dst->base);
            copy_reg_name(handle, src->mem.index, dst->index);
            dst->displacement = src->mem.disp;
            break;
        case ARM64_OP_FP:
            dst->type = AnalysisOperandFloatingPoint;
            dst->fp = src->fp;
            break;
        default:
            dst->type = AnalysisOperandOther;
            break;
    }
}

static void copy_arm_operand(csh handle, const cs_arm_op *src, AnalysisOperand *dst) {
    dst->raw_type = (uint16_t)src->type;
    dst->access = src->access;
    copy_text(dst->shift, sizeof(dst->shift), arm_shift_name(src->shift.type));
    dst->shift_value = (uint8_t)(src->shift.value > UINT8_MAX ? UINT8_MAX : src->shift.value);
    switch (src->type) {
        case ARM_OP_REG:
            dst->type = AnalysisOperandRegister;
            copy_reg_name(handle, (unsigned int)src->reg, dst->reg);
            break;
        case ARM_OP_IMM:
        case ARM_OP_CIMM:
        case ARM_OP_PIMM:
            dst->type = AnalysisOperandImmediate;
            dst->immediate = src->imm;
            break;
        case ARM_OP_MEM:
            dst->type = AnalysisOperandMemory;
            copy_reg_name(handle, (unsigned int)src->mem.base, dst->base);
            copy_reg_name(handle, (unsigned int)src->mem.index, dst->index);
            dst->displacement = src->mem.disp;
            break;
        case ARM_OP_FP:
            dst->type = AnalysisOperandFloatingPoint;
            dst->fp = src->fp;
            break;
        default:
            dst->type = AnalysisOperandOther;
            break;
    }
}

static void copy_disassembled_insn(csh handle, cs_arch arch,
                                   const cs_insn *insn, AnalysisInsn *out) {
    memset(out, 0, sizeof(*out));
    out->address = insn->address;
    out->id = insn->id;
    out->size = (uint8_t)(insn->size > UINT8_MAX ? UINT8_MAX : insn->size);
    copy_text(out->mnemonic, sizeof(out->mnemonic), insn->mnemonic);
    copy_text(out->op_str, sizeof(out->op_str), insn->op_str);
    size_t nb = insn->size < sizeof(out->bytes) ? insn->size : sizeof(out->bytes);
    memcpy(out->bytes, insn->bytes, nb);
    if (!insn->detail) return;

    out->is_jump = cs_insn_group(handle, insn, CS_GRP_JUMP) ? 1 : 0;
    out->is_call = cs_insn_group(handle, insn, CS_GRP_CALL) ? 1 : 0;
    out->is_return = cs_insn_group(handle, insn, CS_GRP_RET) ? 1 : 0;
    out->writeback = insn->detail->writeback ? 1 : 0;

    uint8_t source_count = 0;
    if (arch == CS_ARCH_ARM64) {
        const cs_arm64 *detail = &insn->detail->arm64;
        out->writeback = detail->writeback ? 1 : 0;
        source_count = detail->op_count;
        out->writes_flags = detail->update_flags ? 1 : 0;
        out->operand_count = source_count > ANALYSIS_MAX_OPERANDS ? ANALYSIS_MAX_OPERANDS : source_count;
        for (uint8_t i = 0; i < out->operand_count; i++)
            copy_arm64_operand(handle, &detail->operands[i], &out->operands[i]);
    } else if (arch == CS_ARCH_ARM) {
        const cs_arm *detail = &insn->detail->arm;
        out->writeback = detail->writeback ? 1 : 0;
        source_count = detail->op_count;
        out->writes_flags = detail->update_flags ? 1 : 0;
        out->operand_count = source_count > ANALYSIS_MAX_OPERANDS ? ANALYSIS_MAX_OPERANDS : source_count;
        for (uint8_t i = 0; i < out->operand_count; i++)
            copy_arm_operand(handle, &detail->operands[i], &out->operands[i]);
    }
    out->operands_truncated = source_count > ANALYSIS_MAX_OPERANDS ? 1 : 0;
}

// Forward declaration for function-bounds lookup in analysis_disassemble_func.
static int lookup_func_end_bound(uint64_t address, uint64_t *end_out);

static void emit_raw_arm64_word(uint64_t addr, const uint8_t *p, AnalysisInsn *out) {
    memset(out, 0, sizeof(*out));
    uint32_t word = 0;
    memcpy(&word, p, sizeof(word));
    out->address = addr;
    out->size = 4;
    memcpy(out->bytes, p, 4);
    copy_text(out->mnemonic, sizeof(out->mnemonic), ".word");
    snprintf(out->op_str, sizeof(out->op_str), "0x%08x", word);
}

static int is_trailing_arm64_padding(const uint8_t *p, size_t rem) {
    if (rem == 0) return 1;
    if ((rem & 3U) != 0) return 0;
    while (rem >= 4) {
        uint32_t w = 0;
        memcpy(&w, p, 4);
        // nop (0xd503201f), udf #0 (0x00000000), brk #1 (0xd4200020)
        if (w != 0xd503201fU && w != 0x00000000U && w != 0xd4200020U) return 0;
        p += 4;
        rem -= 4;
    }
    return 1;
}

int analysis_disassemble(const uint8_t *code, size_t size, uint64_t address,
                         const char *arch, AnalysisInsn *out, int max_count) {
    if (!code || size == 0 || !out || max_count <= 0) return -1;

    cs_arch cs_a; cs_mode cs_m;
    arch_to_cs(arch, &cs_a, &cs_m);

    csh handle = 0;
    if (cs_open(cs_a, cs_m, &handle) != CS_ERR_OK) return -1;
    if (cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON) != CS_ERR_OK) {
        cs_close(&handle);
        return -1;
    }

    cs_insn *insn = cs_malloc(handle);
    if (!insn) { cs_close(&handle); return -1; }

    int count = 0;
    const uint8_t *p = code;
    size_t remaining = size;
    uint64_t cur = address;

    while (count < max_count && remaining > 0) {
        if (cs_disasm_iter(handle, &p, &remaining, &cur, insn)) {
            copy_disassembled_insn(handle, cs_a, insn, &out[count]);
            count++;
        } else if (cs_a == CS_ARCH_ARM64 && remaining >= 4) {
            // Inline jump-table or literal pool word: emit .word and advance 4 bytes instead of truncating.
            emit_raw_arm64_word(cur, p, &out[count]);
            p += 4; remaining -= 4; cur += 4;
            count++;
        } else {
            break;
        }
    }

    cs_free(insn, 1);
    cs_close(&handle);
    return count;
}

int analysis_disassemble_at(uint64_t address, size_t size, const char *arch,
                            AnalysisInsn *out, int max_count) {
    if (!out || max_count <= 0 || size == 0) return -1;
    address = strip_pac(address);
    if (size > ANALYSIS_MAX_READ) size = ANALYSIS_MAX_READ;

    uint8_t *buf = malloc(size);
    if (!buf) return -1;

    // vm_read_overwrite: 目标区域不可读时返回错误码而非触发 SIGSEGV。
    vm_size_t outsize = 0;
    kern_return_t kr = vm_read_overwrite(mach_task_self(),
                                         (vm_address_t)address, (vm_size_t)size,
                                         (vm_address_t)buf, &outsize);
    if (kr != KERN_SUCCESS || outsize == 0) {
        free(buf);
        return -2;   // 内存不可读
    }

    int n = analysis_disassemble(buf, (size_t)outsize, address, arch, out, max_count);
    free(buf);
    return n;
}

static int is_ret_mnemonic(const char *m) {
    if (!m) return 0;
    return strcmp(m, "ret") == 0 || strcmp(m, "retaa") == 0 ||
           strcmp(m, "retab") == 0 || strcmp(m, "retaaz") == 0 ||
           strcmp(m, "retabz") == 0;
}

static int is_indirect_branch_mnemonic(const char *m) {
    if (!m) return 0;
    return strcmp(m, "br") == 0 || strcmp(m, "braa") == 0 ||
           strcmp(m, "braaz") == 0 || strcmp(m, "brab") == 0 ||
           strcmp(m, "brabz") == 0;
}

int analysis_disassemble_func(uint64_t address, size_t max_bytes, const char *arch,
                              AnalysisInsn *out, int max_count) {
    if (!out || max_count <= 0) return -1;
    address = strip_pac(address);
    if (max_bytes == 0 || max_bytes > ANALYSIS_MAX_READ) max_bytes = ANALYSIS_MAX_READ;

    // 结合 LC_FUNCTION_STARTS / __unwind_info 函数边界，防止 OLLVM 多出口函数在首个早 ret 截断
    uint64_t func_end_bound = 0;
    int have_func_bound = 0;
    if (lookup_func_end_bound(address, &func_end_bound) && func_end_bound > address) {
        uint64_t span = func_end_bound - address;
        if (span <= ANALYSIS_MAX_READ) {
            have_func_bound = 1;
            if (span < max_bytes) max_bytes = (size_t)span;
        }
    }

    uint8_t *buf = malloc(max_bytes);
    if (!buf) return -1;
    vm_size_t outsize = 0;
    kern_return_t kr = vm_read_overwrite(mach_task_self(),
                                         (vm_address_t)address, (vm_size_t)max_bytes,
                                         (vm_address_t)buf, &outsize);
    if (kr != KERN_SUCCESS || outsize == 0) { free(buf); return -2; }

    cs_arch cs_a; cs_mode cs_m;
    arch_to_cs(arch, &cs_a, &cs_m);
    csh handle = 0;
    if (cs_open(cs_a, cs_m, &handle) != CS_ERR_OK) { free(buf); return -1; }
    if (cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON) != CS_ERR_OK) {
        cs_close(&handle);
        free(buf);
        return -1;
    }
    cs_insn *insn = cs_malloc(handle);
    if (!insn) { cs_close(&handle); free(buf); return -1; }

    int count = 0;
    const uint8_t *p = buf;
    size_t remaining = (size_t)outsize;
    uint64_t cur = address;
    while (count < max_count && remaining > 0) {
        if (cs_disasm_iter(handle, &p, &remaining, &cur, insn)) {
            copy_disassembled_insn(handle, cs_a, insn, &out[count]);
            count++;
            if (is_ret_mnemonic(insn->mnemonic)) {
                if (!have_func_bound || is_trailing_arm64_padding(p, remaining)) break;
            }
            if (!have_func_bound && count <= 8 && is_indirect_branch_mnemonic(insn->mnemonic)) break;
        } else if (cs_a == CS_ARCH_ARM64 && remaining >= 4) {
            emit_raw_arm64_word(cur, p, &out[count]);
            p += 4; remaining -= 4; cur += 4;
            count++;
        } else {
            break;
        }
    }

    cs_free(insn, 1);
    cs_close(&handle);
    free(buf);
    return count;
}

int analysis_disassemble_stub(uint64_t address, size_t max_bytes, const char *arch,
                              AnalysisInsn *out, int max_count) {
    if (!out || max_count <= 0) return -1;
    address = strip_pac(address);
    if (max_bytes == 0 || max_bytes > 64) max_bytes = 64;
    if (max_count > 16) max_count = 16;

    uint8_t buf[64];
    vm_size_t outsize = 0;
    kern_return_t kr = vm_read_overwrite(mach_task_self(),
                                         (vm_address_t)address, (vm_size_t)max_bytes,
                                         (vm_address_t)buf, &outsize);
    if (kr != KERN_SUCCESS || outsize == 0) return -2;

    cs_arch cs_a; cs_mode cs_m;
    arch_to_cs(arch, &cs_a, &cs_m);
    csh handle = 0;
    if (cs_open(cs_a, cs_m, &handle) != CS_ERR_OK) return -1;
    if (cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON) != CS_ERR_OK) {
        cs_close(&handle);
        return -1;
    }
    cs_insn *insn = cs_malloc(handle);
    if (!insn) { cs_close(&handle); return -1; }

    int count = 0;
    const uint8_t *p = buf;
    size_t remaining = (size_t)outsize;
    uint64_t cur = address;
    while (count < max_count && remaining > 0 &&
           cs_disasm_iter(handle, &p, &remaining, &cur, insn)) {
        copy_disassembled_insn(handle, cs_a, insn, &out[count]);
        count++;
        if (is_indirect_branch_mnemonic(insn->mnemonic) || is_ret_mnemonic(insn->mnemonic)) break;
    }

    cs_free(insn, 1);
    cs_close(&handle);
    return count;
}

static int is_unsafe_mid_patch_insn(const cs_insn *insn) {
    if (!insn) return 0;
    const char *m = insn->mnemonic;
    if (is_ret_mnemonic(m) || is_indirect_branch_mnemonic(m)) return 1;
    switch (insn->id) {
        case ARM64_INS_B:
        case ARM64_INS_BL:
        case ARM64_INS_BLR:
        case ARM64_INS_BLRAA:
        case ARM64_INS_BLRAAZ:
        case ARM64_INS_BLRAB:
        case ARM64_INS_BLRABZ:
        case ARM64_INS_CBZ:
        case ARM64_INS_CBNZ:
        case ARM64_INS_TBZ:
        case ARM64_INS_TBNZ:
        case ARM64_INS_ADR:
        case ARM64_INS_ADRP:
            return 1;
        case ARM64_INS_LDR:
        case ARM64_INS_LDRSW: {
            // PC-relative literal load: `ldr xN, #imm` (second operand is IMM, not MEM).
            if (insn->detail) {
                const cs_arm64 *a = &insn->detail->arm64;
                if (a->op_count >= 2 && a->operands[1].type == ARM64_OP_IMM) return 1;
            }
            return 0;
        }
        default:
            break;
    }
    if (m[0] == 'b' && m[1] == '.') return 1;
    return 0;
}

static int direct_branch_target(const cs_insn *insn, uint64_t *target_out) {
    if (!insn || !insn->detail || !target_out) return 0;
    const cs_arm64 *a = &insn->detail->arm64;
    int immIdx = -1;
    switch (insn->id) {
        case ARM64_INS_B:
        case ARM64_INS_BL:
            immIdx = 0;
            break;
        case ARM64_INS_CBZ:
        case ARM64_INS_CBNZ:
            immIdx = 1;
            break;
        case ARM64_INS_TBZ:
        case ARM64_INS_TBNZ:
            immIdx = 2;
            break;
        default:
            if (insn->mnemonic[0] == 'b' && insn->mnemonic[1] == '.') immIdx = 0;
            break;
    }
    if (immIdx >= 0 && a->op_count > immIdx && a->operands[immIdx].type == ARM64_OP_IMM) {
        *target_out = (uint64_t)a->operands[immIdx].imm;
        return 1;
    }
    return 0;
}

int analysis_check_mid_function_patch(uint64_t addr, uint64_t func_start, uint64_t func_end,
                                      char *reason_out, size_t reason_len) {
    if (reason_out && reason_len) reason_out[0] = '\0';
    addr = strip_pac(addr);
    if (!addr || (addr % 4) != 0) {
        if (reason_out && reason_len) snprintf(reason_out, reason_len, "unaligned mid-function address 0x%llx", addr);
        return -1;
    }

    uint8_t win[16] = {0};
    vm_size_t got = 0;
    if (vm_read_overwrite(mach_task_self(), (vm_address_t)addr, sizeof(win),
                          (vm_address_t)win, &got) != KERN_SUCCESS || got < 16) {
        if (reason_out && reason_len)
            snprintf(reason_out, reason_len, "cannot read 16-byte inline patch window at 0x%llx", addr);
        return -1;
    }

    csh handle = 0;
    if (cs_open(CS_ARCH_ARM64, CS_MODE_ARM, &handle) != CS_ERR_OK) return 0;
    if (cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON) != CS_ERR_OK) { cs_close(&handle); return 0; }
    cs_insn *insn = cs_malloc(handle);
    if (!insn) { cs_close(&handle); return 0; }

    const uint8_t *p = win;
    size_t rem = sizeof(win);
    uint64_t cur = addr;
    int decoded = 0;
    while (rem >= 4 && decoded < 4) {
        if (!cs_disasm_iter(handle, &p, &rem, &cur, insn)) {
            if (reason_out && reason_len)
                snprintf(reason_out, reason_len,
                         "undecodable instruction at 0x%llx (offset +0x%x) inside 16-byte inline patch window",
                         cur, (unsigned)(cur - addr));
            cs_free(insn, 1); cs_close(&handle);
            return -1;
        }
        if (is_unsafe_mid_patch_insn(insn)) {
            if (reason_out && reason_len)
                snprintf(reason_out, reason_len,
                         "overwritten 16-byte window contains unsafe PC-relative/branch instruction '%s %s' at 0x%llx (offset +0x%x); hook function_start or use trace_live_arm",
                         insn->mnemonic, insn->op_str, insn->address, (unsigned)(insn->address - addr));
            cs_free(insn, 1); cs_close(&handle);
            return -1;
        }
        decoded++;
    }

    // 扫描同函数（有界 64KB）内是否有直接分支跳入被覆写的后 12 字节 (addr, addr+16)。
    if (func_start > 0 && func_end > func_start && addr >= func_start && addr < func_end) {
        uint64_t scanLo = func_start;
        uint64_t scanHi = func_end;
        const uint64_t maxSpan = 64 * 1024;
        if (scanHi - scanLo > maxSpan) {
            scanLo = (addr > func_start + maxSpan / 2) ? (addr - maxSpan / 2) : func_start;
            scanLo &= ~3ULL;
            scanHi = scanLo + maxSpan;
            if (scanHi > func_end) scanHi = func_end;
        }
        size_t span = (size_t)(scanHi - scanLo);
        uint8_t *fbuf = malloc(span);
        if (fbuf) {
            vm_size_t fgot = 0;
            if (vm_read_overwrite(mach_task_self(), (vm_address_t)scanLo, (vm_size_t)span,
                                  (vm_address_t)fbuf, &fgot) == KERN_SUCCESS && fgot >= 4) {
                const uint8_t *fp = fbuf;
                size_t frem = (size_t)fgot;
                uint64_t fcur = scanLo;
                while (frem >= 4) {
                    if (!cs_disasm_iter(handle, &fp, &frem, &fcur, insn)) {
                        fp += 4; frem -= 4; fcur += 4;
                        continue;
                    }
                    uint64_t tgt = 0;
                    if (direct_branch_target(insn, &tgt) && tgt > addr && tgt < addr + 16) {
                        if (reason_out && reason_len)
                            snprintf(reason_out, reason_len,
                                     "intra-function branch '%s %s' at 0x%llx targets 0x%llx inside overwritten bytes [0x%llx+4, 0x%llx+16); hook function_start or use trace_live_arm",
                                     insn->mnemonic, insn->op_str, insn->address, tgt, addr, addr);
                        free(fbuf); cs_free(insn, 1); cs_close(&handle);
                        return -1;
                    }
                }
            }
            free(fbuf);
        }
    }

    cs_free(insn, 1);
    cs_close(&handle);
    return 0;
}

static int is_x30_inline_dispatcher_words(const uint32_t *w, size_t count) {
    if (!w || count < 3) return 0;
    for (size_t i = 1; i + 1 < count; i++) {
        // `add x30, x30, wN, uxtw` (0x8B2043DEU), `sxtw` (0x8B20C3DEU), or `add x30, x30, xN` (0x8B0003DEU)
        uint32_t ins = w[i];
        int is_add_x30 = ((ins & 0xFFE0FFFFU) == 0x8B2043DEU)
                      || ((ins & 0xFFE0FFFFU) == 0x8B20C3DEU)
                      || ((ins & 0xFFE0FFFFU) == 0x8B0003DEU);
        if (!is_add_x30) continue;
        uint32_t rm = (ins >> 16) & 0x1FU;
        // preceding `ldr wN, [x30, wM, uxtw #2]` (0xB8605BC0U), `ldrsw xN, [x30, wM, uxtw #2]` (0xB8A05BC0U),
        // or `ldr wN / ldrsw xN, [x30, xM, lsl #2]` (0xB8607BC0U / 0xB8A07BC0U)
        uint32_t prev = w[i - 1];
        int is_ldr_x30 = ((prev & 0xFFE0FFE0U) == 0xB8605BC0U)
                      || ((prev & 0xFFE0FFE0U) == 0xB8A05BC0U)
                      || ((prev & 0xFFE0FFE0U) == 0xB8607BC0U)
                      || ((prev & 0xFFE0FFE0U) == 0xB8A07BC0U);
        if (!is_ldr_x30) continue;
        if ((prev & 0x1FU) != rm) continue;
        for (size_t k = 1; k <= 4 && i + k < count; k++) {
            if (w[i + k] == 0xD65F03C0U) return 1; // `ret`
        }
    }
    return 0;
}

static int arm64_literal_ldr_target(uint64_t ins_pc, uint32_t ins, uint64_t *out_target) {
    // LDR Wt (#18), LDR Xt (#58), LDRSW Xt (#98), LDR St/Dt/Qt (#1C/#5C/#9C)
    uint32_t top = ins & 0xFF000000U;
    if (top != 0x18000000U && top != 0x58000000U && top != 0x98000000U &&
        top != 0x1C000000U && top != 0x5C000000U && top != 0x9C000000U) {
        return 0;
    }
    int32_t imm19 = (int32_t)((ins >> 5) & 0x7FFFFU);
    if (imm19 & (1 << 18)) imm19 |= ~0x7FFFF;
    if (out_target) *out_target = (uint64_t)((int64_t)ins_pc + ((int64_t)imm19 << 2));
    return 1;
}

int analysis_check_vmp_dispatcher_hazard(uint64_t addr, char *reason_out, size_t reason_len) {
    if (reason_out && reason_len) reason_out[0] = '\0';
    addr = strip_pac(addr);
    if (!addr || (addr % 4) != 0) return 0;

    uint32_t words[16] = {0};
    vm_size_t got = 0;
    if (vm_read_overwrite(mach_task_self(), (vm_address_t)addr, sizeof(words),
                          (vm_address_t)words, &got) != KERN_SUCCESS || got < 12) {
        return 0;
    }
    size_t nwords = (size_t)(got / 4);
    if (is_x30_inline_dispatcher_words(words, nwords > 8 ? 8 : nwords)) {
        if (reason_out && reason_len) {
            snprintf(reason_out, reason_len,
                     "target 0x%llx is an ARM64 x30-relative inline jump-table dispatcher (ldr [x30,...]; add x30,...; ret); inline-patching or QBDI tracing corrupts x30 and crashes the app -- use `idh analyze-binary` + offline `idh emu-run`, or pass allow_vmp_hazard:true to override",
                     (unsigned long long)addr);
        }
        return -1;
    }

    // Inspect the 16-byte Dobby inline-hook patch window [addr, addr+16) for inline data/UDF words
    // or PC-relative literal loads whose literal pool lies inside the overwritten 16 bytes
    // (e.g., VMP prologue stub `stp; ldr w0, #+8; b #+8; udf #0xd; bl dispatcher`).
    size_t patch_words = nwords >= 4 ? 4 : nwords;
    for (size_t i = 0; i < patch_words; i++) {
        uint32_t w = words[i];
        if ((w & 0xFFFF0000U) == 0x00000000U) {
            if (reason_out && reason_len) {
                snprintf(reason_out, reason_len,
                         "target 0x%llx has inline UDF/data word 0x%08x at +0x%zx inside the 16-byte inline patch window (VMP inline literal/jump-table stub); patching overwrites inline data and crashes the app -- hook an outer non-VMP caller or use `idh analyze-binary` + `idh emu-run`, or pass allow_vmp_hazard:true to override",
                         (unsigned long long)addr, (unsigned)w, i * 4);
            }
            return -1;
        }
        uint64_t lit_addr = 0;
        if (arm64_literal_ldr_target(addr + (uint64_t)(i * 4), w, &lit_addr) &&
            lit_addr >= addr && lit_addr < addr + 16) {
            if (reason_out && reason_len) {
                snprintf(reason_out, reason_len,
                         "target 0x%llx has PC-relative literal load at +0x%zx targeting inline data at 0x%llx inside the 16-byte inline patch window; patching destroys the literal pool and crashes the app -- hook an outer caller or pass allow_vmp_hazard:true to override",
                         (unsigned long long)addr, i * 4, (unsigned long long)lit_addr);
            }
            return -1;
        }
    }

    // Check leading 12 instructions for `bl <target>` followed immediately by an inline u32 offset table
    // or calling an x30-relative dispatcher.
    size_t scan = nwords > 12 ? 12 : nwords;
    for (size_t i = 0; i + 1 < scan; i++) {
        uint32_t ins = words[i];
        if ((ins & 0xFC000000U) != 0x94000000U) continue; // not `bl`
        int32_t imm26 = (int32_t)(ins & 0x03FFFFFFU);
        if (imm26 & (1 << 25)) imm26 |= ~0x03FFFFFF;
        uint64_t bl_pc = addr + (uint64_t)(i * 4);
        uint64_t target = (uint64_t)((int64_t)bl_pc + ((int64_t)imm26 << 2));

        // Inline small-offset jump table directly following `bl <dispatcher>` (`udf` words)
        if (i + 2 < nwords &&
            (words[i + 1] & 0xFFFF0000U) == 0x00000000U &&
            (words[i + 2] & 0xFFFF0000U) == 0x00000000U) {
            if (reason_out && reason_len) {
                snprintf(reason_out, reason_len,
                         "target 0x%llx has `bl 0x%llx` at +0x%zx followed immediately by inline UDF/offset-table words (0x%08x, 0x%08x); inline-patching or QBDI tracing breaks return-address table indexing -- use `idh analyze-binary` + offline `idh emu-run`, or pass allow_vmp_hazard:true to override",
                         (unsigned long long)addr, (unsigned long long)target, i * 4,
                         (unsigned)words[i + 1], (unsigned)words[i + 2]);
            }
            return -1;
        }

        uint32_t tgt_words[8] = {0};
        vm_size_t tgot = 0;
        if (vm_read_overwrite(mach_task_self(), (vm_address_t)target, sizeof(tgt_words),
                              (vm_address_t)tgt_words, &tgot) == KERN_SUCCESS && tgot >= 12) {
            if (is_x30_inline_dispatcher_words(tgt_words, (size_t)(tgot / 4))) {
                if (reason_out && reason_len) {
                    snprintf(reason_out, reason_len,
                             "target 0x%llx calls x30-relative inline jump-table dispatcher 0x%llx at +0x%zx (bl 0x%llx followed by inline offset table); QBDI rewrites x30 to JIT cache and crashes the app -- use `idh analyze-binary` + offline `idh emu-run` or hook an outer caller, or pass allow_vmp_hazard:true to override",
                             (unsigned long long)addr, (unsigned long long)target, i * 4, (unsigned long long)target);
                }
                return -1;
            }
        }
    }
    return 0;
}

static int arm64_is_unconditional_exit(uint32_t w) {
    return ((w & 0xFFFFFC1FU) == 0xD65F0000U) // RET Xn
        || w == 0xD65F0BFFU                   // RETAA
        || w == 0xD65F0FFFU                   // RETAB
        || ((w & 0xFC000000U) == 0x14000000U) // B imm26
        || ((w & 0xFFFFFC1FU) == 0xD61F0000U) // BR Xn
        || ((w & 0xFFFFFC1FU) == 0xD61F081FU) // BRAAZ Xn
        || ((w & 0xFFFFFC1FU) == 0xD61F0C1FU) // BRABZ Xn
        || ((w & 0xFFFFFC00U) == 0xD71F0800U) // BRAA Xn, Xm
        || ((w & 0xFFFFFC00U) == 0xD71F0C00U);// BRAB Xn, Xm
}

static int arm64_is_adjacent_prologue(uint32_t w) {
    return w == 0xD503233FU                   // PACIASP
        || w == 0xD503237FU                   // PACIBSP
        || w == 0xD503245FU                   // BTI c
        || w == 0xD50324DFU                   // BTI jc
        || ((w & 0xFFC07FFFU) == 0xA9807BFDU) // STP x29, x30, [sp, #imm]! (incl. negative pre-index)
        || ((w & 0xFFE003E0U) == 0xA9A003E0U) // STP xA, xB, [sp, #-imm]! (callee-saved negative pre-index)
        || ((w & 0xFFC07FFFU) == 0xA9007BFDU) // STP x29, x30, [sp, #imm]
        || ((w & 0xFF8003FFU) == 0xD10003FFU);// SUB sp, sp, #imm
}

static int arm64_branch_jumps_past(uint32_t w, size_t idx, size_t exit_idx) {
    int32_t delta = 0;
    if ((w & 0xFF000010U) == 0x54000000U || (w & 0x7E000000U) == 0x34000000U) { // B.cond / CBZ / CBNZ
        delta = (int32_t)((w >> 5) & 0x7FFFFU);
        if (delta & (1 << 18)) delta |= ~0x7FFFF;
    } else if ((w & 0x7E000000U) == 0x36000000U) { // TBZ / TBNZ
        delta = (int32_t)((w >> 5) & 0x3FFFU);
        if (delta & (1 << 13)) delta |= ~0x3FFF;
    } else {
        return 0;
    }
    return delta > 0 && ((int64_t)idx + (int64_t)delta) > (int64_t)exit_idx;
}

static int arm64_is_branch_island_veneer(const uint32_t *w, size_t n) {
    if (n < 3) return 0;
    uint32_t w0 = w[0], w1 = w[1], w2 = w[2];
    int is_adrp_ip = ((w0 & 0x9F000000U) == 0x90000000U) && ((w0 & 0x1FU) == 16U || (w0 & 0x1FU) == 17U);
    if (!is_adrp_ip) return 0;
    uint32_t r = w0 & 0x1FU;
    int is_add_or_ldr =
        (((w1 & 0xFF800000U) == 0x91000000U) && ((w1 & 0x1FU) == r) && (((w1 >> 5) & 0x1FU) == r)) ||
        (((w1 & 0xFFC00000U) == 0xF9400000U) && ((w1 & 0x1FU) == r) && (((w1 >> 5) & 0x1FU) == r));
    uint32_t br_rn = (w2 >> 5) & 0x1FU;
    int is_br_ip = (br_rn == r) && (
        ((w2 & 0xFFFFFC1FU) == 0xD61F0000U) || // BR x16/x17
        ((w2 & 0xFFFFFC1FU) == 0xD61F081FU) || // BRAAZ x16/x17
        ((w2 & 0xFFFFFC1FU) == 0xD61F0C1FU) || // BRABZ x16/x17
        ((w2 & 0xFFFFFC00U) == 0xD71F0800U) || // BRAA x16/x17, Xm
        ((w2 & 0xFFFFFC00U) == 0xD71F0C00U));  // BRAB x16/x17, Xm
    return is_add_or_ldr && is_br_ip;
}

int analysis_check_inline_prologue_hazard(uint64_t addr, char *reason_out, size_t reason_len) {
    if (reason_out && reason_len) reason_out[0] = '\0';
    addr = strip_pac(addr);
    if (!addr || (addr % 4) != 0) return 0;
    uint32_t words[6] = {0};
    vm_size_t got = 0;
    if (vm_read_overwrite(mach_task_self(), (vm_address_t)addr, sizeof(words),
                          (vm_address_t)words, &got) != KERN_SUCCESS || got < 12) {
        return 0;
    }
    size_t nwords = (size_t)(got / 4);
    if (arm64_is_branch_island_veneer(words, nwords)) {
        if (reason_out && reason_len) {
            snprintf(reason_out, reason_len,
                     "target 0x%llx is a 12-byte ARM64 branch-island/veneer stub (adrp+add/ldr+br x16/x17); a 16-byte inline patch overwrites adjacent code -- hook the real destination or use hook_import, or pass allow_vmp_hazard:true to override",
                     (unsigned long long)addr);
        }
        return -1;
    }
    for (size_t i = 0; i < 3 && i + 1 < nwords; i++) {
        if (!arm64_is_unconditional_exit(words[i])) continue;
        int jumped_over = 0;
        for (size_t p = 0; p < i; p++) {
            if (arm64_branch_jumps_past(words[p], p, i)) { jumped_over = 1; break; }
        }
        if (jumped_over) continue;
        if (arm64_is_adjacent_prologue(words[i + 1])) {
            if (reason_out && reason_len) {
                snprintf(reason_out, reason_len,
                         "target 0x%llx terminates at +0x%zx (function <= %zu bytes) immediately before adjacent function prologue at +0x%zx; a 16-byte Dobby inline patch would clobber the neighboring function -- hook a caller or pass allow_vmp_hazard:true to override",
                         (unsigned long long)addr, i * 4, (i + 1) * 4, (i + 1) * 4);
            }
            return -1;
        }
    }
    return 0;
}

// ============================================================
// 符号 / 内存
// ============================================================

// 取路径 basename 到 buf (dli_fname 是完整路径)。
static void copy_basename(const char *path, char *buf, size_t buflen) {
    if (!buf || buflen == 0) return;
    if (!path) { buf[0] = '\0'; return; }
    char tmp[1024];
    strncpy(tmp, path, sizeof(tmp) - 1);
    tmp[sizeof(tmp) - 1] = '\0';
    const char *b = basename(tmp);
    strncpy(buf, b ?: "?", buflen - 1);
    buf[buflen - 1] = '\0';
}

int analysis_resolve_symbol(const char *name, uint64_t *out_addr,
                            char *out_image, size_t image_len) {
    if (!name || !out_addr) return -1;
    void *p = dlsym(RTLD_DEFAULT, name);
    if (!p) return -1;
    *out_addr = (uint64_t)(uintptr_t)p;
    if (out_image && image_len) {
        Dl_info info;
        if (dladdr(p, &info) && info.dli_fname) copy_basename(info.dli_fname, out_image, image_len);
        else { out_image[0] = '\0'; }
    }
    return 0;
}

int analysis_symbolicate(uint64_t addr, char *out_sym, size_t sym_len,
                         uint64_t *out_offset, char *out_image, size_t image_len,
                         uint64_t *out_normalized) {
    AnalysisAddressInfo info;
    if (analysis_address_info(addr, &info) != 0 || !info.symbol[0]) return -1;
    if (out_normalized) *out_normalized = info.normalized_address;
    if (out_sym && sym_len) {
        strncpy(out_sym, info.symbol, sym_len - 1);
        out_sym[sym_len - 1] = '\0';
    }
    if (out_offset) *out_offset = info.symbol_offset;
    if (out_image && image_len) {
        strncpy(out_image, info.image, image_len - 1);
        out_image[image_len - 1] = '\0';
    }
    return 0;
}

int analysis_read_memory(uint64_t addr, size_t size, uint8_t *out_buf, size_t buf_cap) {
    if (!out_buf || size == 0 || buf_cap == 0) return -1;
    addr = strip_pac(addr);
    if (size > buf_cap) size = buf_cap;
    if (size > ANALYSIS_MAX_MEM_READ) size = ANALYSIS_MAX_MEM_READ;
    vm_size_t outsize = 0;
    kern_return_t kr = vm_read_overwrite(mach_task_self(),
                                         (vm_address_t)addr, (vm_size_t)size,
                                         (vm_address_t)out_buf, &outsize);
    if (kr != KERN_SUCCESS) return -2;
    return (int)outsize;
}

static int range_overlaps_excluded(uint64_t hit_start, size_t plen,
                                   const AnalysisExcludeRange *excludes, int count) {
    uint64_t hit_end = hit_start + (uint64_t)plen;
    if (hit_end < hit_start) hit_end = UINT64_MAX;
    for (int i = 0; i < count; i++) {
        if (excludes[i].end > excludes[i].start &&
            hit_start < excludes[i].end && hit_end > excludes[i].start) {
            return 1;
        }
    }
    return 0;
}

int analysis_search_memory_masked(uint64_t addr, size_t length,
                                  const uint8_t *masked_pattern, size_t plen,
                                  uint8_t xor_key,
                                  const AnalysisExcludeRange *excludes, int exclude_count,
                                  uint64_t *out_hits, int max_hits) {
    if (!masked_pattern || plen == 0 || !out_hits || max_hits <= 0) return -1;
    addr = strip_pac(addr);
    if (length > ANALYSIS_MAX_SEARCH) length = ANALYSIS_MAX_SEARCH;

    const size_t CHUNK = 64 * 1024;
    uint8_t *buf = malloc(CHUNK);
    if (!buf) return -1;

    // 始终排除扫描块缓冲与 pattern 自身，外加调用方传入的排除区间（避免命中工具堆缓冲）
    AnalysisExcludeRange all_excludes[16];
    int total_excludes = 0;
    all_excludes[total_excludes++] = (AnalysisExcludeRange){
        (uint64_t)(uintptr_t)buf, (uint64_t)(uintptr_t)buf + CHUNK
    };
    all_excludes[total_excludes++] = (AnalysisExcludeRange){
        (uint64_t)(uintptr_t)masked_pattern, (uint64_t)(uintptr_t)masked_pattern + plen
    };
    if (excludes && exclude_count > 0) {
        for (int i = 0; i < exclude_count && total_excludes < 16; i++) {
            if (excludes[i].end > excludes[i].start) {
                all_excludes[total_excludes++] = excludes[i];
            }
        }
    }

    const uint8_t first_byte = (uint8_t)(masked_pattern[0] ^ xor_key);
    int hits = 0;
    uint64_t pos = addr;
    uint64_t end = (addr + length >= addr) ? (addr + length) : UINT64_MAX;
    while (pos < end && hits < max_hits) {
        size_t want = (size_t)((end - pos) < CHUNK ? (end - pos) : CHUNK);
        vm_size_t got = 0;
        kern_return_t kr = vm_read_overwrite(mach_task_self(),
                                             (vm_address_t)pos, (vm_size_t)want,
                                             (vm_address_t)buf, &got);
        if (kr != KERN_SUCCESS || got == 0) {
            // 不可读页: 跳过整块继续 (跨该间隙的匹配会漏, 可接受)。
            if (end - pos <= CHUNK) break;
            pos += CHUNK;
            continue;
        }
        if (got >= plen) {
            size_t scan_end = (size_t)got - plen + 1;
            size_t off = 0;
            while (hits < max_hits && off < scan_end) {
                const uint8_t *found = memchr(buf + off, first_byte, scan_end - off);
                if (!found) break;
                size_t idx = (size_t)(found - buf);
                int match = 1;
                for (size_t k = 1; k < plen; k++) {
                    if (buf[idx + k] != (uint8_t)(masked_pattern[k] ^ xor_key)) {
                        match = 0;
                        break;
                    }
                }
                if (match) {
                    uint64_t hit_addr = pos + (uint64_t)idx;
                    if (!range_overlaps_excluded(hit_addr, plen, all_excludes, total_excludes)) {
                        out_hits[hits++] = hit_addr;
                    }
                }
                off = idx + 1;
            }
        }
        if (pos + (uint64_t)got >= end) break;
        // 重叠 plen-1 字节, 避免跨块边界漏匹配 (间隙块除外)。
        pos += (got > (plen - 1)) ? (got - (plen - 1)) : got;
    }
    free(buf);
    return hits;
}

int analysis_search_memory(uint64_t addr, size_t length,
                           const uint8_t *pattern, size_t plen,
                           uint64_t *out_hits, int max_hits) {
    return analysis_search_memory_masked(addr, length, pattern, plen, 0, NULL, 0, out_hits, max_hits);
}

// ============================================================
// Mach-O 镜像枚举 (复用 macho_dump)
// ============================================================

int analysis_list_macho_images(AnalysisMachoImage *out, int max_count) {
    if (!out || max_count <= 0) return -1;

    NSArray<DHDumpImage *> *images = dh_dump_list_images();
    int count = 0;
    for (DHDumpImage *img in images) {
        if (count >= max_count) break;
        AnalysisMachoImage *o = &out[count];

        strncpy(o->name, img.name.UTF8String ?: "?", sizeof(o->name) - 1);
        o->name[sizeof(o->name) - 1] = '\0';
        strncpy(o->kind, img.kind.UTF8String ?: "?", sizeof(o->kind) - 1);
        o->kind[sizeof(o->kind) - 1] = '\0';

        o->load_address = (uint64_t)(uintptr_t)img.header;
        o->encrypted = (img.cryptid != 0) ? 1 : 0;
        o->cryptid = img.cryptid;
        o->cryptsize = img.cryptsize;
        count++;
    }
    return count;
}

static void loaded_image_uuid(const struct mach_header_64 *mh, char out[37]) {
    out[0] = '\0';
    const uint8_t *cur = (const uint8_t *)mh + sizeof(*mh);
    for (uint32_t i = 0; i < mh->ncmds; i++) {
        const struct load_command *lc = (const struct load_command *)cur;
        if (lc->cmdsize < sizeof(*lc)) return;
        if (lc->cmd == LC_UUID && lc->cmdsize >= sizeof(struct uuid_command)) {
            const uint8_t *u = ((const struct uuid_command *)lc)->uuid;
            snprintf(out, 37,
                     "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X",
                     u[0], u[1], u[2], u[3], u[4], u[5], u[6], u[7],
                     u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]);
            return;
        }
        cur += lc->cmdsize;
    }
}

static void loaded_image_install_name(const struct mach_header_64 *mh,
                                      char *out, size_t len) {
    if (!out || len == 0) return;
    out[0] = '\0';
    const uint8_t *cur = (const uint8_t *)mh + sizeof(*mh);
    for (uint32_t i = 0; i < mh->ncmds; i++) {
        const struct load_command *lc = (const struct load_command *)cur;
        if (lc->cmdsize < sizeof(*lc)) return;
        if (lc->cmd == LC_ID_DYLIB && lc->cmdsize >= sizeof(struct dylib_command)) {
            const struct dylib_command *dc = (const struct dylib_command *)lc;
            if (dc->dylib.name.offset < dc->cmdsize) {
                const char *name = (const char *)dc + dc->dylib.name.offset;
                size_t avail = dc->cmdsize - dc->dylib.name.offset;
                size_t n = strnlen(name, avail);
                if (n < avail) {
                    size_t copy = n < len - 1 ? n : len - 1;
                    memcpy(out, name, copy); out[copy] = '\0';
                }
            }
            return;
        }
        cur += lc->cmdsize;
    }
}

static NSString *loaded_image_real_path(const struct mach_header_64 *mh,
                                        const char *dyldPath) {
    NSString *path = dyldPath ? @(dyldPath) : @"";
    // hook_dyld 对隐藏镜像只改名不改 header/index。LC_ID_DYLIB 仍保留真实 install name，
    // 当 dyld 名被统一伪装成 libSystem 时用它恢复工具内部的镜像身份。
    if ([path isEqualToString:@"/usr/lib/libSystem.B.dylib"] && mh->filetype == MH_DYLIB) {
        char installName[1024] = {0};
        loaded_image_install_name(mh, installName, sizeof(installName));
        if (installName[0] && strcmp(installName, "/usr/lib/libSystem.B.dylib") != 0)
            path = @(installName);
    }
    return path;
}

static void loaded_image_metadata(const struct mach_header_64 *mh, intptr_t slide,
                                  AnalysisLoadedImage *o) {
    const uint8_t *cur = (const uint8_t *)mh + sizeof(*mh);
    for (uint32_t i = 0; i < mh->ncmds; i++) {
        const struct load_command *lc = (const struct load_command *)cur;
        if (lc->cmdsize < sizeof(*lc)) return;
        if (lc->cmd == LC_SEGMENT_64 && lc->cmdsize >= sizeof(struct segment_command_64)) {
            const struct segment_command_64 *sg = (const struct segment_command_64 *)lc;
            BOOL executableSegment = (sg->initprot & VM_PROT_EXECUTE) != 0;
            if (executableSegment && sg->vmsize > 0) {
                uint64_t lo = (uint64_t)((intptr_t)sg->vmaddr + slide);
                uint64_t hi = lo + sg->vmsize;
                if (!o->text_start || lo < o->text_start) o->text_start = lo;
                if (hi > o->text_end) o->text_end = hi;
                if (o->executable_range_count < 16) {
                    unsigned int ri = o->executable_range_count++;
                    o->executable_ranges[ri].start = lo;
                    o->executable_ranges[ri].end = hi;
                    memcpy(o->executable_ranges[ri].segment, sg->segname, 16);
                    o->executable_ranges[ri].segment[16] = 0;
                } else o->executable_ranges_truncated = 1;
            }
        } else if (lc->cmd == LC_ENCRYPTION_INFO_64 &&
                   lc->cmdsize >= sizeof(struct encryption_info_command_64)) {
            const struct encryption_info_command_64 *ei =
                (const struct encryption_info_command_64 *)lc;
            o->cryptid = ei->cryptid;
            o->cryptsize = ei->cryptsize;
        }
        cur += lc->cmdsize;
    }
}

int analysis_list_loaded_images(const char *query, const char *path_query,
                                const char *scope_filter, int include_system,
                                int offset, int limit,
                                AnalysisLoadedImage *out, int max_out,
                                int *out_total) {
    if (out_total) *out_total = 0;
    if (!out || max_out <= 0) return -1;
    if (offset < 0) offset = 0;
    if (limit <= 0 || limit > max_out) limit = max_out;

    NSString *bundlePath = NSBundle.mainBundle.bundlePath ?: @"";
    NSString *q = query && query[0] ? [@(query) lowercaseString] : nil;
    NSString *pq = path_query && path_query[0] ? [@(path_query) lowercaseString] : nil;
    BOOL hasScopeFilter = scope_filter && scope_filter[0] && strcmp(scope_filter, "all") != 0;
    uint32_t count = _dyld_image_count();
    int total = 0, added = 0;
    for (uint32_t i = 0; i < count; i++) {
        const struct mach_header_64 *mh =
            (const struct mach_header_64 *)_dyld_get_image_header(i);
        const char *cpath = _dyld_get_image_name(i);
        if (!mh || mh->magic != MH_MAGIC_64 || !cpath) continue;
        NSString *path = loaded_image_real_path(mh, cpath);
        NSString *name = path.lastPathComponent ?: path;
        BOOL isIdh = [name isEqualToString:@"decrypt_helper.dylib"];
        BOOL app = !isIdh && ((bundlePath.length && [path hasPrefix:bundlePath]) ||
                   [path hasPrefix:@"@executable_path/"] || [path hasPrefix:@"@rpath/"]);
        BOOL system = [path hasPrefix:@"/System/"] || [path hasPrefix:@"/usr/lib/"];
        const char *scope = app ? "app" : (system ? "system" : "external");
        if (hasScopeFilter) {
            if (strcmp(scope, scope_filter) != 0) continue;
        } else if (!include_system && system) {
            continue;
        }
        if (q && [path.lowercaseString rangeOfString:q].location == NSNotFound &&
            [name.lowercaseString rangeOfString:q].location == NSNotFound) continue;
        if (pq && [path.lowercaseString rangeOfString:pq].location == NSNotFound) continue;
        if (total++ < offset) continue;
        if (added >= limit || added >= max_out) continue;

        AnalysisLoadedImage *o = &out[added++];
        memset(o, 0, sizeof(*o));
        o->dyld_index = (int)i;
        o->is_main = (mh->filetype == MH_EXECUTE);
        o->load_address = (uint64_t)(uintptr_t)mh;
        o->slide = (int64_t)_dyld_get_image_vmaddr_slide(i);
        o->filetype = mh->filetype;
        strncpy(o->scope, scope, sizeof(o->scope) - 1);
        strncpy(o->name, name.UTF8String ?: "?", sizeof(o->name) - 1);
        strncpy(o->path, path.UTF8String ?: "?", sizeof(o->path) - 1);
        loaded_image_uuid(mh, o->uuid);
        loaded_image_metadata(mh, (intptr_t)o->slide, o);
    }
    if (out_total) *out_total = total;
    return added;
}


// ============================================================
// 交叉引用 (xref) —— tier-1: 直接 BL 调用
// ============================================================

// dli_fname 的 basename 指针 (只读, 不拷贝)。
static const char *base_ptr(const char *p) {
    const char *b = p ? p : "";
    for (const char *s = b; *s; s++) if (*s == '/') b = s + 1;
    return b;
}

// dladdr 取去下划线的符号名到 buf; 命中回填 *out_off(相对符号起点偏移) 返回 1, 否则置空串返回 0。
static int name_at(uint64_t addr, char *buf, size_t buflen, uint64_t *out_off) {
    if (buf && buflen) buf[0] = '\0';
    if (out_off) *out_off = 0;
    Dl_info info;
    if (!dladdr((void *)(uintptr_t)addr, &info) || !info.dli_sname) return 0;
    const char *s = info.dli_sname;
    if (s[0] == '_') s++;
    if (!s[0]) return 0;
    if (buf && buflen) { strncpy(buf, s, buflen - 1); buf[buflen - 1] = '\0'; }
    if (out_off && info.dli_saddr) *out_off = addr - (uint64_t)(uintptr_t)info.dli_saddr;
    return 1;
}

// 选镜像: image_query 为名字子串; NULL/"" 选主程序(MH_EXECUTE)。回填 slide/短名。
static const struct mach_header_64 *xref_select_image(const char *q, intptr_t *slideOut,
                                                      char *nameOut, size_t nameLen) {
    uint32_t n = _dyld_image_count();
    for (uint32_t i = 0; i < n; i++) {
        const struct mach_header_64 *mh = (const struct mach_header_64 *)_dyld_get_image_header(i);
        if (!mh || mh->magic != MH_MAGIC_64) continue;
        const char *bn = base_ptr(_dyld_get_image_name(i));
        if (q && q[0]) { if (!strstr(bn, q)) continue; }
        else if (mh->filetype != MH_EXECUTE) continue;   // 默认主程序
        if (slideOut) *slideOut = _dyld_get_image_vmaddr_slide(i);
        if (nameOut && nameLen) { strncpy(nameOut, bn, nameLen - 1); nameOut[nameLen - 1] = '\0'; }
        return mh;
    }
    return NULL;
}

// 取镜像内某 section 的运行时 [start,end)。不存在或空返回 0。
static int xref_sect_range(const struct mach_header_64 *mh, intptr_t slide,
                           const char *seg, const char *sect,
                           uint64_t *start, uint64_t *end) {
    const struct section_64 *s = dh_macho_find_section(mh, seg, sect);
    if (!s || s->size == 0) return 0;
    *start = (uint64_t)((uintptr_t)s->addr + (uintptr_t)slide);
    *end   = *start + s->size;
    return 1;
}

// 以真实 dyld header + 全段映射范围定位地址所属镜像与具体段/节（含 __TEXT/__DATA/__DATA_CONST）。
// 不能只信 dladdr 的最近符号，stripped 大镜像里它可能指向数 MB 之外的导出符号。
static const struct mach_header_64 *image_containing_address(uint64_t addr,
                                                              intptr_t *slide_out,
                                                              char *name_out, size_t name_len,
                                                              uint64_t *text_lo, uint64_t *text_hi,
                                                              char *seg_out, size_t seg_len,
                                                              char *sect_out, size_t sect_len,
                                                              uint64_t *sect_start_out,
                                                              uint64_t *sect_end_out,
                                                              vm_prot_t *seg_prot_out,
                                                              uint32_t *sect_flags_out,
                                                              uint32_t *stub_size_out) {
    uint32_t count = _dyld_image_count();
    for (uint32_t i = 0; i < count; i++) {
        const struct mach_header_64 *mh =
            (const struct mach_header_64 *)_dyld_get_image_header(i);
        if (!mh || mh->magic != MH_MAGIC_64) continue;
        intptr_t slide = _dyld_get_image_vmaddr_slide(i);
        if (!dh_macho_find_address_section(mh, slide, addr,
                                           seg_out, seg_len, sect_out, sect_len,
                                           sect_start_out, sect_end_out,
                                           seg_prot_out, sect_flags_out, stub_size_out)) {
            continue;
        }

        if (slide_out) *slide_out = slide;
        if (name_out && name_len) {
            NSString *path = loaded_image_real_path(mh, _dyld_get_image_name(i));
            copy_basename(path.UTF8String, name_out, name_len);
        }
        if (text_lo && text_hi) {
            *text_lo = 0; *text_hi = 0;
            if (!xref_sect_range(mh, slide, "__TEXT", "__text", text_lo, text_hi))
                xref_sect_range(mh, slide, "__TEXT_EXEC", "__text", text_lo, text_hi);
        }
        return mh;
    }
    return NULL;
}

static inline int in_range(uint64_t a, uint64_t lo, uint64_t hi) { return lo && a >= lo && a < hi; }

// 安全读 8 字节指针。成功返回 1。
static int read_ptr(uint64_t addr, uint64_t *out) {
    vm_size_t got = 0;
    if (vm_read_overwrite(mach_task_self(), (vm_address_t)addr, 8,
                          (vm_address_t)out, &got) != KERN_SUCCESS || got != 8) return 0;
    return 1;
}

// 反汇编 stub 起始处若干条, 求它加载的 GOT/auth-GOT slot 地址 (ADRP + LDR 同寄存器)。
// 覆盖 __stubs 的 adrp/ldr 与 __auth_stubs 的 adrp/ldr/braa 变种。成功返回 1。
static int decode_stub_slot(csh h, cs_insn *insn, uint64_t stub_addr, uint64_t *slot_out) {
    uint8_t buf[32];
    vm_size_t got = 0;
    if (vm_read_overwrite(mach_task_self(), (vm_address_t)stub_addr, sizeof(buf),
                          (vm_address_t)buf, &got) != KERN_SUCCESS || got < 8) return 0;
    const uint8_t *p = buf; size_t rem = (size_t)got; uint64_t cur = stub_addr;
    int adrp_reg = -1; uint64_t page = 0; int steps = 0;
    while (steps < 6 && cs_disasm_iter(h, &p, &rem, &cur, insn)) {
        steps++;
        cs_arm64 *a = &insn->detail->arm64;
        if (insn->id == ARM64_INS_ADRP && a->op_count >= 2 &&
            a->operands[0].type == ARM64_OP_REG && a->operands[1].type == ARM64_OP_IMM) {
            adrp_reg = a->operands[0].reg;
            page = (uint64_t)a->operands[1].imm;      // capstone 已算好页基址
        } else if (insn->id == ARM64_INS_LDR && adrp_reg >= 0 && a->op_count >= 2 &&
                   a->operands[1].type == ARM64_OP_MEM &&
                   a->operands[1].mem.base == (arm64_reg)adrp_reg) {
            *slot_out = page + (uint64_t)a->operands[1].mem.disp;
            return 1;
        }
    }
    return 0;
}

// ---- LC_FUNCTION_STARTS 归属 (tier-1.5) ----
// 说明: FUNCTION_STARTS 是 ULEB128 delta 序列, 从 __TEXT 段 vmaddr 起累加得每个函数入口偏移。
// 数据位置仍走 __LINKEDIT 映射(linkedit_base + dataoff), 不能把 dataoff 当 runtime 地址。
// 只做「call_site 二分归属到最近函数入口」, 不恢复函数边界(end 用下一个入口近似)。

typedef struct { uint64_t runtime; uint64_t vmaddr; } FuncStart;

typedef struct FuncStartsCache {
    const struct mach_header_64 *mh;   // 缓存键
    FuncStart *arr;                    // 按地址升序(构造即有序)
    size_t     count;
    uint64_t   text_hi;                // 末函数 end 兜底 = __text 运行时上界
    struct FuncStartsCache *next;
} FuncStartsCache;

static FuncStartsCache *g_fs_cache = NULL;
static pthread_mutex_t  g_fs_lock  = PTHREAD_MUTEX_INITIALIZER;

static uint64_t read_uleb(const uint8_t **pp, const uint8_t *end) {
    uint64_t result = 0; int bit = 0;
    while (*pp < end) {
        uint8_t b = *(*pp)++;
        if (bit <= 63) result |= ((uint64_t)(b & 0x7f)) << bit;
        bit += 7;
        if (!(b & 0x80)) break;
    }
    return result;
}

// 解析一个镜像的 FUNCTION_STARTS(未命中缓存则构造)。始终返回一个 cache 条目(可能 count==0)。
static FuncStartsCache *func_starts_for(const struct mach_header_64 *mh, intptr_t slide, uint64_t text_hi) {
    pthread_mutex_lock(&g_fs_lock);
    for (FuncStartsCache *c = g_fs_cache; c; c = c->next)
        if (c->mh == mh) { pthread_mutex_unlock(&g_fs_lock); return c; }

    FuncStartsCache *nc = calloc(1, sizeof(FuncStartsCache));
    if (!nc) { pthread_mutex_unlock(&g_fs_lock); return NULL; }
    nc->mh = mh; nc->text_hi = text_hi;

    uint64_t text_vmaddr = 0; int have_text = 0;
    const struct segment_command_64 *linkedit = NULL;
    const struct linkedit_data_command *fs = NULL;
    const uint8_t *cmds = (const uint8_t *)mh + sizeof(struct mach_header_64);
    const uint8_t *cend = cmds + mh->sizeofcmds;
    const uint8_t *p = cmds;
    for (uint32_t i = 0; i < mh->ncmds; i++) {
        if (p + sizeof(struct load_command) > cend) break;
        const struct load_command *lc = (const struct load_command *)p;
        if (lc->cmdsize < sizeof(struct load_command) || p + lc->cmdsize > cend) break;
        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *sg = (const struct segment_command_64 *)lc;
            if (strcmp(sg->segname, "__TEXT") == 0) { text_vmaddr = sg->vmaddr; have_text = 1; }
            else if (strcmp(sg->segname, "__LINKEDIT") == 0) linkedit = sg;
        } else if (lc->cmd == LC_FUNCTION_STARTS) {
            fs = (const struct linkedit_data_command *)lc;
        }
        p += lc->cmdsize;
    }

    if (have_text && linkedit && fs && fs->datasize > 0 &&
        fs->dataoff >= linkedit->fileoff &&
        (uint64_t)fs->dataoff + fs->datasize <= (uint64_t)linkedit->fileoff + linkedit->filesize) {
        uintptr_t le_base = (uintptr_t)slide + (uintptr_t)linkedit->vmaddr - (uintptr_t)linkedit->fileoff;
        const uint8_t *data = (const uint8_t *)(le_base + fs->dataoff);
        const uint8_t *dend = data + fs->datasize;
        // 两遍: 先数个数(delta==0 结束), 再填充。
        size_t n = 0;
        for (const uint8_t *q = data; q < dend; ) { if (read_uleb(&q, dend) == 0) break; n++; }
        if (n > 0) {
            nc->arr = malloc(n * sizeof(FuncStart));
            if (nc->arr) {
                uint64_t cum = 0; size_t idx = 0;
                for (const uint8_t *q = data; q < dend && idx < n; ) {
                    uint64_t d = read_uleb(&q, dend);
                    if (d == 0) break;
                    cum += d;
                    nc->arr[idx].vmaddr  = text_vmaddr + cum;
                    nc->arr[idx].runtime = text_vmaddr + (uint64_t)slide + cum;
                    idx++;
                }
                nc->count = idx;
            }
        }
    }

    // 兜底: 若目标镜像裁剪了 LC_FUNCTION_STARTS (常见于大型 App Store / Bazel 二进制)，
    // 回退解析 __TEXT,__unwind_info 紧凑展开表以恢复精确函数起点，避免 find_string_refs /
    // disassemble_function / symbolicate 全部返回 from_func_start=null。
    if (nc->count == 0 && have_text) {
        const struct section_64 *usec = dh_macho_find_section(mh, "__TEXT", "__unwind_info");
        if (usec && usec->size >= sizeof(struct unwind_info_section_header)) {
            const uint8_t *ubase = (const uint8_t *)((uintptr_t)usec->addr + (uintptr_t)slide);
            size_t usz = (size_t)usec->size;
            const struct unwind_info_section_header *hdr = (const struct unwind_info_section_header *)ubase;
            if (hdr->version == UNWIND_SECTION_VERSION &&
                hdr->indexCount >= 2 &&
                hdr->indexSectionOffset < usz &&
                (size_t)hdr->indexCount <= (usz - hdr->indexSectionOffset) / sizeof(struct unwind_info_section_header_index_entry)) {
                const struct unwind_info_section_header_index_entry *idxTab =
                    (const struct unwind_info_section_header_index_entry *)(ubase + hdr->indexSectionOffset);
                uint32_t pageCount = hdr->indexCount - 1;
                size_t totalEntries = 0;
                for (uint32_t pi = 0; pi < pageCount; pi++) {
                    uint32_t off = idxTab[pi].secondLevelPagesSectionOffset;
                    if (off == 0 || off + sizeof(uint32_t) > usz) continue;
                    uint32_t kind = *(const uint32_t *)(ubase + off);
                    if (kind == UNWIND_SECOND_LEVEL_REGULAR &&
                        off + sizeof(struct unwind_info_regular_second_level_page_header) <= usz) {
                        const struct unwind_info_regular_second_level_page_header *rh =
                            (const struct unwind_info_regular_second_level_page_header *)(ubase + off);
                        if (off + rh->entryPageOffset <= usz) {
                            size_t maxFit = (usz - (off + rh->entryPageOffset)) / sizeof(struct unwind_info_regular_second_level_entry);
                            totalEntries += (rh->entryCount <= maxFit) ? rh->entryCount : maxFit;
                        }
                    } else if (kind == UNWIND_SECOND_LEVEL_COMPRESSED &&
                               off + sizeof(struct unwind_info_compressed_second_level_page_header) <= usz) {
                        const struct unwind_info_compressed_second_level_page_header *ch =
                            (const struct unwind_info_compressed_second_level_page_header *)(ubase + off);
                        if (off + ch->entryPageOffset <= usz) {
                            size_t maxFit = (usz - (off + ch->entryPageOffset)) / sizeof(uint32_t);
                            totalEntries += (ch->entryCount <= maxFit) ? ch->entryCount : maxFit;
                        }
                    }
                }
                if (totalEntries > 0) {
                    nc->arr = malloc(totalEntries * sizeof(FuncStart));
                    if (nc->arr) {
                        size_t outIdx = 0;
                        uint64_t prevVm = 0;
                        for (uint32_t pi = 0; pi < pageCount && outIdx < totalEntries; pi++) {
                            uint32_t off = idxTab[pi].secondLevelPagesSectionOffset;
                            if (off == 0 || off + sizeof(uint32_t) > usz) continue;
                            uint32_t kind = *(const uint32_t *)(ubase + off);
                            if (kind == UNWIND_SECOND_LEVEL_REGULAR &&
                                off + sizeof(struct unwind_info_regular_second_level_page_header) <= usz) {
                                const struct unwind_info_regular_second_level_page_header *rh =
                                    (const struct unwind_info_regular_second_level_page_header *)(ubase + off);
                                if (off + rh->entryPageOffset > usz) continue;
                                size_t maxFit = (usz - (off + rh->entryPageOffset)) / sizeof(struct unwind_info_regular_second_level_entry);
                                size_t cnt = (rh->entryCount <= maxFit) ? rh->entryCount : maxFit;
                                const struct unwind_info_regular_second_level_entry *ents =
                                    (const struct unwind_info_regular_second_level_entry *)(ubase + off + rh->entryPageOffset);
                                for (size_t ei = 0; ei < cnt && outIdx < totalEntries; ei++) {
                                    uint64_t vm = text_vmaddr + (uint64_t)ents[ei].functionOffset;
                                    uint64_t rt = vm + (uint64_t)slide;
                                    if (vm <= prevVm || (text_hi && rt >= text_hi)) continue;
                                    nc->arr[outIdx].vmaddr = vm;
                                    nc->arr[outIdx].runtime = rt;
                                    prevVm = vm;
                                    outIdx++;
                                }
                            } else if (kind == UNWIND_SECOND_LEVEL_COMPRESSED &&
                                       off + sizeof(struct unwind_info_compressed_second_level_page_header) <= usz) {
                                const struct unwind_info_compressed_second_level_page_header *ch =
                                    (const struct unwind_info_compressed_second_level_page_header *)(ubase + off);
                                if (off + ch->entryPageOffset > usz) continue;
                                size_t maxFit = (usz - (off + ch->entryPageOffset)) / sizeof(uint32_t);
                                size_t cnt = (ch->entryCount <= maxFit) ? ch->entryCount : maxFit;
                                const uint32_t *ents = (const uint32_t *)(ubase + off + ch->entryPageOffset);
                                uint64_t baseOff = idxTab[pi].functionOffset;
                                for (size_t ei = 0; ei < cnt && outIdx < totalEntries; ei++) {
                                    uint64_t foff = baseOff + (uint64_t)UNWIND_INFO_COMPRESSED_ENTRY_FUNC_OFFSET(ents[ei]);
                                    uint64_t vm = text_vmaddr + foff;
                                    uint64_t rt = vm + (uint64_t)slide;
                                    if (vm <= prevVm || (text_hi && rt >= text_hi)) continue;
                                    nc->arr[outIdx].vmaddr = vm;
                                    nc->arr[outIdx].runtime = rt;
                                    prevVm = vm;
                                    outIdx++;
                                }
                            }
                        }
                        nc->count = outIdx;
                    }
                }
            }
        }
    }

    nc->next = g_fs_cache; g_fs_cache = nc;
    pthread_mutex_unlock(&g_fs_lock);
    return nc;
}

// 二分: addr 归属到 <= addr 的最大函数入口; end 用下一个入口(末个用 text_hi)近似。
// 落在函数间隙外(>= 近似 end)不强行归属。命中返回 1。
static int resolve_func_bounds(FuncStartsCache *c, uint64_t addr,
                               uint64_t *start_rt, uint64_t *end_rt,
                               uint64_t *start_vm, uint64_t *off) {
    if (!c || c->count == 0 || addr < c->arr[0].runtime) return 0;
    size_t lo = 0, hi = c->count;
    while (lo < hi) { size_t mid = lo + (hi - lo) / 2; if (c->arr[mid].runtime <= addr) lo = mid + 1; else hi = mid; }
    size_t idx = lo - 1;
    uint64_t fend = (idx + 1 < c->count) ? c->arr[idx + 1].runtime : c->text_hi;
    if (fend && addr >= fend) return 0;
    *start_rt = c->arr[idx].runtime;
    if (end_rt) *end_rt = fend;
    *start_vm = c->arr[idx].vmaddr;
    *off = addr - c->arr[idx].runtime;
    return 1;
}

static int resolve_func(FuncStartsCache *c, uint64_t addr,
                        uint64_t *start_rt, uint64_t *start_vm, uint64_t *off) {
    return resolve_func_bounds(c, addr, start_rt, NULL, start_vm, off);
}

static int lookup_func_end_bound(uint64_t address, uint64_t *end_out) {
    if (end_out) *end_out = 0;
    uint64_t norm = address;
    intptr_t slide = 0;
    uint64_t text_lo = 0, text_hi = 0;
    const struct mach_header_64 *mh = image_containing_address(
        norm, &slide, NULL, 0, &text_lo, &text_hi,
        NULL, 0, NULL, 0, NULL, NULL, NULL, NULL, NULL);
    if (!mh) {
        uint64_t stripped = strip_pac(norm);
        if (stripped != norm) {
            norm = stripped;
            mh = image_containing_address(
                norm, &slide, NULL, 0, &text_lo, &text_hi,
                NULL, 0, NULL, 0, NULL, NULL, NULL, NULL, NULL);
        }
    }
    if (!mh) return 0;
    FuncStartsCache *fc = func_starts_for(mh, slide, text_hi);
    uint64_t fstart = 0, fend = 0, fvm = 0, foff = 0;
    if (!resolve_func_bounds(fc, norm, &fstart, &fend, &fvm, &foff) || fend <= norm) return 0;
    if (end_out) *end_out = fend;
    return 1;
}

static int resolve_stub_target_symbol(uint64_t stub_addr, uint64_t *target_out,
                                      char *sym_out, size_t sym_len) {
    if (target_out) *target_out = 0;
    if (sym_out && sym_len) sym_out[0] = '\0';
    csh h = 0;
    if (cs_open(CS_ARCH_ARM64, CS_MODE_ARM, &h) != CS_ERR_OK) return 0;
    if (cs_option(h, CS_OPT_DETAIL, CS_OPT_ON) != CS_ERR_OK) { cs_close(&h); return 0; }
    cs_insn *insn = cs_malloc(h);
    if (!insn) { cs_close(&h); return 0; }
    uint64_t slot = 0, raw = 0;
    int ok = 0;
    if (decode_stub_slot(h, insn, stub_addr, &slot) && read_ptr(slot, &raw) && raw != 0) {
        uint64_t stripped = strip_pac(raw);
        uint64_t roff = 0;
        if (sym_out && sym_len && name_at(raw, sym_out, sym_len, &roff)) {
            if (target_out) *target_out = raw;
            ok = 1;
        } else if (sym_out && sym_len && name_at(stripped, sym_out, sym_len, &roff)) {
            if (target_out) *target_out = stripped;
            ok = 1;
        } else {
            if (target_out) *target_out = stripped;
            ok = 1;
        }
    }
    cs_free(insn, 1);
    cs_close(&h);
    return ok;
}

int analysis_address_info(uint64_t addr, AnalysisAddressInfo *out) {
    if (!addr || !out) return -1;
    memset(out, 0, sizeof(*out));
    strncpy(out->confidence, "none", sizeof(out->confidence) - 1);
    strncpy(out->address_kind, "unknown", sizeof(out->address_kind) - 1);

    uint64_t normalized = addr;
    intptr_t slide = 0;
    uint64_t text_lo = 0, text_hi = 0;
    vm_prot_t seg_prot = 0;
    uint32_t sect_flags = 0, stub_sz = 0;
    const struct mach_header_64 *mh = image_containing_address(
        normalized, &slide, out->image, sizeof(out->image), &text_lo, &text_hi,
        out->segment, sizeof(out->segment), out->section, sizeof(out->section),
        &out->section_start, &out->section_end, &seg_prot, &sect_flags, &stub_sz);
    uint64_t stripped = strip_pac(addr);
    if (!mh && stripped != addr) {
        normalized = stripped;
        mh = image_containing_address(
            normalized, &slide, out->image, sizeof(out->image), &text_lo, &text_hi,
            out->segment, sizeof(out->segment), out->section, sizeof(out->section),
            &out->section_start, &out->section_end, &seg_prot, &sect_flags, &stub_sz);
    }
    out->normalized_address = normalized;

    if (mh) {
        out->address_mapped = 1;
        int is_stub = dh_macho_is_stub_section(out->section, sect_flags);
        int is_code = !is_stub && (in_range(normalized, text_lo, text_hi) ||
                                   dh_macho_is_code_section(out->section, sect_flags));

        if (is_stub) {
            out->is_stub = 1;
            out->is_code = 1;
            strncpy(out->address_kind, "stub", sizeof(out->address_kind) - 1);
            uint32_t entry_sz = stub_sz;
            if (entry_sz == 0) {
                if (strcmp(out->section, "__stubs") == 0) entry_sz = 12;
                else if (strcmp(out->section, "__auth_stubs") == 0) entry_sz = 16;
                else if (strcmp(out->section, "__objc_stubs") == 0) entry_sz = 32;
            }
            uint64_t stub_start = normalized;
            uint64_t stub_end = (out->section_end > normalized) ?
                ((out->section_end - normalized < 16) ? out->section_end : normalized + 16) : normalized + 12;
            if (entry_sz > 0 && out->section_start > 0 && normalized >= out->section_start) {
                stub_start = out->section_start + ((normalized - out->section_start) / entry_sz) * entry_sz;
                stub_end = stub_start + entry_sz;
                if (out->section_end > 0 && stub_end > out->section_end) stub_end = out->section_end;
            }
            out->stub_size = (stub_end > stub_start) ? (uint32_t)(stub_end - stub_start) : entry_sz;
            out->function_start = stub_start;
            out->function_end = stub_end;
            out->function_vmaddr = stub_start - (uint64_t)slide;
            out->function_offset = normalized - stub_start;

            char sname[sizeof(out->symbol)] = {0};
            uint64_t exact_off = 0, target = 0;
            if (strcmp(out->section, "__objc_stubs") == 0 &&
                name_at(stub_start, sname, sizeof(sname), &exact_off) && exact_off == 0) {
                strncpy(out->symbol, sname, sizeof(out->symbol) - 1);
                strncpy(out->symbol_source, "dladdr_exact", sizeof(out->symbol_source) - 1);
                strncpy(out->confidence, "high", sizeof(out->confidence) - 1);
                out->has_symbol = 1;
                out->symbol_offset = normalized - stub_start;
            } else if (resolve_stub_target_symbol(stub_start, &target, sname, sizeof(sname))) {
                out->stub_target = target;
                if (sname[0]) {
                    strncpy(out->symbol, sname, sizeof(out->symbol) - 1);
                    strncpy(out->symbol_source, "stub_got", sizeof(out->symbol_source) - 1);
                    strncpy(out->confidence, "high", sizeof(out->confidence) - 1);
                    out->has_symbol = 1;
                    out->symbol_offset = 0;
                } else {
                    strncpy(out->symbol_source, "stub_unresolved", sizeof(out->symbol_source) - 1);
                    strncpy(out->confidence, "low", sizeof(out->confidence) - 1);
                }
            } else {
                strncpy(out->symbol_source, "stub", sizeof(out->symbol_source) - 1);
                strncpy(out->confidence, "none", sizeof(out->confidence) - 1);
            }
            return 0;
        }

        if (!is_code) {
            // 非代码段（如 __TEXT,__const / __DATA_CONST / __DATA 等只读/数据表）绝不接受
            // 大偏移 dladdr_nearest 伪符号；仅接受地址精确命中（offset==0）的真实数据符号。
            out->is_code = 0;
            strncpy(out->address_kind, "data", sizeof(out->address_kind) - 1);
            Dl_info dl;
            memset(&dl, 0, sizeof(dl));
            if (dladdr((void *)(uintptr_t)normalized, &dl) && dl.dli_saddr && dl.dli_sname) {
                uint64_t saddr = (uint64_t)(uintptr_t)dl.dli_saddr;
                const char *s = dl.dli_sname;
                if (s[0] == '_') s++;
                if (s[0] && saddr == normalized) {
                    strncpy(out->symbol, s, sizeof(out->symbol) - 1);
                    out->symbol_offset = 0;
                    strncpy(out->symbol_source, "dladdr_exact", sizeof(out->symbol_source) - 1);
                    strncpy(out->confidence, "high", sizeof(out->confidence) - 1);
                    out->has_symbol = 1;
                    return 0;
                }
            }
            strncpy(out->symbol_source, "data_section", sizeof(out->symbol_source) - 1);
            strncpy(out->confidence, "none", sizeof(out->confidence) - 1);
            return 0;
        }

        out->is_code = 1;
        strncpy(out->address_kind, "code", sizeof(out->address_kind) - 1);
        if (in_range(normalized, text_lo, text_hi)) {
            FuncStartsCache *fc = func_starts_for(mh, slide, text_hi);
            uint64_t start = 0, end = 0, vmaddr = 0, offset = 0;
            if (resolve_func_bounds(fc, normalized, &start, &end, &vmaddr, &offset)) {
                out->has_function = 1;
                out->function_start = start;
                out->function_end = end;
                out->function_vmaddr = vmaddr;
                out->function_offset = offset;
                out->symbol_offset = offset;

                char exact[sizeof(out->symbol)] = {0}; uint64_t exact_off = 0;
                if (name_at(start, exact, sizeof(exact), &exact_off) && exact_off == 0) {
                    strncpy(out->symbol, exact, sizeof(out->symbol) - 1);
                    strncpy(out->symbol_source, "dladdr_exact", sizeof(out->symbol_source) - 1);
                    out->has_symbol = 1;
                } else {
                    snprintf(out->symbol, sizeof(out->symbol), "sub_%llx", start);
                    strncpy(out->symbol_source, "lc_function_starts", sizeof(out->symbol_source) - 1);
                }
                strncpy(out->confidence, "high", sizeof(out->confidence) - 1);
                return 0;
            }
        }
    }

    // 无 FUNCTION_STARTS 的代码段或未落入已枚举镜像时才退回 dladdr。此路径明确标低可信，
    // 调用方不得把 nearest symbol 当作已确认的函数边界。
    Dl_info dl;
    memset(&dl, 0, sizeof(dl));
    if (dladdr((void *)(uintptr_t)normalized, &dl) && dl.dli_saddr && dl.dli_sname) {
        const char *s = dl.dli_sname;
        if (s[0] == '_') s++;
        if (s[0]) {
            strncpy(out->symbol, s, sizeof(out->symbol) - 1);
            out->symbol_offset = normalized - (uint64_t)(uintptr_t)dl.dli_saddr;
            strncpy(out->symbol_source, "dladdr_nearest", sizeof(out->symbol_source) - 1);
            strncpy(out->confidence, "low", sizeof(out->confidence) - 1);
            out->has_symbol = 1;
            if (!out->image[0]) copy_basename(dl.dli_fname, out->image, sizeof(out->image));
            return 0;
        }
    }

    if (mh) {
        strncpy(out->symbol_source, "image", sizeof(out->symbol_source) - 1);
        return 0;
    }
    return -1;
}

// 把 site 归属到函数: 先用 FUNCTION_STARTS 定边界，仅接受恰好落在入口的 dladdr 符号。
// 这样 stripped 大镜像中的“最近导出符号 + 数 MB 偏移”不会污染函数归属。
static void attribute_addr(FuncStartsCache *fc, intptr_t slide, uint64_t site,
                           char *from_func, size_t ff_len, uint64_t *off,
                           uint64_t *start, uint64_t *vm) {
    from_func[0] = '\0'; *off = 0; *start = 0; *vm = 0;
    uint64_t frt = 0, fvm = 0, foff = 0;
    if (resolve_func(fc, site, &frt, &fvm, &foff)) {
        char sym[256] = {0}; uint64_t symoff = 0;
        if (name_at(frt, sym, sizeof(sym), &symoff) && symoff == 0) {
            strncpy(from_func, sym, ff_len - 1); from_func[ff_len - 1] = '\0';
        } else {
            snprintf(from_func, ff_len, "sub_%llx", frt);
        }
        *off = foff; *start = frt; *vm = fvm;
        return;
    }
    char sym[256] = {0}; uint64_t symoff = 0;
    if (name_at(site, sym, sizeof(sym), &symoff)) {
        strncpy(from_func, sym, ff_len - 1); from_func[ff_len - 1] = '\0';
        *off = symoff; *start = site - symoff; *vm = *start - (uint64_t)slide;
    }
}

static void attribute_call_site(FuncStartsCache *fc, intptr_t slide, AnalysisXref *r) {
    attribute_addr(fc, slide, r->call_site, r->from_func, sizeof(r->from_func),
                   &r->from_offset, &r->from_func_start, &r->from_func_vmaddr);
}

// 把 [lo, hi) 按 16KB 页块 vm_read_overwrite 快照到堆缓冲(不可读页保持 0)。
// 关键安全措施: xref 扫描不能直接解引用 __text 裸指针 —— 扫描要数秒, 期间目标镜像被并发
// dlclose/unmap 就会 SIGSEGV 崩宿主(TOCTOU)。快照后只碰副本, 源被 unmap 也无妨; 不可读页
// 填 0(capstone 反汇编 0 是无害的 udf/andeq, 不产生 BL/取址)。calloc 失败返回 NULL。
static uint8_t *snapshot_text(uint64_t lo, uint64_t hi, size_t *out_len,
                              AnalysisScanInfo *scan) {
    if (out_len) *out_len = 0;
    if (hi <= lo) return NULL;
    size_t len = (size_t)(hi - lo);
    // 内存闸门: 宿主可用内存不够(快照 + 64MB 余量)时直接拒绝, 不尝试分配。
    // 在 2~3GB 设备上, 盲目 calloc 48MB 会把被注入的宿主 App 推到 jetsam 阈值,
    // 表现为「App 闪退、系统无崩溃报告」。
    uint64_t avail = analysis_available_memory();
    if (scan) scan->available_memory = avail;
    if (avail > 0 && (uint64_t)len + ANALYSIS_SNAPSHOT_RESERVE > avail) {
        if (scan) scan->insufficient_memory = 1;
        return NULL;
    }
    uint8_t *buf = calloc(1, len);
    if (!buf) return NULL;
    const size_t PG = 16 * 1024;   // iOS 页 16KB; 某页不可读只丢这一页, 其余照读
    for (size_t off = 0; off < len; off += PG) {
        size_t want = (len - off < PG) ? (len - off) : PG;
        vm_size_t got = 0;
        kern_return_t kr = vm_read_overwrite(mach_task_self(), (vm_address_t)(lo + off),
                                             (vm_size_t)want,
                                             (vm_address_t)(buf + off), &got);
        if (kr != KERN_SUCCESS || got == 0) {
            if (scan) scan->unreadable_pages++;
        } else {
            if (scan) scan->bytes_read += got;
            if ((size_t)got < want && scan) scan->partial_pages++;
        }
    }
    if (out_len) *out_len = len;
    return buf;
}

// 计算一次有界扫描窗口。scan_size=0 使用 8MB 默认窗口；显式更大值截到 48MB 上限。
// 返回 -4 表示 offset 已越过 __text。
static int prepare_scan(uint64_t text_lo, uint64_t text_hi,
                        uint64_t scan_offset, uint64_t scan_size,
                        AnalysisScanInfo *scan) {
    if (!scan || text_hi <= text_lo) return -1;
    memset(scan, 0, sizeof(*scan));
    uint64_t total = text_hi - text_lo;
    if (scan_offset >= total) return -4;
    scan->available_memory = analysis_available_memory();
    uint64_t size = scan_size ? scan_size : ANALYSIS_DEFAULT_XREF_SCAN;
    if (size > ANALYSIS_MAX_XREF_SCAN) {
        size = ANALYSIS_MAX_XREF_SCAN;
        scan->scan_size_capped = 1;
    }
    if (size > total - scan_offset) size = total - scan_offset;
    scan->text_start = text_lo;
    scan->text_end = text_hi;
    scan->scan_offset = scan_offset;
    scan->scan_start = text_lo + scan_offset;
    scan->scan_end = scan->scan_start + size;
    scan->bytes_requested = size;
    scan->has_more = scan->scan_end < text_hi;
    scan->next_scan_offset = scan->has_more ? scan->scan_end - text_lo : 0;
    return 0;
}

int analysis_find_xrefs(const char *image_query,
                        const char *sym_name, uint64_t target_addr,
                        uint64_t scan_offset, uint64_t scan_size,
                        AnalysisXref *out, int max_results,
                        uint64_t *out_query_addr, char *out_image, size_t image_len,
                        AnalysisScanInfo *out_scan) {
    if (out_scan) memset(out_scan, 0, sizeof(*out_scan));
    if (!out || max_results <= 0) return -1;
    if ((!sym_name || !sym_name[0]) && target_addr == 0) return -1;

    // 目标定位: 符号经 dlsym → 运行时地址; 或直接用 target_addr。
    char sym_deunder[256] = {0};
    uint64_t query_addr = target_addr;
    if (sym_name && sym_name[0]) {
        const char *nm = (sym_name[0] == '_') ? sym_name + 1 : sym_name;
        strncpy(sym_deunder, nm, sizeof(sym_deunder) - 1);
        void *pp = dlsym(RTLD_DEFAULT, nm);
        if (!pp && target_addr == 0) return -3;   // 符号解析不了且没给地址
        if (pp) query_addr = (uint64_t)(uintptr_t)pp;
    }
    if (out_query_addr) *out_query_addr = query_addr;

    intptr_t slide = 0; char imgnm[256] = {0};
    const struct mach_header_64 *mh = xref_select_image(image_query, &slide, imgnm, sizeof(imgnm));
    if (!mh) return -2;
    if (out_image && image_len) { strncpy(out_image, imgnm, image_len - 1); out_image[image_len - 1] = '\0'; }

    // __text 范围(优先 __TEXT,__text; 退回 __TEXT_EXEC,__text)。
    uint64_t text_lo = 0, text_hi = 0;
    if (!xref_sect_range(mh, slide, "__TEXT", "__text", &text_lo, &text_hi) &&
        !xref_sect_range(mh, slide, "__TEXT_EXEC", "__text", &text_lo, &text_hi)) return -2;

    AnalysisScanInfo scan;
    int prep = prepare_scan(text_lo, text_hi, scan_offset, scan_size, &scan);
    if (prep != 0) return prep;

    // tier-1.5: 函数归属表(缺 LC_FUNCTION_STARTS 时 count==0, attribute_call_site 退回 dladdr/空)。
    FuncStartsCache *fc = func_starts_for(mh, slide, text_hi);

    // 目标分类需要的 stub 段范围(缺省为 0, in_range 会跳过)。
    uint64_t st_lo = 0, st_hi = 0, au_lo = 0, au_hi = 0, oc_lo = 0, oc_hi = 0;
    xref_sect_range(mh, slide, "__TEXT", "__stubs", &st_lo, &st_hi);
    xref_sect_range(mh, slide, "__TEXT", "__auth_stubs", &au_lo, &au_hi);
    xref_sect_range(mh, slide, "__TEXT", "__objc_stubs", &oc_lo, &oc_hi);

    // capstone: 主扫描 handle + 独立的 stub 解码 handle(各自 insn 状态互不干扰)。
    csh h = 0, hs = 0;
    if (cs_open(CS_ARCH_ARM64, CS_MODE_ARM, &h) != CS_ERR_OK) return -1;
    if (cs_open(CS_ARCH_ARM64, CS_MODE_ARM, &hs) != CS_ERR_OK) { cs_close(&h); return -1; }
    cs_option(h, CS_OPT_DETAIL, CS_OPT_ON);
    cs_option(hs, CS_OPT_DETAIL, CS_OPT_ON);
    cs_insn *insn = cs_malloc(h);
    cs_insn *sinsn = cs_malloc(hs);
    if (!insn || !sinsn) {
        if (insn) cs_free(insn, 1);
        if (sinsn) cs_free(sinsn, 1);
        cs_close(&h); cs_close(&hs);
        return -1;
    }

    // __text 在本进程已映射(FairPlay 段运行时已解密), 直接按运行时地址反汇编, 不额外拷贝。
    size_t snap_len = 0;
    uint8_t *snap = snapshot_text(scan.scan_start, scan.scan_end, &snap_len, &scan);
    if (!snap) {
        cs_free(insn, 1); cs_free(sinsn, 1); cs_close(&h); cs_close(&hs);
        return -5;
    }
    const uint8_t *code = snap;
    size_t remaining = snap_len;
    uint64_t cur = scan.scan_start;
    uint64_t scanned = 0;
    int found = 0;
    uint64_t reg_page[31]; uint8_t reg_valid[31];
    memset(reg_valid, 0, sizeof(reg_valid));
    uint64_t t0_ns = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW);

    while (remaining >= 4) {
        if (!cs_disasm_iter(h, &code, &remaining, &cur, insn)) {
            code += 4; remaining -= 4; cur += 4;
            scan.skipped_words++;
            memset(reg_valid, 0, sizeof(reg_valid));
            if ((scan.skipped_words & 4095U) == 0 &&
                (clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) - t0_ns) >= ANALYSIS_SCAN_TIME_BUDGET_NS) {
                scan.time_budget_reached = 1; scan.has_more = 1; scan.scan_end = cur;
                scan.next_scan_offset = (cur > text_lo) ? (cur - text_lo) : scan.scan_offset;
                break;
            }
            continue;
        }
        scanned++;
        if ((scanned & 4095ULL) == 0 &&
            (clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) - t0_ns) >= ANALYSIS_SCAN_TIME_BUDGET_NS) {
            scan.time_budget_reached = 1;
            scan.has_more = 1;
            scan.scan_end = cur;
            scan.next_scan_offset = (cur > text_lo) ? (cur - text_lo) : scan.scan_offset;
            break;
        }
        cs_arm64 *a = &insn->detail->arm64;

        if (insn->id == ARM64_INS_ADRP && a->op_count >= 2 &&
            a->operands[0].type == ARM64_OP_REG && a->operands[1].type == ARM64_OP_IMM) {
            int di = (a->operands[0].reg >= ARM64_REG_X0 && a->operands[0].reg <= ARM64_REG_X28)
                   ? (int)(a->operands[0].reg - ARM64_REG_X0)
                   : (a->operands[0].reg == ARM64_REG_FP ? 29 : (a->operands[0].reg == ARM64_REG_LR ? 30 : -1));
            if (di >= 0) { reg_page[di] = (uint64_t)a->operands[1].imm; reg_valid[di] = 1; }
            continue;
        }

        int is_tail = 0, is_addr_ref = 0;
        uint64_t tgt = 0;
        int have_tgt = 0;
        if (insn->id == ARM64_INS_BL && a->op_count >= 1 && a->operands[0].type == ARM64_OP_IMM) {
            tgt = (uint64_t)a->operands[0].imm;
            have_tgt = 1;
        } else if (insn->id == ARM64_INS_B && a->cc == ARM64_CC_INVALID &&
                   a->op_count >= 1 && a->operands[0].type == ARM64_OP_IMM) {
            tgt = (uint64_t)a->operands[0].imm;
            is_tail = 1;
            have_tgt = 1;
        } else if (insn->id == ARM64_INS_ADR && a->op_count >= 2 &&
                   a->operands[1].type == ARM64_OP_IMM) {
            tgt = (uint64_t)a->operands[1].imm;
            is_addr_ref = 1;
            have_tgt = 1;
        } else if (insn->id == ARM64_INS_ADD && a->op_count >= 3 &&
                   a->operands[1].type == ARM64_OP_REG && a->operands[2].type == ARM64_OP_IMM) {
            arm64_reg br = a->operands[1].reg;
            int bi = (br >= ARM64_REG_X0 && br <= ARM64_REG_X28)
                   ? (int)(br - ARM64_REG_X0)
                   : (br == ARM64_REG_FP ? 29 : (br == ARM64_REG_LR ? 30 : -1));
            if (bi >= 0 && reg_valid[bi]) {
                tgt = reg_page[bi] + (uint64_t)a->operands[2].imm;
                is_addr_ref = 1;
                have_tgt = 1;
            }
        }

        if (have_tgt) {
            // 分类 + 解析真实目标。
            const char *kind = is_addr_ref ? "addr_ref" : (is_tail ? "tail_call" : "call_direct");
            uint64_t resolved = tgt;
            char rname[256] = {0}; uint64_t roff = 0;

            if (in_range(tgt, st_lo, st_hi) || in_range(tgt, au_lo, au_hi)) {
                kind = is_addr_ref ? "addr_ref" : (is_tail ? "tail_import_stub" : "call_import_stub");
                uint64_t slot = 0, raw = 0;
                if (decode_stub_slot(hs, sinsn, tgt, &slot) && read_ptr(slot, &raw)) {
                    uint64_t stripped = strip_pac(raw);
                    if (name_at(raw, rname, sizeof(rname), &roff)) resolved = raw;
                    else if (name_at(stripped, rname, sizeof(rname), &roff)) resolved = stripped;
                    else resolved = stripped;
                }
            } else if (in_range(tgt, oc_lo, oc_hi)) {
                kind = is_addr_ref ? "addr_ref" : (is_tail ? "tail_objc_stub" : "call_objc_stub");
                resolved = tgt;
                name_at(tgt, rname, sizeof(rname), &roff);
            } else {
                name_at(tgt, rname, sizeof(rname), &roff);
            }

            // 命中判定: 地址相等(裸目标或解析后目标) 或 符号名相等;
            // 对于 addr_ref，按名匹配时只认精确起点 (roff == 0) 防止误报函数内部偏移。
            int addr_match = (query_addr && (resolved == query_addr || tgt == query_addr));
            int name_match = 0;
            if (sym_deunder[0] && rname[0] && (!is_addr_ref || roff == 0)) {
                if (strcmp(rname, sym_deunder) == 0) name_match = 1;
                else if (strcmp(kind, "call_objc_stub") == 0 || strcmp(kind, "tail_objc_stub") == 0) {
                    size_t L = strlen(sym_deunder);
                    if (strncmp(rname, sym_deunder, L) == 0 && rname[L] == '$') name_match = 1;
                }
            }
            if (addr_match || name_match) {
                if (found >= max_results) {
                    scan.result_limit_reached = 1;
                    scan.has_more = 1;
                    scan.scan_end = insn->address;
                    scan.next_scan_offset = (insn->address > text_lo) ? (insn->address - text_lo) : scan.scan_offset;
                    break;
                }
                AnalysisXref *r = &out[found++];
                r->call_site = insn->address;
                r->target = tgt;
                r->resolved_target = resolved;
                strncpy(r->kind, kind, sizeof(r->kind) - 1); r->kind[sizeof(r->kind) - 1] = '\0';
                strncpy(r->resolved_name, rname, sizeof(r->resolved_name) - 1);
                r->resolved_name[sizeof(r->resolved_name) - 1] = '\0';
                attribute_call_site(fc, slide, r);
                snprintf(r->insn_text, sizeof(r->insn_text), "%s %s", insn->mnemonic, insn->op_str);
            }
        }

        // 失效被写寄存器（先用后失效）
        for (uint8_t i = 0; i < a->op_count; i++) {
            if (a->operands[i].type == ARM64_OP_REG && (a->operands[i].access & CS_AC_WRITE)) {
                arm64_reg wr = a->operands[i].reg;
                int wi = (wr >= ARM64_REG_X0 && wr <= ARM64_REG_X28)
                       ? (int)(wr - ARM64_REG_X0)
                       : (wr == ARM64_REG_FP ? 29 : (wr == ARM64_REG_LR ? 30 : -1));
                if (wi >= 0) reg_valid[wi] = 0;
            }
        }
    }

    cs_free(insn, 1);
    cs_free(sinsn, 1);
    cs_close(&h);
    cs_close(&hs);
    free(snap);
    scan.scanned_insns = scanned;
    scan.elapsed_ms = (clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) - t0_ns) / 1000000ULL;
    if (out_scan) *out_scan = scan;
    return found;
}

// ============================================================
// 字符串引用 (string ref) —— tier-2A
// ============================================================

// arm64_reg → 0..30 索引(仅 X0..X30); 其余(W/SP/XZR)返回 -1 不跟踪。
static int xreg_idx(arm64_reg r) {
    if (r >= ARM64_REG_X0 && r <= ARM64_REG_X28) return (int)(r - ARM64_REG_X0);
    if (r == ARM64_REG_FP) return 29;   // X29
    if (r == ARM64_REG_LR) return 30;   // X30
    return -1;
}

// 一段范围表
typedef struct { uint64_t lo, hi; const char *label; } SecRange;

static const char *classify_sec(uint64_t addr, const SecRange *secs, int n) {
    for (int i = 0; i < n; i++) if (addr >= secs[i].lo && addr < secs[i].hi) return secs[i].label;
    return NULL;
}

// 安全读一个 C 字符串到 buf(截断)。返回复制的字节数(不含 NUL); 0=不可读/空。
static int read_cstring(uint64_t addr, char *buf, size_t buflen) {
    if (!buf || buflen == 0) return 0;
    buf[0] = '\0';
    uint8_t tmp[256];
    size_t want = (buflen - 1 < sizeof(tmp)) ? buflen - 1 : sizeof(tmp);
    vm_size_t got = 0;
    if (vm_read_overwrite(mach_task_self(), (vm_address_t)addr, (vm_size_t)want,
                          (vm_address_t)tmp, &got) != KERN_SUCCESS || got == 0) return 0;
    size_t i = 0;
    for (; i < (size_t)got && tmp[i]; i++) { buf[i] = (char)tmp[i]; }
    buf[i] = '\0';
    return (int)i;
}

// 某已加载镜像头的 slide(遍历 dyld 表按头指针匹配)。
static intptr_t slide_for_header(const struct mach_header_64 *mh) {
    uint32_t n = _dyld_image_count();
    for (uint32_t i = 0; i < n; i++)
        if ((const struct mach_header_64 *)_dyld_get_image_header(i) == mh)
            return _dyld_get_image_vmaddr_slide(i);
    return 0;
}

// 跨镜像判定 addr 是否落在「某镜像的字符串 section」。用于间接引用: 运行时 selref 已被
// 定到 SEL(常在别的镜像/共享缓存), 目标字符串不在被扫镜像内。命中回填 label/vmaddr 返回 1。
static int string_sec_global(uint64_t addr, char *out_label, size_t len, uint64_t *out_vmaddr) {
    Dl_info info;
    if (!dladdr((void *)(uintptr_t)addr, &info) || !info.dli_fbase) return 0;
    const struct mach_header_64 *mh = (const struct mach_header_64 *)info.dli_fbase;
    if (mh->magic != MH_MAGIC_64) return 0;
    intptr_t sl = slide_for_header(mh);
    static const char *SS[][2] = {
        {"__TEXT", "__cstring"}, {"__TEXT", "__objc_methname"},
        {"__TEXT", "__objc_classname"}, {"__TEXT", "__objc_methtype"},
    };
    for (int i = 0; i < 4; i++) {
        uint64_t lo, hi;
        if (xref_sect_range(mh, sl, SS[i][0], SS[i][1], &lo, &hi) && addr >= lo && addr < hi) {
            const struct section_64 *s = dh_macho_find_section(mh, SS[i][0], SS[i][1]);
            snprintf(out_label, len, "%.16s,%.16s", s->segname, s->sectname);
            if (out_vmaddr) *out_vmaddr = addr - (uint64_t)sl;
            return 1;
        }
    }
    return 0;
}

// 安全读一个 64 位 CFConstantString (__cfstring, 32B: +0x00 isa, +0x08 flags, +0x10 data, +0x18 len)。
// 支持 ASCII/UTF-8 以及 UTF-16LE (flags & 0x10) 常量 @"..." 字符串 (IDH-10)。
static int read_cfstring(uint64_t cf_addr, char *buf, size_t buflen, uint64_t *out_data_addr) {
    if (out_data_addr) *out_data_addr = 0;
    if (!buf || buflen < 2) return 0;
    buf[0] = '\0';
    uint64_t words[4] = {0, 0, 0, 0};
    vm_size_t got = 0;
    if (vm_read_overwrite(mach_task_self(), (vm_address_t)cf_addr, sizeof(words),
                          (vm_address_t)words, &got) != KERN_SUCCESS || got != sizeof(words)) {
        return 0;
    }
    uint64_t flags = words[1];
    uint64_t data_ptr = strip_pac(words[2]);
    uint64_t clen = words[3];
    if (!data_ptr || clen == 0 || clen > 1048576ULL) return 0;
    if (out_data_addr) *out_data_addr = data_ptr;

    if (flags & 0x10ULL) {
        // UTF-16LE (kCFStringFlagIsUnicode)
        uint16_t u16[96];
        size_t nchars = (clen < 96ULL) ? (size_t)clen : 96U;
        vm_size_t ugot = 0;
        if (vm_read_overwrite(mach_task_self(), (vm_address_t)data_ptr,
                              (vm_size_t)(nchars * sizeof(uint16_t)),
                              (vm_address_t)u16, &ugot) != KERN_SUCCESS || ugot < 2) {
            return 0;
        }
        size_t avail = (size_t)(ugot / 2);
        size_t out_pos = 0;
        for (size_t i = 0; i < avail && out_pos + 4 < buflen; i++) {
            uint16_t ch = u16[i];
            if (ch == 0) break;
            if (ch < 0x80) {
                buf[out_pos++] = (char)ch;
            } else if (ch < 0x800) {
                buf[out_pos++] = (char)(0xC0 | (ch >> 6));
                buf[out_pos++] = (char)(0x80 | (ch & 0x3F));
            } else {
                buf[out_pos++] = (char)(0xE0 | (ch >> 12));
                buf[out_pos++] = (char)(0x80 | ((ch >> 6) & 0x3F));
                buf[out_pos++] = (char)(0x80 | (ch & 0x3F));
            }
        }
        buf[out_pos] = '\0';
        return (int)out_pos;
    }

    size_t want = (clen < buflen - 1) ? (size_t)clen : (buflen - 1);
    vm_size_t sgot = 0;
    if (vm_read_overwrite(mach_task_self(), (vm_address_t)data_ptr, (vm_size_t)want,
                          (vm_address_t)buf, &sgot) != KERN_SUCCESS || sgot == 0) {
        return 0;
    }
    size_t actual = 0;
    for (; actual < (size_t)sgot && buf[actual] != '\0'; actual++) {}
    buf[actual] = '\0';
    return (int)actual;
}

int analysis_find_string_refs(const char *image_query,
                              const char *query_str, uint64_t query_addr,
                              uint64_t scan_offset, uint64_t scan_size,
                              AnalysisStringRef *out, int max_results,
                              char *out_image, size_t image_len,
                              AnalysisScanInfo *out_scan) {
    if (out_scan) memset(out_scan, 0, sizeof(*out_scan));
    if (!out || max_results <= 0) return -1;
    if ((!query_str || !query_str[0]) && query_addr == 0) return -1;

    intptr_t slide = 0; char imgnm[256] = {0};
    const struct mach_header_64 *mh = xref_select_image(image_query, &slide, imgnm, sizeof(imgnm));
    if (!mh) return -2;
    if (out_image && image_len) { strncpy(out_image, imgnm, image_len - 1); out_image[image_len - 1] = '\0'; }

    uint64_t text_lo = 0, text_hi = 0;
    if (!xref_sect_range(mh, slide, "__TEXT", "__text", &text_lo, &text_hi) &&
        !xref_sect_range(mh, slide, "__TEXT_EXEC", "__text", &text_lo, &text_hi)) return -2;

    AnalysisScanInfo scan;
    int prep = prepare_scan(text_lo, text_hi, scan_offset, scan_size, &scan);
    if (prep != 0) return prep;

    // 字符串 section 可位于任意可读段；label 保留实际段名，避免伪报为 __TEXT。
    SecRange strsec[4]; int nstr = 0;
    static const char *SS[][2] = {
        {"__TEXT", "__cstring"}, {"__TEXT", "__objc_methname"},
        {"__TEXT", "__objc_classname"}, {"__TEXT", "__objc_methtype"},
    };
    char stringLabels[4][40] = {{0}};
    for (int i = 0; i < 4; i++) {
        uint64_t lo, hi;
        if (xref_sect_range(mh, slide, SS[i][0], SS[i][1], &lo, &hi)) {
            const struct section_64 *s = dh_macho_find_section(mh, SS[i][0], SS[i][1]);
            snprintf(stringLabels[nstr], sizeof(stringLabels[nstr]), "%.16s,%.16s", s->segname, s->sectname);
            strsec[nstr].lo = lo; strsec[nstr].hi = hi; strsec[nstr].label = stringLabels[nstr];
            nstr++;
        }
    }

    // ObjC @"..." 常量字符串节 (__cfstring): Clang 生成 ADRP+ADD 指向 32B CFConstantString (IDH-10)
    SecRange cfsec[4]; int ncf = 0;
    static const char *CFS[][2] = {
        {"__DATA", "__cfstring"}, {"__DATA_CONST", "__cfstring"},
        {"__AUTH_CONST", "__cfstring"}, {"__AUTH", "__cfstring"},
    };
    char cfLabels[4][40] = {{0}};
    for (int i = 0; i < 4 && ncf < 4; i++) {
        uint64_t lo, hi;
        if (xref_sect_range(mh, slide, CFS[i][0], CFS[i][1], &lo, &hi)) {
            const struct section_64 *s = dh_macho_find_section(mh, CFS[i][0], CFS[i][1]);
            snprintf(cfLabels[ncf], sizeof(cfLabels[ncf]), "%.16s,%.16s", s->segname, s->sectname);
            cfsec[ncf].lo = lo; cfsec[ncf].hi = hi; cfsec[ncf].label = cfLabels[ncf];
            ncf++;
        }
    }
    if (nstr == 0 && ncf == 0) { if (out_scan) *out_scan = scan; return 0; }

    // 指针 section(slot 存指向字符串的指针) — 间接引用 ADRP+LDR 用, 白名单防误报
    SecRange ptrsec[16]; int nptr = 0;
    static const char *PS[][2] = {
        {"__DATA", "__objc_selrefs"}, {"__DATA_CONST", "__objc_selrefs"},
        {"__DATA", "__objc_classrefs"}, {"__DATA_CONST", "__objc_classrefs"},
        {"__DATA", "__objc_superrefs"}, {"__DATA_CONST", "__objc_superrefs"},
        {"__DATA", "__got"}, {"__DATA_CONST", "__got"}, {"__DATA_CONST", "__auth_got"},
        {"__AUTH_CONST", "__auth_got"}, {"__DATA", "__la_symbol_ptr"},
    };
    for (int i = 0; i < (int)(sizeof(PS)/sizeof(PS[0])) && nptr < 16; i++) {
        uint64_t lo, hi;
        if (xref_sect_range(mh, slide, PS[i][0], PS[i][1], &lo, &hi)) {
            ptrsec[nptr].lo = lo; ptrsec[nptr].hi = hi; ptrsec[nptr].label = "ptr"; nptr++;
        }
    }

    FuncStartsCache *fc = func_starts_for(mh, slide, text_hi);

    csh h = 0;
    if (cs_open(CS_ARCH_ARM64, CS_MODE_ARM, &h) != CS_ERR_OK) return -1;
    cs_option(h, CS_OPT_DETAIL, CS_OPT_ON);
    cs_insn *insn = cs_malloc(h);
    if (!insn) { cs_close(&h); return -1; }

    uint64_t warm_lo = scan.scan_start > text_lo + 4096 ? scan.scan_start - 4096 : text_lo;
    scan.warmup_bytes = (uint32_t)(scan.scan_start - warm_lo);
    scan.bytes_requested += scan.warmup_bytes;
    size_t snap_len = 0;
    uint8_t *snap = snapshot_text(warm_lo, scan.scan_end, &snap_len, &scan);
    if (!snap) { cs_free(insn, 1); cs_close(&h); return -5; }
    const uint8_t *code = snap;
    size_t remaining = snap_len;
    uint64_t cur = warm_lo;
    uint64_t scanned = 0;
    int found = 0;

    // 每寄存器缓存最近 ADRP 页; 被写即失效(局部窗口回溯的等价实现)。
    uint64_t reg_page[31]; uint8_t reg_valid[31];
    memset(reg_valid, 0, sizeof(reg_valid));
    uint64_t t0_ns = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW);

    while (remaining >= 4) {
        if (!cs_disasm_iter(h, &code, &remaining, &cur, insn)) {
            code += 4; remaining -= 4; cur += 4;
            scan.skipped_words++;
            memset(reg_valid, 0, sizeof(reg_valid));
            if ((scan.skipped_words & 4095U) == 0 && cur >= scan.scan_start &&
                (clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) - t0_ns) >= ANALYSIS_SCAN_TIME_BUDGET_NS) {
                scan.time_budget_reached = 1; scan.has_more = 1; scan.scan_end = cur;
                scan.next_scan_offset = (cur > text_lo) ? (cur - text_lo) : scan.scan_offset;
                break;
            }
            continue;
        }
        scanned++;
        if ((scanned & 4095ULL) == 0 && cur >= scan.scan_start &&
            (clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) - t0_ns) >= ANALYSIS_SCAN_TIME_BUDGET_NS) {
            scan.time_budget_reached = 1;
            scan.has_more = 1;
            scan.scan_end = cur;
            scan.next_scan_offset = (cur > text_lo) ? (cur - text_lo) : scan.scan_offset;
            break;
        }
        cs_arm64 *a = &insn->detail->arm64;

        if (insn->id == ARM64_INS_ADRP && a->op_count >= 2 &&
            a->operands[0].type == ARM64_OP_REG && a->operands[1].type == ARM64_OP_IMM) {
            int di = xreg_idx(a->operands[0].reg);
            if (di >= 0) { reg_page[di] = (uint64_t)a->operands[1].imm; reg_valid[di] = 1; }
            continue;   // ADRP 只设缓存, 不作为使用点
        }

        // 恢复候选数据地址: ADD/ADR 直接 (__cstring 或 __cfstring) / LDR 间接
        int hit = 0, indirect = 0, is_cfstring = 0;
        uint64_t str_addr = 0, cf_addr = 0;
        if (insn->id == ARM64_INS_ADD && a->op_count >= 3 &&
            a->operands[1].type == ARM64_OP_REG && a->operands[2].type == ARM64_OP_IMM) {
            int bi = xreg_idx(a->operands[1].reg);
            if (bi >= 0 && reg_valid[bi]) {
                uint64_t cand = reg_page[bi] + (uint64_t)a->operands[2].imm;
                if (classify_sec(cand, strsec, nstr)) { str_addr = cand; hit = 1; indirect = 0; }
                else if (classify_sec(cand, cfsec, ncf)) { cf_addr = cand; hit = 1; indirect = 0; is_cfstring = 1; }
            }
        } else if (insn->id == ARM64_INS_ADR && a->op_count >= 2 &&
                   a->operands[1].type == ARM64_OP_IMM) {
            uint64_t cand = (uint64_t)a->operands[1].imm;
            if (classify_sec(cand, strsec, nstr)) { str_addr = cand; hit = 1; indirect = 0; }
            else if (classify_sec(cand, cfsec, ncf)) { cf_addr = cand; hit = 1; indirect = 0; is_cfstring = 1; }
        } else if (insn->id == ARM64_INS_LDR && a->op_count >= 2 &&
                   a->operands[1].type == ARM64_OP_MEM &&
                   a->operands[1].mem.index == ARM64_REG_INVALID) {
            int bi = xreg_idx(a->operands[1].mem.base);
            if (bi >= 0 && reg_valid[bi]) {
                uint64_t slot = reg_page[bi] + (uint64_t)a->operands[1].mem.disp;
                if (classify_sec(slot, ptrsec, nptr)) {
                    uint64_t raw = 0;
                    if (read_ptr(slot, &raw)) { str_addr = strip_pac(raw); hit = 1; indirect = 1; }
                }
            }
        }

        if (hit) {
            char sbuf[192];
            int slen = 0;
            if (is_cfstring) {
                slen = read_cfstring(cf_addr, sbuf, sizeof(sbuf), &str_addr);
            } else {
                slen = read_cstring(str_addr, sbuf, sizeof(sbuf));
            }
            int match = 0;
            if (slen > 0) {
                if (query_addr) match = (str_addr == query_addr || (is_cfstring && cf_addr == query_addr));
                else if (query_str && query_str[0]) match = (strstr(sbuf, query_str) != NULL);
            }
            if (match && insn->address >= scan.scan_start) {
                if (found >= max_results) {
                    scan.result_limit_reached = 1;
                    scan.has_more = 1;
                    scan.scan_end = insn->address;
                    scan.next_scan_offset = (insn->address > text_lo) ? (insn->address - text_lo) : scan.scan_offset;
                    break;
                }
                AnalysisStringRef *r = &out[found++];
                r->ref_site = insn->address;
                r->string_addr = is_cfstring ? (str_addr ? str_addr : cf_addr) : str_addr;
                r->indirect = indirect;
                strncpy(r->string, sbuf, sizeof(r->string) - 1); r->string[sizeof(r->string) - 1] = '\0';
                const char *lbl = NULL; char glbl[32];
                if (is_cfstring) {
                    lbl = classify_sec(cf_addr, cfsec, ncf);
                    r->string_vmaddr = r->string_addr - (uint64_t)slide;
                } else if (!indirect) {
                    lbl = classify_sec(str_addr, strsec, nstr);
                    r->string_vmaddr = str_addr - (uint64_t)slide;
                } else if (string_sec_global(str_addr, glbl, sizeof(glbl), &r->string_vmaddr)) {
                    lbl = glbl;
                } else {
                    lbl = "(external)";
                    r->string_vmaddr = 0;
                }
                strncpy(r->section, lbl ?: "?", sizeof(r->section) - 1); r->section[sizeof(r->section) - 1] = '\0';
                snprintf(r->insn_text, sizeof(r->insn_text), "%s %s", insn->mnemonic, insn->op_str);
                attribute_addr(fc, slide, insn->address, r->from_func, sizeof(r->from_func),
                               &r->from_offset, &r->from_func_start, &r->from_func_vmaddr);
            }
        }

        // 失效被写寄存器(先用后失效, 支持 add xN,xN,#off 自更新场景)。
        for (uint8_t i = 0; i < a->op_count; i++) {
            if (a->operands[i].type == ARM64_OP_REG && (a->operands[i].access & CS_AC_WRITE)) {
                int wi = xreg_idx(a->operands[i].reg);
                if (wi >= 0) reg_valid[wi] = 0;
            }
        }
    }

    cs_free(insn, 1);
    cs_close(&h);
    free(snap);
    scan.scanned_insns = scanned;
    scan.elapsed_ms = (clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) - t0_ns) / 1000000ULL;
    if (out_scan) *out_scan = scan;
    return found;
}

// ============================================================
// selector 引用 (selector ref) —— tier-2B
// ============================================================

// objc_msgSend 家族(x1 放 selector 的那几个变体) → 规范静态名; 非家族返回 NULL。
static const char *msgsend_canon(const char *nm) {
    if (!nm) return NULL;
    if (strcmp(nm, "objc_msgSend") == 0)       return "objc_msgSend";
    if (strcmp(nm, "objc_msgSendSuper") == 0)  return "objc_msgSendSuper";
    if (strcmp(nm, "objc_msgSendSuper2") == 0) return "objc_msgSendSuper2";
    return NULL;
}

// selector 匹配: 0=精确 1=包含 2=前缀。
static int sel_match(const char *sel, const char *q, int mode) {
    if (!sel[0] || !q || !q[0]) return 0;
    if (mode == 1) return strstr(sel, q) != NULL;
    if (mode == 2) return strncmp(sel, q, strlen(q)) == 0;
    return strcmp(sel, q) == 0;
}

// bl 直接目标 → 符号名(去下划线)。经 import stub 则解运行时 GOT。命中返回 1。
static int resolve_bl_name(csh hstub, cs_insn *sinsn, uint64_t target,
                           uint64_t st_lo, uint64_t st_hi, uint64_t au_lo, uint64_t au_hi,
                           char *buf, size_t len) {
    buf[0] = '\0'; uint64_t off = 0;
    if (in_range(target, st_lo, st_hi) || in_range(target, au_lo, au_hi)) {
        uint64_t slot = 0, raw = 0;
        if (decode_stub_slot(hstub, sinsn, target, &slot) && read_ptr(slot, &raw)) {
            uint64_t p = strip_pac(raw);
            if (name_at(p, buf, len, &off)) return 1;
            if (name_at(raw, buf, len, &off)) return 1;
        }
        return 0;
    }
    return name_at(target, buf, len, &off);
}

// 解析 __objc_stubs 里某 stub 对应的 selector。优先 dladdr 名 "objc_msgSend$sel";
// 拿不到则反汇编 stub 找 selref 加载读串。命中回填 out_sel 返回 1。
static int objc_stub_selector(csh hstub, cs_insn *sinsn, uint64_t stub_addr,
                              uint64_t sr_lo, uint64_t sr_hi,
                              char *out_sel, size_t len, uint64_t *out_slot) {
    out_sel[0] = '\0'; if (out_slot) *out_slot = 0;
    char nm[320]; uint64_t off = 0;
    if (name_at(stub_addr, nm, sizeof(nm), &off)) {
        const char *d = strchr(nm, '$');
        if (d && d[1]) { strncpy(out_sel, d + 1, len - 1); out_sel[len - 1] = '\0'; return 1; }
    }
    // fallback: 反汇编 stub 找 ADRP+LDR selref
    uint8_t buf[48]; vm_size_t got = 0;
    if (vm_read_overwrite(mach_task_self(), (vm_address_t)stub_addr, sizeof(buf),
                          (vm_address_t)buf, &got) != KERN_SUCCESS || got < 8) return 0;
    const uint8_t *p = buf; size_t rem = (size_t)got; uint64_t cur = stub_addr;
    int adrp_reg = -1; uint64_t page = 0; int steps = 0;
    while (steps < 6 && cs_disasm_iter(hstub, &p, &rem, &cur, sinsn)) {
        steps++;
        cs_arm64 *a = &sinsn->detail->arm64;
        if (sinsn->id == ARM64_INS_ADRP && a->op_count >= 2 &&
            a->operands[0].type == ARM64_OP_REG && a->operands[1].type == ARM64_OP_IMM) {
            adrp_reg = xreg_idx(a->operands[0].reg); page = (uint64_t)a->operands[1].imm;
        } else if (sinsn->id == ARM64_INS_LDR && adrp_reg >= 0 && a->op_count >= 2 &&
                   a->operands[1].type == ARM64_OP_MEM &&
                   xreg_idx(a->operands[1].mem.base) == adrp_reg) {
            uint64_t slot = page + (uint64_t)a->operands[1].mem.disp;
            if (in_range(slot, sr_lo, sr_hi)) {
                uint64_t raw = 0;
                if (read_ptr(slot, &raw) && read_cstring(strip_pac(raw), out_sel, len) > 0) {
                    if (out_slot) *out_slot = slot;
                    return 1;
                }
            }
        }
    }
    return 0;
}

// x1 里 selector 的来源状态
typedef struct { int valid; uint64_t slot, load_site, sel_addr; char sel[256]; } SelReg;

int analysis_find_selector_refs(const char *image_query,
                                const char *selector_q, int match_mode,
                                uint64_t scan_offset, uint64_t scan_size,
                                AnalysisSelectorRef *out, int max_results,
                                char *out_image, size_t image_len,
                                AnalysisScanInfo *out_scan) {
    if (out_scan) memset(out_scan, 0, sizeof(*out_scan));
    if (!out || max_results <= 0) return -1;
    if (!selector_q || !selector_q[0]) return -1;

    intptr_t slide = 0; char imgnm[256] = {0};
    const struct mach_header_64 *mh = xref_select_image(image_query, &slide, imgnm, sizeof(imgnm));
    if (!mh) return -2;
    if (out_image && image_len) { strncpy(out_image, imgnm, image_len - 1); out_image[image_len - 1] = '\0'; }

    uint64_t text_lo = 0, text_hi = 0;
    if (!xref_sect_range(mh, slide, "__TEXT", "__text", &text_lo, &text_hi) &&
        !xref_sect_range(mh, slide, "__TEXT_EXEC", "__text", &text_lo, &text_hi)) return -2;

    AnalysisScanInfo scan;
    int prep = prepare_scan(text_lo, text_hi, scan_offset, scan_size, &scan);
    if (prep != 0) return prep;

    uint64_t st_lo=0, st_hi=0, au_lo=0, au_hi=0, oc_lo=0, oc_hi=0;
    uint64_t sr_lo=0, sr_hi=0, got_lo=0, got_hi=0, agot_lo=0, agot_hi=0;
    xref_sect_range(mh, slide, "__TEXT", "__stubs", &st_lo, &st_hi);
    xref_sect_range(mh, slide, "__TEXT", "__auth_stubs", &au_lo, &au_hi);
    xref_sect_range(mh, slide, "__TEXT", "__objc_stubs", &oc_lo, &oc_hi);
    xref_sect_range(mh, slide, "__DATA", "__objc_selrefs", &sr_lo, &sr_hi);
    if (!sr_lo) xref_sect_range(mh, slide, "__DATA_CONST", "__objc_selrefs", &sr_lo, &sr_hi);
    xref_sect_range(mh, slide, "__DATA", "__got", &got_lo, &got_hi);
    if (!got_lo) xref_sect_range(mh, slide, "__DATA_CONST", "__got", &got_lo, &got_hi);
    xref_sect_range(mh, slide, "__DATA_CONST", "__auth_got", &agot_lo, &agot_hi);

    FuncStartsCache *fc = func_starts_for(mh, slide, text_hi);

    csh h = 0, hs = 0;
    if (cs_open(CS_ARCH_ARM64, CS_MODE_ARM, &h) != CS_ERR_OK) return -1;
    if (cs_open(CS_ARCH_ARM64, CS_MODE_ARM, &hs) != CS_ERR_OK) { cs_close(&h); return -1; }
    cs_option(h, CS_OPT_DETAIL, CS_OPT_ON);
    cs_option(hs, CS_OPT_DETAIL, CS_OPT_ON);
    cs_insn *insn = cs_malloc(h), *sinsn = cs_malloc(hs);
    if (!insn || !sinsn) {
        if (insn) cs_free(insn, 1); if (sinsn) cs_free(sinsn, 1);
        cs_close(&h); cs_close(&hs); return -1;
    }

    uint64_t warm_lo = scan.scan_start > text_lo + 4096 ? scan.scan_start - 4096 : text_lo;
    scan.warmup_bytes = (uint32_t)(scan.scan_start - warm_lo);
    scan.bytes_requested += scan.warmup_bytes;
    size_t snap_len = 0;
    uint8_t *snap = snapshot_text(warm_lo, scan.scan_end, &snap_len, &scan);
    if (!snap) {
        cs_free(insn, 1); cs_free(sinsn, 1); cs_close(&h); cs_close(&hs);
        return -5;
    }
    const uint8_t *code = snap;
    size_t remaining = snap_len;
    uint64_t cur = warm_lo;
    uint64_t scanned = 0;
    int found = 0;

    uint64_t reg_page[31]; uint8_t reg_valid[31];       // ADRP 页缓存
    SelReg   sel_state[31];                             // 各寄存器是否持 selector(来自 selref)
    uint8_t  msg_state[31]; const char *msg_name[31];   // 各寄存器是否持 objc_msgSend(来自 GOT)
    memset(reg_valid, 0, sizeof(reg_valid));
    memset(sel_state, 0, sizeof(sel_state));
    memset(msg_state, 0, sizeof(msg_state));
    uint64_t t0_ns = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW);

    while (remaining >= 4) {
        if (!cs_disasm_iter(h, &code, &remaining, &cur, insn)) {
            code += 4; remaining -= 4; cur += 4;
            scan.skipped_words++;
            memset(reg_valid, 0, sizeof(reg_valid));
            memset(sel_state, 0, sizeof(sel_state));
            memset(msg_state, 0, sizeof(msg_state));
            if ((scan.skipped_words & 4095U) == 0 && cur >= scan.scan_start &&
                (clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) - t0_ns) >= ANALYSIS_SCAN_TIME_BUDGET_NS) {
                scan.time_budget_reached = 1; scan.has_more = 1; scan.scan_end = cur;
                scan.next_scan_offset = (cur > text_lo) ? (cur - text_lo) : scan.scan_offset;
                break;
            }
            continue;
        }
        scanned++;
        if ((scanned & 4095ULL) == 0 && cur >= scan.scan_start &&
            (clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) - t0_ns) >= ANALYSIS_SCAN_TIME_BUDGET_NS) {
            scan.time_budget_reached = 1;
            scan.has_more = 1;
            scan.scan_end = cur;
            scan.next_scan_offset = (cur > text_lo) ? (cur - text_lo) : scan.scan_offset;
            break;
        }
        cs_arm64 *a = &insn->detail->arm64;

        // ADRP: 设页缓存, 清该寄存器的 selector/msgSend 状态
        if (insn->id == ARM64_INS_ADRP && a->op_count >= 2 &&
            a->operands[0].type == ARM64_OP_REG && a->operands[1].type == ARM64_OP_IMM) {
            int di = xreg_idx(a->operands[0].reg);
            if (di >= 0) { reg_page[di] = (uint64_t)a->operands[1].imm; reg_valid[di] = 1;
                           sel_state[di].valid = 0; msg_state[di] = 0; }
            continue;
        }

        // === 阶段1: 用「当前(旧)状态」识别 objc 调用点并记录 ===
        int x1 = 1;   // ARM64_REG_X1 → 索引 1
        int recorded = 0;
        int is_uncond_b = (insn->id == ARM64_INS_B && a->cc == ARM64_CC_INVALID);
        int is_ind_call = (insn->id == ARM64_INS_BLR || insn->id == ARM64_INS_BR ||
                           insn->id == ARM64_INS_BLRAA || insn->id == ARM64_INS_BLRAAZ ||
                           insn->id == ARM64_INS_BLRAB || insn->id == ARM64_INS_BLRABZ ||
                           insn->id == ARM64_INS_BRAA || insn->id == ARM64_INS_BRAAZ ||
                           insn->id == ARM64_INS_BRAB || insn->id == ARM64_INS_BRABZ);
        // 路径 B: bl 或尾调用 b 到 __objc_stubs
        if ((insn->id == ARM64_INS_BL || is_uncond_b) &&
            a->op_count >= 1 && a->operands[0].type == ARM64_OP_IMM &&
            in_range((uint64_t)a->operands[0].imm, oc_lo, oc_hi)) {
            uint64_t stubt = (uint64_t)a->operands[0].imm;
            char sel[256]; uint64_t sslot = 0;
            if (objc_stub_selector(hs, sinsn, stubt, sr_lo, sr_hi, sel, sizeof(sel), &sslot) &&
                sel_match(sel, selector_q, match_mode) && insn->address >= scan.scan_start) {
                if (found >= max_results) {
                    scan.result_limit_reached = 1;
                    scan.has_more = 1;
                    scan.scan_end = insn->address;
                    scan.next_scan_offset = (insn->address > text_lo) ? (insn->address - text_lo) : scan.scan_offset;
                    break;
                }
                AnalysisSelectorRef *r = &out[found++];
                memset(r, 0, sizeof(*r));
                r->call_site = insn->address;
                r->selector_slot = sslot;
                strncpy(r->selector, sel, sizeof(r->selector) - 1);
                char nm[320]; uint64_t off;
                if (name_at(stubt, nm, sizeof(nm), &off)) snprintf(r->target, sizeof(r->target), "%s", nm);
                else snprintf(r->target, sizeof(r->target), "objc_stub@0x%llx", stubt);
                strncpy(r->target_kind, "objc_stub", sizeof(r->target_kind) - 1);
                strncpy(r->selector_source, "__objc_stubs", sizeof(r->selector_source) - 1);
                attribute_addr(fc, slide, insn->address, r->from_func, sizeof(r->from_func),
                               &r->from_offset, &r->from_func_start, &r->from_func_vmaddr);
                snprintf(r->insn_text, sizeof(r->insn_text), "%s %s", insn->mnemonic, insn->op_str);
                recorded = 1;
            }
        }
        // 路径 A: (bl/b/blr/br/blraa*/braa*) 到 objc_msgSend, x1 持 selector
        else if (sel_state[x1].valid) {
            const char *variant = NULL;
            if ((insn->id == ARM64_INS_BL || is_uncond_b) &&
                a->op_count >= 1 && a->operands[0].type == ARM64_OP_IMM) {
                char nm[256];
                if (resolve_bl_name(hs, sinsn, (uint64_t)a->operands[0].imm,
                                    st_lo, st_hi, au_lo, au_hi, nm, sizeof(nm)))
                    variant = msgsend_canon(nm);
            } else if (is_ind_call && a->op_count >= 1 && a->operands[0].type == ARM64_OP_REG) {
                int ri = xreg_idx(a->operands[0].reg);
                if (ri >= 0 && msg_state[ri]) variant = msg_name[ri];
            }
            if (variant && sel_match(sel_state[x1].sel, selector_q, match_mode) &&
                insn->address >= scan.scan_start) {
                if (found >= max_results) {
                    scan.result_limit_reached = 1;
                    scan.has_more = 1;
                    scan.scan_end = insn->address;
                    scan.next_scan_offset = (insn->address > text_lo) ? (insn->address - text_lo) : scan.scan_offset;
                    break;
                }
                AnalysisSelectorRef *r = &out[found++];
                memset(r, 0, sizeof(*r));
                r->call_site = insn->address;
                r->selector_load_site = sel_state[x1].load_site;
                r->selector_slot = sel_state[x1].slot;
                strncpy(r->selector, sel_state[x1].sel, sizeof(r->selector) - 1);
                snprintf(r->target, sizeof(r->target), "_%s", variant);
                strncpy(r->target_kind, "objc_msgsend", sizeof(r->target_kind) - 1);
                strncpy(r->selector_source, "__objc_selrefs", sizeof(r->selector_source) - 1);
                attribute_addr(fc, slide, insn->address, r->from_func, sizeof(r->from_func),
                               &r->from_offset, &r->from_func_start, &r->from_func_vmaddr);
                snprintf(r->insn_text, sizeof(r->insn_text), "%s %s", insn->mnemonic, insn->op_str);
                recorded = 1;
            }
        }
        (void)recorded;

        // === 阶段1.5: LDR 新状态「预计算」—— 必须在写失效之前读 reg_valid/reg_page,
        //   否则 ldr xN,[xN,#off] 这种 base==dest 会被阶段2 先清掉 base 的 ADRP 页。===
        int new_di = -1, new_is_sel = 0; SelReg ns; const char *new_msg = NULL;
        memset(&ns, 0, sizeof(ns));
        if (insn->id == ARM64_INS_LDR && a->op_count >= 2 &&
            a->operands[0].type == ARM64_OP_REG &&
            a->operands[1].type == ARM64_OP_MEM &&
            a->operands[1].mem.index == ARM64_REG_INVALID) {
            int bi = xreg_idx(a->operands[1].mem.base);
            int di = xreg_idx(a->operands[0].reg);
            if (bi >= 0 && reg_valid[bi] && di >= 0) {
                uint64_t slot = reg_page[bi] + (uint64_t)a->operands[1].mem.disp;
                if (in_range(slot, sr_lo, sr_hi)) {
                    uint64_t raw = 0; char sbuf[256];
                    if (read_ptr(slot, &raw) && read_cstring(strip_pac(raw), sbuf, sizeof(sbuf)) > 0) {
                        new_di = di; new_is_sel = 1;
                        ns.valid = 1; ns.slot = slot; ns.load_site = insn->address; ns.sel_addr = strip_pac(raw);
                        strncpy(ns.sel, sbuf, sizeof(ns.sel) - 1);
                    }
                } else if (in_range(slot, got_lo, got_hi) || in_range(slot, agot_lo, agot_hi)) {
                    uint64_t raw = 0; char nm[256]; uint64_t off; const char *canon = NULL;
                    if (read_ptr(slot, &raw) && name_at(strip_pac(raw), nm, sizeof(nm), &off) &&
                        (canon = msgsend_canon(nm)) != NULL) { new_di = di; new_msg = canon; }
                }
            }
        }

        // === 阶段2: 写失效(先用后失效); 调用后清 caller-saved x0..x18 ===
        for (uint8_t i = 0; i < a->op_count; i++) {
            if (a->operands[i].type == ARM64_OP_REG && (a->operands[i].access & CS_AC_WRITE)) {
                int wi = xreg_idx(a->operands[i].reg);
                if (wi >= 0) { reg_valid[wi] = 0; sel_state[wi].valid = 0; msg_state[wi] = 0; }
            }
        }
        if (insn->id == ARM64_INS_BL || insn->id == ARM64_INS_BLR ||
            insn->id == ARM64_INS_BLRAA || insn->id == ARM64_INS_BLRAAZ ||
            insn->id == ARM64_INS_BLRAB || insn->id == ARM64_INS_BLRABZ) {
            for (int i = 0; i <= 18; i++) { sel_state[i].valid = 0; msg_state[i] = 0; }
        }

        // === 阶段3: 应用阶段1.5 预算出的新状态(覆盖阶段2 对该 dest 的失效) ===
        if (new_di >= 0) {
            if (new_is_sel) { sel_state[new_di] = ns; }
            else if (new_msg) { msg_state[new_di] = 1; msg_name[new_di] = new_msg; }
        }
    }

    cs_free(insn, 1); cs_free(sinsn, 1);
    cs_close(&h); cs_close(&hs);
    free(snap);
    scan.scanned_insns = scanned;
    scan.elapsed_ms = (clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) - t0_ns) / 1000000ULL;
    if (out_scan) *out_scan = scan;
    return found;
}

// ============================================================
// 内部函数调用图 (internal call xref) —— tier-3A
// ============================================================

int analysis_find_function_refs(const char *image_query,
                                uint64_t target_addr, int direction,
                                uint64_t scan_offset, uint64_t scan_size,
                                AnalysisFuncRef *out, int max_results,
                                char *out_image, size_t image_len,
                                uint64_t *out_query_start,
                                AnalysisScanInfo *out_scan) {
    if (out_scan) memset(out_scan, 0, sizeof(*out_scan));
    if (out_query_start) *out_query_start = 0;
    if (!out || max_results <= 0 || target_addr == 0) return -1;
    int want_callers = (direction == 0 || direction == 2);
    int want_callees = (direction == 1 || direction == 2);

    intptr_t slide = 0; char imgnm[256] = {0};
    const struct mach_header_64 *mh = xref_select_image(image_query, &slide, imgnm, sizeof(imgnm));
    if (!mh) return -2;
    if (out_image && image_len) { strncpy(out_image, imgnm, image_len - 1); out_image[image_len - 1] = '\0'; }

    uint64_t text_lo = 0, text_hi = 0;
    if (!xref_sect_range(mh, slide, "__TEXT", "__text", &text_lo, &text_hi) &&
        !xref_sect_range(mh, slide, "__TEXT_EXEC", "__text", &text_lo, &text_hi)) return -2;

    AnalysisScanInfo scan;
    int prep = prepare_scan(text_lo, text_hi, scan_offset, scan_size, &scan);
    if (prep != 0) return prep;

    FuncStartsCache *fc = func_starts_for(mh, slide, text_hi);

    // 查询函数: 把 target_addr 归属到某函数入口。qstart 是过滤基准。
    char qname[256]; uint64_t qoff = 0, qstart = 0, qvm = 0;
    attribute_addr(fc, slide, target_addr, qname, sizeof(qname), &qoff, &qstart, &qvm);
    if (qstart == 0) return -3;   // 归属不到函数
    if (out_query_start) *out_query_start = qstart;

    csh h = 0;
    if (cs_open(CS_ARCH_ARM64, CS_MODE_ARM, &h) != CS_ERR_OK) return -1;
    cs_option(h, CS_OPT_DETAIL, CS_OPT_ON);
    cs_insn *insn = cs_malloc(h);
    if (!insn) { cs_close(&h); return -1; }

    size_t snap_len = 0;
    uint8_t *snap = snapshot_text(scan.scan_start, scan.scan_end, &snap_len, &scan);
    if (!snap) { cs_free(insn, 1); cs_close(&h); return -5; }
    const uint8_t *code = snap;
    size_t remaining = snap_len;
    uint64_t cur = scan.scan_start;
    uint64_t scanned = 0;
    int found = 0;
    uint64_t reg_page[31]; uint8_t reg_valid[31];
    memset(reg_valid, 0, sizeof(reg_valid));
    uint64_t t0_ns = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW);

    while (remaining >= 4) {
        if (!cs_disasm_iter(h, &code, &remaining, &cur, insn)) {
            code += 4; remaining -= 4; cur += 4;
            scan.skipped_words++;
            memset(reg_valid, 0, sizeof(reg_valid));
            if ((scan.skipped_words & 4095U) == 0 &&
                (clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) - t0_ns) >= ANALYSIS_SCAN_TIME_BUDGET_NS) {
                scan.time_budget_reached = 1; scan.has_more = 1; scan.scan_end = cur;
                scan.next_scan_offset = (cur > text_lo) ? (cur - text_lo) : scan.scan_offset;
                break;
            }
            continue;
        }
        scanned++;
        if ((scanned & 4095ULL) == 0 &&
            (clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) - t0_ns) >= ANALYSIS_SCAN_TIME_BUDGET_NS) {
            scan.time_budget_reached = 1;
            scan.has_more = 1;
            scan.scan_end = cur;
            scan.next_scan_offset = (cur > text_lo) ? (cur - text_lo) : scan.scan_offset;
            break;
        }
        cs_arm64 *a = &insn->detail->arm64;

        if (insn->id == ARM64_INS_ADRP && a->op_count >= 2 &&
            a->operands[0].type == ARM64_OP_REG && a->operands[1].type == ARM64_OP_IMM) {
            int di = xreg_idx(a->operands[0].reg);
            if (di >= 0) { reg_page[di] = (uint64_t)a->operands[1].imm; reg_valid[di] = 1; }
            continue;
        }

        uint64_t tgt = 0;
        int have_tgt = 0, is_tail = 0, is_addr = 0;
        if (insn->id == ARM64_INS_BL && a->op_count >= 1 && a->operands[0].type == ARM64_OP_IMM) {
            tgt = (uint64_t)a->operands[0].imm;
            have_tgt = 1;
        } else if (insn->id == ARM64_INS_B && a->cc == ARM64_CC_INVALID &&
                   a->op_count >= 1 && a->operands[0].type == ARM64_OP_IMM) {
            tgt = (uint64_t)a->operands[0].imm;
            is_tail = 1;
            have_tgt = 1;
        } else if (insn->id == ARM64_INS_ADR && a->op_count >= 2 && a->operands[1].type == ARM64_OP_IMM) {
            tgt = (uint64_t)a->operands[1].imm;
            is_addr = 1;
            have_tgt = 1;
        } else if (insn->id == ARM64_INS_ADD && a->op_count >= 3 &&
                   a->operands[1].type == ARM64_OP_REG && a->operands[2].type == ARM64_OP_IMM) {
            int bi = xreg_idx(a->operands[1].reg);
            if (bi >= 0 && reg_valid[bi]) {
                tgt = reg_page[bi] + (uint64_t)a->operands[2].imm;
                is_addr = 1;
                have_tgt = 1;
            }
        }

        if (have_tgt && in_range(tgt, text_lo, text_hi)) {
            char ff[256]; uint64_t foff = 0, fstart = 0, fvm = 0;
            char tf[256]; uint64_t toff = 0, tstart = 0, tvm = 0;
            attribute_addr(fc, slide, insn->address, ff, sizeof(ff), &foff, &fstart, &fvm);
            attribute_addr(fc, slide, tgt,           tf, sizeof(tf), &toff, &tstart, &tvm);

            // 尾调用 b / 取址 adr+add 只认跨函数跳向目标函数入口 (或自尾递归到 fstart), 过滤函数内局部跳转
            int valid_edge = 1;
            if (is_tail && tstart == fstart && tgt != fstart) valid_edge = 0;
            if ((is_tail || is_addr) && tgt != tstart) valid_edge = 0;

            int is_caller = valid_edge && (want_callers && tstart == qstart);
            int is_callee = valid_edge && (want_callees && fstart == qstart);
            if (is_caller || is_callee) {
              for (int pass = 0; pass < 2; pass++) {
                int rel_caller = (pass == 0);
                if (rel_caller && !is_caller) continue;
                if (!rel_caller && !is_callee) continue;
                if (found >= max_results) {
                    scan.result_limit_reached = 1;
                    scan.has_more = 1;
                    scan.scan_end = insn->address;
                    scan.next_scan_offset = (insn->address > text_lo) ? (insn->address - text_lo) : scan.scan_offset;
                    break;
                }
                AnalysisFuncRef *r = &out[found++];
                memset(r, 0, sizeof(*r));
                strncpy(r->relation, rel_caller ? "caller" : "callee", sizeof(r->relation) - 1);
                r->call_site = insn->address;
                r->target_addr = tgt;
                strncpy(r->from_func, ff, sizeof(r->from_func) - 1);
                r->from_offset = foff; r->from_func_start = fstart; r->from_func_vmaddr = fvm;
                strncpy(r->to_func, tf, sizeof(r->to_func) - 1);
                r->to_offset = toff; r->to_func_start = tstart; r->to_func_vmaddr = tvm;
                snprintf(r->insn_text, sizeof(r->insn_text), "%s %s", insn->mnemonic, insn->op_str);
              }
              if (scan.result_limit_reached) break;
            }
        }

        for (uint8_t i = 0; i < a->op_count; i++) {
            if (a->operands[i].type == ARM64_OP_REG && (a->operands[i].access & CS_AC_WRITE)) {
                int wi = xreg_idx(a->operands[i].reg);
                if (wi >= 0) reg_valid[wi] = 0;
            }
        }
    }

    cs_free(insn, 1);
    cs_close(&h);
    free(snap);
    scan.scanned_insns = scanned;
    scan.elapsed_ms = (clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) - t0_ns) / 1000000ULL;
    if (out_scan) *out_scan = scan;
    return found;
}

// ============================================================
// 函数清单 (function inventory) —— tier-3B
// ============================================================

int analysis_list_functions(const char *image_query, const char *name_query,
                            int offset, int limit,
                            AnalysisFunction *out, int max_out,
                            char *out_image, size_t image_len, int *out_total) {
    if (out_total) *out_total = 0;
    if (!out || max_out <= 0) return -1;
    if (offset < 0) offset = 0;

    intptr_t slide = 0; char imgnm[256] = {0};
    const struct mach_header_64 *mh = xref_select_image(image_query, &slide, imgnm, sizeof(imgnm));
    if (!mh) return -2;
    if (out_image && image_len) { strncpy(out_image, imgnm, image_len - 1); out_image[image_len - 1] = '\0'; }

    uint64_t text_lo = 0, text_hi = 0;
    if (!xref_sect_range(mh, slide, "__TEXT", "__text", &text_lo, &text_hi) &&
        !xref_sect_range(mh, slide, "__TEXT_EXEC", "__text", &text_lo, &text_hi)) return -2;

    FuncStartsCache *fc = func_starts_for(mh, slide, text_hi);
    if (!fc || fc->count == 0) return 0;   // 无 LC_FUNCTION_STARTS

    int total = 0, added = 0;
    for (size_t i = 0; i < fc->count; i++) {
        uint64_t start = fc->arr[i].runtime;
        uint64_t vm    = fc->arr[i].vmaddr;
        uint64_t end   = (i + 1 < fc->count) ? fc->arr[i + 1].runtime : fc->text_hi;

        char nm[256]; uint64_t off = 0;
        int hassym = name_at(start, nm, sizeof(nm), &off) && off == 0;   // 符号须正好落在入口
        char name[256];
        if (hassym) { strncpy(name, nm, sizeof(name) - 1); name[sizeof(name) - 1] = '\0'; }
        else snprintf(name, sizeof(name), "sub_%llx", start);

        if (name_query && name_query[0] && !strstr(name, name_query)) continue;

        if (total >= offset && added < max_out && (limit <= 0 || added < limit)) {
            AnalysisFunction *r = &out[added++];
            r->start = start; r->vmaddr = vm;
            r->size = (end > start) ? (end - start) : 0;
            strncpy(r->name, name, sizeof(r->name) - 1); r->name[sizeof(r->name) - 1] = '\0';
            r->has_symbol = hassym;
        }
        total++;
    }
    if (out_total) *out_total = total;
    return added;
}

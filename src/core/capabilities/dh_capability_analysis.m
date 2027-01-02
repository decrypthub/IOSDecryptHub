// analysis domain: owns runtime behavior, independent of transport and clients.
#import "dh_capability_domains.h"
#import "dh_capability_common.h"
#import "analysis.h"
#import "dh_symtab.h"
#import "log_store.h"
#include <string.h>
#include <math.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#include <dlfcn.h>

static NSString *operand_access_name(uint8_t access) {
    if ((access & 3) == 3) return @"read_write";
    if (access & 1) return @"read";
    if (access & 2) return @"write";
    return @"unknown";
}

static NSDictionary *operand_to_dict(const AnalysisOperand *op) {
    NSMutableDictionary *out = [@{
        @"access": operand_access_name(op->access),
        @"raw_type": @(op->raw_type),
    } mutableCopy];
    if (op->shift[0]) out[@"shift"] = @{ @"type": @(op->shift), @"value": @(op->shift_value) };
    if (op->extender[0]) out[@"extender"] = @(op->extender);

    switch (op->type) {
        case AnalysisOperandRegister:
            out[@"type"] = @"register";
            out[@"register"] = @(op->reg);
            break;
        case AnalysisOperandImmediate:
            out[@"type"] = @"immediate";
            out[@"value"] = [NSString stringWithFormat:@"0x%llx", (uint64_t)op->immediate];
            out[@"signed_value"] = [NSString stringWithFormat:@"%lld", op->immediate];
            break;
        case AnalysisOperandMemory:
            out[@"type"] = @"memory";
            out[@"base"] = op->base[0] ? (id)@(op->base) : (id)[NSNull null];
            out[@"index"] = op->index[0] ? (id)@(op->index) : (id)[NSNull null];
            out[@"displacement"] = [NSString stringWithFormat:@"%lld", op->displacement];
            out[@"displacement_hex"] = [NSString stringWithFormat:@"0x%llx", (uint64_t)op->displacement];
            break;
        case AnalysisOperandFloatingPoint:
            out[@"type"] = @"floating_point";
            out[@"value"] = @(op->fp);
            break;
        default:
            out[@"type"] = @"other";
            break;
    }
    return out;
}

typedef struct {
    uint64_t value;
    uint64_t known_mask;
    uint64_t sequence_start;
    uint8_t width;
    uint8_t parts;
    uint8_t valid;
} MoveWideState;

// ARM64 move-wide 是固定 32 位编码。直接按编码识别，避免 Capstone 把 MOVZ 显示为 MOV 别名。
static BOOL decode_move_wide(const AnalysisInsn *insn, uint8_t *kind, uint8_t *reg,
                             uint8_t *width, uint16_t *imm16, uint8_t *shift) {
    if (insn->size != 4) return NO;
    uint32_t word = (uint32_t)insn->bytes[0] |
                    ((uint32_t)insn->bytes[1] << 8) |
                    ((uint32_t)insn->bytes[2] << 16) |
                    ((uint32_t)insn->bytes[3] << 24);
    if ((word & 0x1f800000U) != 0x12800000U) return NO;
    uint8_t opc = (uint8_t)((word >> 29) & 3);
    if (opc == 1) return NO;
    uint8_t sf = (uint8_t)(word >> 31);
    uint8_t hw = (uint8_t)((word >> 21) & 3);
    if (!sf && hw > 1) return NO;
    *kind = opc; // 0=MOVN, 2=MOVZ, 3=MOVK
    *reg = (uint8_t)(word & 31);
    *width = sf ? 64 : 32;
    *imm16 = (uint16_t)((word >> 5) & 0xffff);
    *shift = (uint8_t)(hw * 16);
    return YES;
}

static int arm64_gpr_index(const char *name) {
    if (!name || !name[0]) return -1;
    if (strcmp(name, "fp") == 0) return 29;
    if (strcmp(name, "lr") == 0) return 30;
    if ((name[0] != 'x' && name[0] != 'w') || name[1] < '0' || name[1] > '9') return -1;
    char *end = NULL;
    long value = strtol(name + 1, &end, 10);
    return end && *end == '\0' && value >= 0 && value <= 30 ? (int)value : -1;
}

static void add_unique_reg(NSMutableArray *array, const char *name) {
    if (!name || !name[0]) return;
    NSString *value = @(name);
    if (![array containsObject:value]) [array addObject:value];
}

static NSArray *insns_to_array(const AnalysisInsn *insns, int count, NSString *arch) {
    NSMutableArray *arr = [NSMutableArray arrayWithCapacity:count];
    MoveWideState constants[31];
    memset(constants, 0, sizeof(constants));
    BOOL trackMoveWide = [arch isEqualToString:@"arm64"] || [arch isEqualToString:@"aarch64"];
    for (int i = 0; i < count; i++) {
        const AnalysisInsn *n = &insns[i];
        NSMutableString *bhex = [NSMutableString stringWithCapacity:n->size * 2];
        for (int j = 0; j < n->size; j++) [bhex appendFormat:@"%02x", n->bytes[j]];
        NSMutableArray *operands = [NSMutableArray arrayWithCapacity:n->operand_count];
        NSMutableArray *regsRead = [NSMutableArray array];
        NSMutableArray *regsWritten = [NSMutableArray array];
        NSString *target = nil;
        for (uint8_t oi = 0; oi < n->operand_count; oi++) {
            const AnalysisOperand *op = &n->operands[oi];
            [operands addObject:operand_to_dict(op)];
            if (op->type == AnalysisOperandRegister) {
                if (op->access & 1) add_unique_reg(regsRead, op->reg);
                if (op->access & 2) add_unique_reg(regsWritten, op->reg);
            } else if (op->type == AnalysisOperandMemory) {
                add_unique_reg(regsRead, op->base);
                add_unique_reg(regsRead, op->index);
                if (n->writeback) add_unique_reg(regsWritten, op->base);
            } else if (op->type == AnalysisOperandImmediate && (n->is_jump || n->is_call)) {
                // ARM64 TBZ/TBNZ 的前一个立即数是位编号，最后一个才是跳转地址。
                // B/BL/B.cond/CBZ/CBNZ 只有一个地址立即数；寄存器间接跳转不伪造目标。
                target = [NSString stringWithFormat:@"0x%llx", (uint64_t)op->immediate];
            }
        }

        NSMutableArray *groups = [NSMutableArray array];
        if (n->is_jump) [groups addObject:@"jump"];
        if (n->is_call) [groups addObject:@"call"];
        if (n->is_return) [groups addObject:@"return"];
        NSMutableDictionary *row = [@{
            @"address": [NSString stringWithFormat:@"0x%llx", n->address],
            @"id": @(n->id),
            @"mnemonic": @(n->mnemonic),
            @"op_str": @(n->op_str),
            @"bytes": bhex,
            @"size": @(n->size),
            @"operands": operands,
            @"operands_truncated": n->operands_truncated ? @YES : @NO,
            @"registers_read": regsRead,
            @"registers_written": regsWritten,
            @"groups": groups,
            @"writes_flags": n->writes_flags ? @YES : @NO,
            @"writeback": n->writeback ? @YES : @NO,
        } mutableCopy];
        if (target) row[@"target"] = target;

        uint8_t kind = 0, reg = 0, width = 0, shift = 0;
        uint16_t imm16 = 0;
        BOOL isMoveWide = trackMoveWide && decode_move_wide(n, &kind, &reg, &width, &imm16, &shift) && reg < 31;
        if (isMoveWide) {
            uint64_t widthMask = width == 64 ? UINT64_MAX : UINT32_MAX;
            uint64_t partMask = ((uint64_t)0xffff << shift) & widthMask;
            uint64_t part = ((uint64_t)imm16 << shift) & widthMask;
            MoveWideState *state = &constants[reg];
            if (kind == 0 || kind == 2) {
                state->value = kind == 0 ? (~part & widthMask) : part;
                state->known_mask = widthMask;
                state->sequence_start = n->address;
                state->width = width;
                state->parts = 1;
                state->valid = 1;
            } else {
                if (!state->valid || state->width != width) {
                    memset(state, 0, sizeof(*state));
                    state->sequence_start = n->address;
                    state->width = width;
                    state->valid = 1;
                }
                state->value = (state->value & ~partMask) | part;
                state->known_mask |= partMask;
                if (state->parts < UINT8_MAX) state->parts++;
            }
            char regName[8];
            snprintf(regName, sizeof(regName), "%c%u", width == 64 ? 'x' : 'w', reg);
            row[@"constant_build"] = @{
                @"register": @(regName),
                @"value": [NSString stringWithFormat:width == 64 ? @"0x%016llx" : @"0x%08llx", state->value],
                @"known_mask": [NSString stringWithFormat:width == 64 ? @"0x%016llx" : @"0x%08llx", state->known_mask],
                @"complete": state->known_mask == widthMask ? @YES : @NO,
                @"width": @(width),
                @"sequence_start": [NSString stringWithFormat:@"0x%llx", state->sequence_start],
                @"instruction_count": @(state->parts),
            };
        } else if (trackMoveWide) {
            for (NSString *written in regsWritten) {
                int idx = arm64_gpr_index(written.UTF8String);
                if (idx >= 0) memset(&constants[idx], 0, sizeof(constants[idx]));
            }
        }

        [arr addObject:row];
        // 不跨控制流传播，宁可少报也不把另一条路径的常量拼进来。
        if (n->is_jump || n->is_call || n->is_return) memset(constants, 0, sizeof(constants));
    }
    return arr;
}

// disassemble —— 反汇编一段 hex 字节
static NSDictionary *tool_disassemble(NSDictionary *args) {
    NSString *bytesHex = args[@"bytes"];
    id addrVal         = args[@"address"];
    NSString *arch     = args[@"arch"] ?: @"arm64";
    if (![bytesHex isKindOfClass:NSString.class] || bytesHex.length == 0)
        return tool_err(@"missing 'bytes' (hex string)");

    NSData *code = DHDataFromHex(bytesHex);
    if (code.length == 0) return tool_err(@"'bytes' has no valid hex");

    uint64_t addr = 0;
    if (addrVal != nil && !dh_parse_strict_u64(addrVal, &addr))
        return tool_err(@"invalid 'address'");
    AnalysisInsn *insns = calloc(256, sizeof(AnalysisInsn));
    if (!insns) return tool_err(@"out of memory");
    int n = analysis_disassemble(code.bytes, code.length, addr, arch.UTF8String, insns, 256);
    if (n < 0) { free(insns); return tool_err(@"capstone init failed"); }

    BOOL truncated = (n == 256);
    NSArray *instructions = insns_to_array(insns, n, arch);
    free(insns);
    return tool_ok(@{
        @"arch": arch,
        @"count": @(n),
        @"truncated": @(truncated),
        @"instructions": instructions,
    });
}

// analyze_function —— 读进程内存 address..+size 并反汇编
static NSDictionary *tool_analyze_function(NSDictionary *args) {
    NSString *addrStr = args[@"address"];
    NSNumber *sizeNum = args[@"size"];
    NSString *arch    = args[@"arch"] ?: @"arm64";
    if (![addrStr isKindOfClass:NSString.class]) return tool_err(@"missing 'address'");
    if (![sizeNum isKindOfClass:NSNumber.class]) return tool_err(@"missing 'size'");

    uint64_t addr = 0;
    if (!dh_parse_strict_u64(addrStr, &addr)) return tool_err(@"invalid 'address'");
    size_t size = (size_t)sizeNum.unsignedLongLongValue;
    if (addr == 0 || size == 0) return tool_err(@"'address' and 'size' must be non-zero");

    AnalysisInsn *insns = calloc(512, sizeof(AnalysisInsn));
    if (!insns) return tool_err(@"out of memory");
    int n = analysis_disassemble_at(addr, size, arch.UTF8String, insns, 512);
    if (n == -2) { free(insns); return tool_err([NSString stringWithFormat:@"memory not readable at 0x%llx", addr]); }
    if (n < 0)  { free(insns); return tool_err(@"capstone init failed"); }
    NSArray *instructions = insns_to_array(insns, n, arch);
    free(insns);

    return tool_ok(@{
        @"address": [NSString stringWithFormat:@"0x%llx", addr],
        @"arch": arch,
        @"count": @(n),
        @"truncated": (n == 512) ? @YES : @NO,
        @"instructions": instructions,
    });
}

static BOOL dh_insn_is_ret(const char *m) {
    if (!m) return NO;
    return strcmp(m, "ret") == 0 || strcmp(m, "retaa") == 0 ||
           strcmp(m, "retab") == 0 || strcmp(m, "retaaz") == 0 ||
           strcmp(m, "retabz") == 0;
}

static BOOL dh_insn_is_indirect_branch(const char *m) {
    if (!m) return NO;
    return strcmp(m, "br") == 0 || strcmp(m, "braa") == 0 ||
           strcmp(m, "braaz") == 0 || strcmp(m, "brab") == 0 ||
           strcmp(m, "brabz") == 0;
}

// C 回调: 把符号名收集进 NSMutableArray (与 http_server 的 /api/symbols 同路)
static NSDictionary *tool_disassemble_function(NSDictionary *args) {
    NSString *addrStr = args[@"address"];
    NSString *arch    = args[@"arch"] ?: @"arm64";
    if (![addrStr isKindOfClass:NSString.class]) return tool_err(@"missing 'address'");
    uint64_t addr = 0;
    if (!dh_parse_strict_u64(addrStr, &addr)) return tool_err(@"invalid 'address'");
    if (addr == 0) return tool_err(@"'address' must be non-zero");
    size_t maxBytes = [args[@"max_bytes"] isKindOfClass:NSNumber.class] ? (size_t)[args[@"max_bytes"] unsignedLongLongValue] : 4096;
    if (maxBytes == 0) maxBytes = 4096;
    if (maxBytes > 65536) maxBytes = 65536;

    NSNumber *pageOffsetN = [args[@"byte_offset"] isKindOfClass:NSNumber.class] ? args[@"byte_offset"] : nil;
    if (pageOffsetN && pageOffsetN.longLongValue < 0) return tool_err(@"byte_offset must be non-negative");
    uint64_t pageOffset = pageOffsetN ? pageOffsetN.unsignedLongLongValue : 0;
    unsigned int alignment = [arch isEqualToString:@"thumb"] ? 2 : 4;
    if (pageOffset % alignment) return tool_err(@"byte_offset must align to the instruction size");

    AnalysisAddressInfo info;
    memset(&info, 0, sizeof(info));
    BOOL haveInfo = (analysis_address_info(addr, &info) == 0);
    if (haveInfo && info.address_mapped && !info.is_code) {
        return tool_err([NSString stringWithFormat:
            @"address 0x%llx is in non-executable data section %s,%s (kind=%s); use read_memory instead of disassemble_function",
            addr, info.segment[0] ? info.segment : "?", info.section[0] ? info.section : "?",
            info.address_kind[0] ? info.address_kind : "data"]);
    }

    if (haveInfo && info.is_stub) {
        if (pageOffset) return tool_err(@"byte_offset is not applicable to import/ObjC stubs");
        uint64_t stubStart = info.function_start ? info.function_start : info.normalized_address;
        size_t stubBytes = info.stub_size ? (size_t)info.stub_size : 32;
        if (stubBytes > 64) stubBytes = 64;
        AnalysisInsn stubInsns[16];
        memset(stubInsns, 0, sizeof(stubInsns));
        int n = analysis_disassemble_stub(stubStart, stubBytes, arch.UTF8String, stubInsns, 16);
        if (n == -2) return tool_err([NSString stringWithFormat:@"memory not readable at 0x%llx", addr]);
        if (n < 0) return tool_err(@"capstone init failed");
        uint64_t decodedEnd = n > 0 ? stubInsns[n - 1].address + stubInsns[n - 1].size : stubStart;
        uint64_t resolvedEnd = info.function_end > stubStart ? info.function_end : decodedEnd;
        NSArray *instructions = insns_to_array(stubInsns, n, arch);
        NSMutableDictionary *result = [@{
            @"address": [NSString stringWithFormat:@"0x%llx", addr],
            @"requested_address": [NSString stringWithFormat:@"0x%llx", addr],
            @"resolved_start": [NSString stringWithFormat:@"0x%llx", stubStart],
            @"resolved_end": [NSString stringWithFormat:@"0x%llx", resolvedEnd],
            @"requested_offset": @(info.normalized_address >= stubStart ? info.normalized_address - stubStart : 0),
            @"decode_start": [NSString stringWithFormat:@"0x%llx", stubStart],
            @"byte_offset": @0,
            @"instruction_limit": @16,
            @"next_byte_offset": [NSNull null],
            @"arch": arch,
            @"kind": @"stub",
            @"segment": info.segment[0] ? (id)@(info.segment) : (id)[NSNull null],
            @"section": info.section[0] ? (id)@(info.section) : (id)[NSNull null],
            @"image": info.image[0] ? (id)@(info.image) : (id)[NSNull null],
            @"stub_size": @(resolvedEnd - stubStart),
            @"count": @(n),
            @"ends_with_ret": @NO,
            @"boundary_source": @"macho_stub",
            @"boundary_confidence": @"high",
            @"boundary_complete": @YES,
            @"truncated": @NO,
            @"next_address": [NSNull null],
            @"symbol": info.symbol[0] ? (id)@(info.symbol) : (id)[NSNull null],
            @"symbol_source": @(info.symbol_source),
            @"note": @"Address is an import/ObjC stub rather than a function body. Disassemble stub_target (if resolved) or use read_memory/find_xrefs.",
            @"instructions": instructions,
        } mutableCopy];
        if (info.stub_target) {
            result[@"stub_target"] = [NSString stringWithFormat:@"0x%llx", info.stub_target];
        }
        return tool_ok(result);
    }

    AnalysisInsn *insns = calloc(1024, sizeof(AnalysisInsn));
    if (!insns) return tool_err(@"out of memory");
    BOOL haveFunction = haveInfo && info.has_function && info.function_end > info.function_start;
    if (pageOffset && !haveFunction) { free(insns); return tool_err(@"byte_offset requires a known function boundary"); }
    if (haveFunction && pageOffset >= info.function_end - info.function_start) {
        free(insns); return tool_err(@"byte_offset is outside the resolved function");
    }
    uint64_t functionStart = haveFunction ? info.function_start : (haveInfo ? info.normalized_address : addr);
    uint64_t readStart = functionStart + pageOffset;
    size_t readSize = maxBytes;
    if (haveFunction && info.function_end - readStart < readSize)
        readSize = (size_t)(info.function_end - readStart);
    else if (!haveFunction && haveInfo && info.section_end > readStart && info.section_end - readStart < readSize)
        readSize = (size_t)(info.section_end - readStart);

    int n = haveFunction
        ? analysis_disassemble_at(readStart, readSize, arch.UTF8String, insns, 1024)
        : analysis_disassemble_func(readStart, readSize, arch.UTF8String, insns, 1024);
    if (n == -2) { free(insns); return tool_err([NSString stringWithFormat:@"memory not readable at 0x%llx", addr]); }
    if (n < 0)  { free(insns); return tool_err(@"capstone init failed"); }
    BOOL endsWithRet = (n > 0 && dh_insn_is_ret(insns[n-1].mnemonic));
    BOOL endsWithStubBranch = (!haveFunction && n > 0 && n <= 8 && dh_insn_is_indirect_branch(insns[n-1].mnemonic));
    uint64_t decodedEnd = n > 0 ? insns[n - 1].address + insns[n - 1].size : readStart;
    BOOL truncated = haveFunction
        ? decodedEnd < info.function_end
        : (!endsWithRet && !endsWithStubBranch && (decodedEnd - readStart) >= readSize);
    NSArray *instructions = insns_to_array(insns, n, arch);
    free(insns);
    NSString *boundarySource = haveFunction ? @"lc_function_starts"
        : (endsWithStubBranch ? @"stub_heuristic" : @"ret_heuristic");
    NSString *boundaryConfidence = haveFunction ? @"medium" : (endsWithStubBranch ? @"medium" : @"low");
    NSMutableDictionary *result = [@{
        @"address": [NSString stringWithFormat:@"0x%llx", addr],
        @"requested_address": [NSString stringWithFormat:@"0x%llx", addr],
        @"resolved_start": [NSString stringWithFormat:@"0x%llx", functionStart],
        @"requested_offset": @(addr >= functionStart ? addr - functionStart : 0),
        @"decode_start": [NSString stringWithFormat:@"0x%llx", readStart],
        @"byte_offset": @(pageOffset),
        @"instruction_limit": @1024,
        @"next_byte_offset": truncated && haveFunction ? @(decodedEnd - functionStart) : (id)[NSNull null],
        @"arch": arch,
        @"kind": endsWithStubBranch ? @"stub" : (haveInfo && info.address_kind[0] ? @(info.address_kind) : @"unknown"),
        @"count": @(n),
        @"ends_with_ret": @(endsWithRet),
        @"boundary_source": boundarySource,
        // 下一 FUNCTION_STARTS 是可靠上界，但可能包含尾部对齐填充，不宣称是精确 CFG 结束点。
        @"boundary_confidence": boundaryConfidence,
        @"boundary_complete": haveFunction ? @(decodedEnd >= info.function_end) : @(endsWithRet || endsWithStubBranch),
        @"truncated": @(truncated),
        @"next_address": truncated ? (id)[NSString stringWithFormat:@"0x%llx", decodedEnd] : (id)[NSNull null],
        @"instructions": instructions,
    } mutableCopy];
    if (haveInfo && info.segment[0]) result[@"segment"] = @(info.segment);
    if (haveInfo && info.section[0]) result[@"section"] = @(info.section);
    if (endsWithStubBranch) {
        result[@"note"] = @"Detected short stub/trampoline ending in indirect branch (br/braa).";
    }
    if (haveFunction) {
        result[@"resolved_end"] = [NSString stringWithFormat:@"0x%llx", info.function_end];
        result[@"function_vmaddr"] = [NSString stringWithFormat:@"0x%llx", info.function_vmaddr];
        result[@"function_size"] = @(info.function_end - info.function_start);
        result[@"symbol"] = info.symbol[0] ? (id)@(info.symbol) : (id)[NSNull null];
        result[@"symbol_source"] = @(info.symbol_source);
    }
    return tool_ok(result);
}

// resolve_symbol —— 符号名 -> 运行时地址
static NSString *parse_scan_window(NSDictionary *args, uint64_t *offset, uint64_t *size) {
    NSNumber *off = [args[@"scan_offset"] isKindOfClass:NSNumber.class] ? args[@"scan_offset"] : nil;
    NSNumber *sz = [args[@"scan_size"] isKindOfClass:NSNumber.class] ? args[@"scan_size"] : nil;
    if ((off && off.longLongValue < 0) || (sz && sz.longLongValue < 0))
        return @"scan_offset and scan_size must be >= 0";
    *offset = off ? off.unsignedLongLongValue : 0;
    *size = sz ? sz.unsignedLongLongValue : 0;
    return nil;
}

static NSDictionary *scan_info_dict(const AnalysisScanInfo *s) {
    NSMutableArray *reasons = [NSMutableArray array];
    if (s->has_more) [reasons addObject:@"scan_range_incomplete"];
    if (s->time_budget_reached) [reasons addObject:@"time_budget_reached"];
    if (s->result_limit_reached) [reasons addObject:@"max_results"];
    if (s->scan_size_capped) [reasons addObject:@"scan_size_capped"];
    if (s->insufficient_memory) [reasons addObject:@"insufficient_memory"];
    if (s->unreadable_pages) [reasons addObject:@"unreadable_pages"];
    if (s->partial_pages) [reasons addObject:@"partial_pages"];
    BOOL complete = !s->has_more && !s->time_budget_reached && !s->result_limit_reached &&
                    s->unreadable_pages == 0 && s->partial_pages == 0;
    return @{
        @"text_start": [NSString stringWithFormat:@"0x%llx", s->text_start],
        @"text_end": [NSString stringWithFormat:@"0x%llx", s->text_end],
        @"text_size": @(s->text_end > s->text_start ? s->text_end - s->text_start : 0),
        @"scan_start": [NSString stringWithFormat:@"0x%llx", s->scan_start],
        @"scan_end": [NSString stringWithFormat:@"0x%llx", s->scan_end],
        @"scan_offset": @(s->scan_offset),
        @"scan_size": @(s->scan_end > s->scan_start ? s->scan_end - s->scan_start : 0),
        @"next_scan_offset": s->has_more ? (id)@(s->next_scan_offset) : (id)[NSNull null],
        @"bytes_requested": @(s->bytes_requested),
        @"bytes_read": @(s->bytes_read),
        @"scanned_insns": @(s->scanned_insns),
        @"unreadable_pages": @(s->unreadable_pages),
        @"partial_pages": @(s->partial_pages),
        @"skipped_words": @(s->skipped_words),
        @"warmup_bytes": @(s->warmup_bytes),
        @"has_more": s->has_more ? @YES : @NO,
        @"partial": !complete ? @YES : @NO,
        @"time_budget_reached": s->time_budget_reached ? @YES : @NO,
        @"elapsed_ms": @(s->elapsed_ms),
        @"result_limit_reached": s->result_limit_reached ? @YES : @NO,
        @"scan_size_capped": s->scan_size_capped ? @YES : @NO,
        @"insufficient_memory": s->insufficient_memory ? @YES : @NO,
        @"available_memory": @(s->available_memory),
        @"coverage_complete": complete ? @YES : @NO,
        @"incomplete_reasons": reasons,
    };
}

static BOOL scan_is_truncated(const AnalysisScanInfo *s) {
    return s->has_more || s->time_budget_reached || s->result_limit_reached || s->unreadable_pages || s->partial_pages;
}

// find_xrefs —— tier-1: 扫某镜像 __text 里所有直接 BL 到目标符号/地址的调用点
static NSDictionary *tool_find_xrefs(NSDictionary *args) {
    NSString *sym     = [args[@"symbol"] isKindOfClass:NSString.class] ? args[@"symbol"] : nil;
    NSString *addrStr = [args[@"address"] isKindOfClass:NSString.class] ? args[@"address"] : nil;
    NSString *image   = [args[@"image"] isKindOfClass:NSString.class] ? args[@"image"] : nil;
    if (sym.length == 0 && addrStr.length == 0)
        return tool_err(@"need 'symbol' or 'address' to locate the xref target");
    uint64_t scanOffset = 0, scanSize = 0;
    NSString *scanErr = parse_scan_window(args, &scanOffset, &scanSize);
    if (scanErr) return tool_err(scanErr);

    uint64_t targetAddr = 0;
    if (addrStr.length && !dh_parse_strict_u64(addrStr, &targetAddr))
        return tool_err(@"invalid 'address'");
    int maxR = [args[@"max_results"] isKindOfClass:NSNumber.class] ? [args[@"max_results"] intValue] : 256;
    if (maxR <= 0 || maxR > 2000) maxR = 256;

    AnalysisXref *rows = calloc((size_t)maxR, sizeof(AnalysisXref));
    if (!rows) return tool_err(@"out of memory");

    uint64_t qaddr = 0; char imgNm[256] = {0}; AnalysisScanInfo scan;
    int n = analysis_find_xrefs(image.length ? image.UTF8String : NULL,
                                sym.length ? sym.UTF8String : NULL, targetAddr,
                                scanOffset, scanSize, rows, maxR,
                                &qaddr, imgNm, sizeof(imgNm), &scan);
    if (n == -1) { free(rows); return tool_err(@"invalid arguments"); }
    if (n == -2) { free(rows); return tool_err(@"image or __text section not found"); }
    if (n == -3) { free(rows); return tool_err([NSString stringWithFormat:@"symbol not resolvable via dlsym: %@ (try passing 'address' instead)", sym]); }
    if (n == -4) { free(rows); return tool_err(@"scan_offset is outside the selected image's __text"); }
    if (n == -5) { free(rows); return tool_err(@"insufficient memory for __text snapshot (host app under memory pressure); retry later or pass a smaller scan_size"); }

    NSMutableArray *arr = [NSMutableArray arrayWithCapacity:(NSUInteger)n];
    for (int i = 0; i < n; i++) {
        AnalysisXref *r = &rows[i];
        NSMutableDictionary *d = [@{
            @"call_site":       [NSString stringWithFormat:@"0x%llx", r->call_site],
            @"target":          [NSString stringWithFormat:@"0x%llx", r->target],
            @"resolved_target": [NSString stringWithFormat:@"0x%llx", r->resolved_target],
            @"kind":            @(r->kind),
            @"instruction":     @(r->insn_text),
        } mutableCopy];
        d[@"resolved_name"] = r->resolved_name[0] ? @(r->resolved_name)
                            : ([@(r->kind) isEqualToString:@"call_objc_stub"]
                               ? [NSString stringWithFormat:@"objc_stub@0x%llx", r->target] : (id)[NSNull null]);
        if (r->from_func[0]) {
            d[@"from_func"]        = [NSString stringWithFormat:@"%s+0x%llx", r->from_func, r->from_offset];
            d[@"from_func_start"]  = [NSString stringWithFormat:@"0x%llx", r->from_func_start];
            d[@"from_func_offset"] = [NSString stringWithFormat:@"0x%llx", r->from_offset];
            if (r->from_func_vmaddr)
                d[@"from_func_vmaddr"] = [NSString stringWithFormat:@"0x%llx", r->from_func_vmaddr];
        } else {
            d[@"from_func"]       = [NSNull null];
            d[@"from_func_start"] = [NSNull null];
        }
        [arr addObject:d];
    }
    free(rows);

    NSMutableDictionary *out = [@{
        @"query":         sym ?: addrStr,
        @"image":         @(imgNm),
        @"scanned_insns": @(scan.scanned_insns),
        @"count":         @(n),
        @"truncated":     scan_is_truncated(&scan) ? @YES : @NO,
        @"partial":       scan_is_truncated(&scan) ? @YES : @NO,
        @"time_budget_reached": scan.time_budget_reached ? @YES : @NO,
        @"next_scan_offset": scan.has_more ? (id)@(scan.next_scan_offset) : (id)[NSNull null],
        @"scan":          scan_info_dict(&scan),
        @"results":       arr,
    } mutableCopy];
    if (qaddr) out[@"query_address"] = [NSString stringWithFormat:@"0x%llx", qaddr];
    return tool_ok(out);
}

// find_string_refs —— tier-2A: 谁引用了某字符串(ADRP+ADD 直接 / ADRP+LDR 间接)
static NSDictionary *tool_find_string_refs(NSDictionary *args) {
    NSString *str     = [args[@"string"] isKindOfClass:NSString.class] ? args[@"string"] : nil;
    NSString *addrStr = [args[@"address"] isKindOfClass:NSString.class] ? args[@"address"] : nil;
    NSString *image   = [args[@"image"] isKindOfClass:NSString.class] ? args[@"image"] : nil;
    if (str.length == 0 && addrStr.length == 0)
        return tool_err(@"need 'string' (substring) or 'address' (exact string address)");
    uint64_t scanOffset = 0, scanSize = 0;
    NSString *scanErr = parse_scan_window(args, &scanOffset, &scanSize);
    if (scanErr) return tool_err(scanErr);

    uint64_t queryAddr = 0;
    if (addrStr.length && !dh_parse_strict_u64(addrStr, &queryAddr))
        return tool_err(@"invalid 'address'");
    int maxR = [args[@"max_results"] isKindOfClass:NSNumber.class] ? [args[@"max_results"] intValue] : 256;
    if (maxR <= 0 || maxR > 2000) maxR = 256;

    AnalysisStringRef *rows = calloc((size_t)maxR, sizeof(AnalysisStringRef));
    if (!rows) return tool_err(@"out of memory");

    char imgNm[256] = {0}; AnalysisScanInfo scan;
    int n = analysis_find_string_refs(image.length ? image.UTF8String : NULL,
                                      str.length ? str.UTF8String : NULL, queryAddr,
                                      scanOffset, scanSize, rows, maxR,
                                      imgNm, sizeof(imgNm), &scan);
    if (n == -1) { free(rows); return tool_err(@"invalid arguments"); }
    if (n == -2) { free(rows); return tool_err(@"image or __text section not found"); }
    if (n == -4) { free(rows); return tool_err(@"scan_offset is outside the selected image's __text"); }
    if (n == -5) { free(rows); return tool_err(@"insufficient memory for __text snapshot (host app under memory pressure); retry later or pass a smaller scan_size"); }

    NSMutableArray *arr = [NSMutableArray arrayWithCapacity:(NSUInteger)n];
    for (int i = 0; i < n; i++) {
        AnalysisStringRef *r = &rows[i];
        NSMutableDictionary *d = [@{
            @"ref_site":       [NSString stringWithFormat:@"0x%llx", r->ref_site],
            @"string_addr":    [NSString stringWithFormat:@"0x%llx", r->string_addr],
            @"string_vmaddr":  [NSString stringWithFormat:@"0x%llx", r->string_vmaddr],
            @"string":         @(r->string),
            @"section":        @(r->section),
            @"instruction":    @(r->insn_text),
            @"xref_type":      @"string_ref",
            @"indirect":       r->indirect ? @YES : @NO,
        } mutableCopy];
        if (r->from_func[0]) {
            d[@"from_func"]        = [NSString stringWithFormat:@"%s+0x%llx", r->from_func, r->from_offset];
            d[@"from_func_start"]  = [NSString stringWithFormat:@"0x%llx", r->from_func_start];
            d[@"from_func_offset"] = [NSString stringWithFormat:@"0x%llx", r->from_offset];
            if (r->from_func_vmaddr)
                d[@"from_func_vmaddr"] = [NSString stringWithFormat:@"0x%llx", r->from_func_vmaddr];
        } else {
            d[@"from_func"]       = [NSNull null];
            d[@"from_func_start"] = [NSNull null];
        }
        [arr addObject:d];
    }
    free(rows);

    NSMutableDictionary *out = [@{
        @"query":         str ?: addrStr,
        @"image":         @(imgNm),
        @"scanned_insns": @(scan.scanned_insns),
        @"count":         @(n),
        @"truncated":     scan_is_truncated(&scan) ? @YES : @NO,
        @"partial":       scan_is_truncated(&scan) ? @YES : @NO,
        @"time_budget_reached": scan.time_budget_reached ? @YES : @NO,
        @"next_scan_offset": scan.has_more ? (id)@(scan.next_scan_offset) : (id)[NSNull null],
        @"scan":          scan_info_dict(&scan),
        @"results":       arr,
    } mutableCopy];
    return tool_ok(out);
}

// find_selector_refs —— tier-2B: 谁把某 selector 用在了 objc 调用上
static NSDictionary *tool_find_selector_refs(NSDictionary *args) {
    NSString *sel   = [args[@"selector"] isKindOfClass:NSString.class] ? args[@"selector"] : nil;
    NSString *image = [args[@"image"] isKindOfClass:NSString.class] ? args[@"image"] : nil;
    NSString *m     = [args[@"match"] isKindOfClass:NSString.class] ? args[@"match"] : @"exact";
    if (sel.length == 0) return tool_err(@"need 'selector'");
    uint64_t scanOffset = 0, scanSize = 0;
    NSString *scanErr = parse_scan_window(args, &scanOffset, &scanSize);
    if (scanErr) return tool_err(scanErr);
    int match_mode = [m isEqualToString:@"contains"] ? 1 : ([m isEqualToString:@"prefix"] ? 2 : 0);
    int maxR = [args[@"max_results"] isKindOfClass:NSNumber.class] ? [args[@"max_results"] intValue] : 256;
    if (maxR <= 0 || maxR > 2000) maxR = 256;

    AnalysisSelectorRef *rows = calloc((size_t)maxR, sizeof(AnalysisSelectorRef));
    if (!rows) return tool_err(@"out of memory");

    char imgNm[256] = {0}; AnalysisScanInfo scan;
    int n = analysis_find_selector_refs(image.length ? image.UTF8String : NULL,
                                        sel.UTF8String, match_mode,
                                        scanOffset, scanSize, rows, maxR,
                                        imgNm, sizeof(imgNm), &scan);
    if (n == -1) { free(rows); return tool_err(@"invalid arguments"); }
    if (n == -2) { free(rows); return tool_err(@"image or __text section not found"); }
    if (n == -4) { free(rows); return tool_err(@"scan_offset is outside the selected image's __text"); }
    if (n == -5) { free(rows); return tool_err(@"insufficient memory for __text snapshot (host app under memory pressure); retry later or pass a smaller scan_size"); }

    NSMutableArray *arr = [NSMutableArray arrayWithCapacity:(NSUInteger)n];
    for (int i = 0; i < n; i++) {
        AnalysisSelectorRef *r = &rows[i];
        NSMutableDictionary *d = [@{
            @"call_site":       [NSString stringWithFormat:@"0x%llx", r->call_site],
            @"selector":        r->selector[0] ? @(r->selector) : (id)[NSNull null],
            @"target":          @(r->target),
            @"target_kind":     @(r->target_kind),
            @"selector_source": @(r->selector_source),
            @"xref_type":       @"selector_ref",
            @"instruction":     @(r->insn_text),
        } mutableCopy];
        d[@"selector_load_site"] = r->selector_load_site ? (id)[NSString stringWithFormat:@"0x%llx", r->selector_load_site] : (id)[NSNull null];
        d[@"selector_slot"]      = r->selector_slot ? (id)[NSString stringWithFormat:@"0x%llx", r->selector_slot] : (id)[NSNull null];
        if (r->from_func[0]) {
            d[@"from_func"]        = [NSString stringWithFormat:@"%s+0x%llx", r->from_func, r->from_offset];
            d[@"from_func_start"]  = [NSString stringWithFormat:@"0x%llx", r->from_func_start];
            d[@"from_func_offset"] = [NSString stringWithFormat:@"0x%llx", r->from_offset];
            if (r->from_func_vmaddr)
                d[@"from_func_vmaddr"] = [NSString stringWithFormat:@"0x%llx", r->from_func_vmaddr];
        } else {
            d[@"from_func"]       = [NSNull null];
            d[@"from_func_start"] = [NSNull null];
        }
        [arr addObject:d];
    }
    free(rows);

    NSMutableDictionary *out = [@{
        @"query":         sel,
        @"match":         m,
        @"image":         @(imgNm),
        @"scanned_insns": @(scan.scanned_insns),
        @"count":         @(n),
        @"truncated":     scan_is_truncated(&scan) ? @YES : @NO,
        @"partial":       scan_is_truncated(&scan) ? @YES : @NO,
        @"time_budget_reached": scan.time_budget_reached ? @YES : @NO,
        @"next_scan_offset": scan.has_more ? (id)@(scan.next_scan_offset) : (id)[NSNull null],
        @"scan":          scan_info_dict(&scan),
        @"results":       arr,
    } mutableCopy];
    return tool_ok(out);
}

// find_function_refs —— tier-3A: 内部函数调用图 (from_func → to_func)
static NSDictionary *tool_find_function_refs(NSDictionary *args) {
    NSString *addrStr = [args[@"target"] isKindOfClass:NSString.class] ? args[@"target"] : nil;
    NSString *image   = [args[@"image"] isKindOfClass:NSString.class] ? args[@"image"] : nil;
    NSString *dir     = [args[@"direction"] isKindOfClass:NSString.class] ? args[@"direction"] : @"callers";
    if (addrStr.length == 0) return tool_err(@"need 'target' (function address, e.g. \"0x100012340\")");
    uint64_t scanOffset = 0, scanSize = 0;
    NSString *scanErr = parse_scan_window(args, &scanOffset, &scanSize);
    if (scanErr) return tool_err(scanErr);
    int direction = [dir isEqualToString:@"callees"] ? 1 : ([dir isEqualToString:@"both"] ? 2 : 0);
    uint64_t targetAddr = 0;
    if (!dh_parse_strict_u64(addrStr, &targetAddr)) return tool_err(@"invalid 'target' address");
    int maxR = [args[@"max_results"] isKindOfClass:NSNumber.class] ? [args[@"max_results"] intValue] : 256;
    if (maxR <= 0 || maxR > 2000) maxR = 256;

    AnalysisFuncRef *rows = calloc((size_t)maxR, sizeof(AnalysisFuncRef));
    if (!rows) return tool_err(@"out of memory");

    uint64_t qstart = 0; char imgNm[256] = {0}; AnalysisScanInfo scan;
    int n = analysis_find_function_refs(image.length ? image.UTF8String : NULL,
                                        targetAddr, direction, scanOffset, scanSize,
                                        rows, maxR, imgNm, sizeof(imgNm), &qstart, &scan);
    if (n == -1) { free(rows); return tool_err(@"invalid arguments"); }
    if (n == -2) { free(rows); return tool_err(@"image or __text section not found"); }
    if (n == -3) { free(rows); return tool_err([NSString stringWithFormat:@"target 0x%llx not attributable to a function (no symbol / LC_FUNCTION_STARTS)", targetAddr]); }
    if (n == -4) { free(rows); return tool_err(@"scan_offset is outside the selected image's __text"); }
    if (n == -5) { free(rows); return tool_err(@"insufficient memory for __text snapshot (host app under memory pressure); retry later or pass a smaller scan_size"); }

    NSMutableArray *arr = [NSMutableArray arrayWithCapacity:(NSUInteger)n];
    for (int i = 0; i < n; i++) {
        AnalysisFuncRef *r = &rows[i];
        NSMutableDictionary *d = [@{
            @"xref_type":       @"call_internal",
            @"relation":        @(r->relation),
            @"call_site":       [NSString stringWithFormat:@"0x%llx", r->call_site],
            @"target_addr":     [NSString stringWithFormat:@"0x%llx", r->target_addr],
            @"instruction":     @(r->insn_text),
        } mutableCopy];
        d[@"from_func"] = r->from_func[0] ? (id)[NSString stringWithFormat:@"%s+0x%llx", r->from_func, r->from_offset] : (id)[NSNull null];
        d[@"from_func_start"]  = r->from_func_start ? (id)[NSString stringWithFormat:@"0x%llx", r->from_func_start] : (id)[NSNull null];
        if (r->from_func_vmaddr) d[@"from_func_vmaddr"] = [NSString stringWithFormat:@"0x%llx", r->from_func_vmaddr];
        d[@"to_func"] = r->to_func[0] ? (id)[NSString stringWithFormat:@"%s+0x%llx", r->to_func, r->to_offset] : (id)[NSNull null];
        d[@"to_func_start"]  = r->to_func_start ? (id)[NSString stringWithFormat:@"0x%llx", r->to_func_start] : (id)[NSNull null];
        d[@"to_func_offset"] = [NSString stringWithFormat:@"0x%llx", r->to_offset];
        if (r->to_func_vmaddr) d[@"to_func_vmaddr"] = [NSString stringWithFormat:@"0x%llx", r->to_func_vmaddr];
        [arr addObject:d];
    }
    free(rows);

    NSMutableDictionary *out = [@{
        @"query":         addrStr,
        @"direction":     dir,
        @"image":         @(imgNm),
        @"scanned_insns": @(scan.scanned_insns),
        @"count":         @(n),
        @"truncated":     scan_is_truncated(&scan) ? @YES : @NO,
        @"partial":       scan_is_truncated(&scan) ? @YES : @NO,
        @"time_budget_reached": scan.time_budget_reached ? @YES : @NO,
        @"next_scan_offset": scan.has_more ? (id)@(scan.next_scan_offset) : (id)[NSNull null],
        @"scan":          scan_info_dict(&scan),
        @"results":       arr,
    } mutableCopy];
    if (qstart) out[@"query_func_start"] = [NSString stringWithFormat:@"0x%llx", qstart];
    return tool_ok(out);
}

// list_functions —— tier-3B: 镜像函数清单 (LC_FUNCTION_STARTS)
static NSDictionary *tool_list_functions(NSDictionary *args) {
    NSString *image = [args[@"image"] isKindOfClass:NSString.class] ? args[@"image"] : nil;
    NSString *query = [args[@"query"] isKindOfClass:NSString.class] ? args[@"query"] : nil;
    int offset = [args[@"offset"] isKindOfClass:NSNumber.class] ? [args[@"offset"] intValue] : 0;
    int limit  = [args[@"limit"] isKindOfClass:NSNumber.class] ? [args[@"limit"] intValue] : 200;
    if (limit <= 0 || limit > 2000) limit = 200;

    AnalysisFunction *rows = calloc((size_t)limit, sizeof(AnalysisFunction));
    if (!rows) return tool_err(@"out of memory");

    int total = 0; char imgNm[256] = {0};
    int n = analysis_list_functions(image.length ? image.UTF8String : NULL,
                                    query.length ? query.UTF8String : NULL,
                                    offset, limit, rows, limit, imgNm, sizeof(imgNm), &total);
    if (n == -1) { free(rows); return tool_err(@"invalid arguments"); }
    if (n == -2) { free(rows); return tool_err(@"image or __text section not found"); }

    NSMutableArray *arr = [NSMutableArray arrayWithCapacity:(NSUInteger)n];
    for (int i = 0; i < n; i++) {
        AnalysisFunction *r = &rows[i];
        [arr addObject:@{
            @"name":       @(r->name),
            @"start":      [NSString stringWithFormat:@"0x%llx", r->start],
            @"vmaddr":     [NSString stringWithFormat:@"0x%llx", r->vmaddr],
            @"size":       @(r->size),
            @"has_symbol": r->has_symbol ? @YES : @NO,
        }];
    }
    free(rows);

    return tool_ok(@{
        @"image":    @(imgNm),
        @"total":    @(total),
        @"offset":   @(offset),
        @"shown":    @(n),
        @"functions": arr,
    });
}

NSDictionary *DHCapabilityAnalysisExecute(NSString *name, NSDictionary *args) {
    if ([name isEqualToString:@"disassemble"]) return tool_disassemble(args);
    if ([name isEqualToString:@"analyze_function"]) return tool_analyze_function(args);
    if ([name isEqualToString:@"disassemble_function"]) return tool_disassemble_function(args);
    if ([name isEqualToString:@"find_xrefs"]) return tool_find_xrefs(args);
    if ([name isEqualToString:@"find_string_refs"]) return tool_find_string_refs(args);
    if ([name isEqualToString:@"find_selector_refs"]) return tool_find_selector_refs(args);
    if ([name isEqualToString:@"find_function_refs"]) return tool_find_function_refs(args);
    if ([name isEqualToString:@"list_functions"]) return tool_list_functions(args);
    return nil;
}

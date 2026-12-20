#ifndef DH_MACHO_SECTIONS_H
#define DH_MACHO_SECTIONS_H

#include <mach-o/loader.h>
#include <mach/vm_prot.h>
#include <stdint.h>
#include <string.h>

static inline int dh_macho_code_section(const char *name) {
    return !strcmp(name, "__text") || !strcmp(name, "__stubs") ||
           !strcmp(name, "__auth_stubs") || !strcmp(name, "__objc_stubs");
}

// 优先标准段；未找到时按权限、节名和所属段边界查找，不把自定义段名写死。
static inline const struct section_64 *dh_macho_find_section(
        const struct mach_header_64 *mh, const char *preferred, const char *name) {
    if (!mh || mh->magic != MH_MAGIC_64 || !preferred || !name) return NULL;
    const uint8_t *begin = (const uint8_t *)(mh + 1);
    const uint8_t *end = begin + mh->sizeofcmds;
    int required = dh_macho_code_section(name) ? VM_PROT_EXECUTE : VM_PROT_READ;
    for (int pass = 0; pass < 2; pass++) {
        const uint8_t *p = begin;
        for (uint32_t i = 0; i < mh->ncmds; i++) {
            if ((size_t)(end - p) < sizeof(struct load_command)) return NULL;
            const struct load_command *lc = (const struct load_command *)p;
            if (lc->cmdsize < sizeof(*lc) || lc->cmdsize > (size_t)(end - p)) return NULL;
            if (lc->cmd == LC_SEGMENT_64 && lc->cmdsize >= sizeof(struct segment_command_64)) {
                const struct segment_command_64 *sg = (const struct segment_command_64 *)p;
                int same = strncmp(sg->segname, preferred, 16) == 0;
                if ((pass == 0 ? same : !same) && (sg->initprot & required) &&
                    sg->nsects <= (lc->cmdsize - sizeof(*sg)) / sizeof(struct section_64)) {
                    const struct section_64 *sections = (const struct section_64 *)(sg + 1);
                    for (uint32_t j = 0; j < sg->nsects; j++) {
                        const struct section_64 *s = &sections[j];
                        if (strncmp(s->sectname, name, 16) == 0 && s->size &&
                            s->addr >= sg->vmaddr && s->size <= sg->vmsize &&
                            s->addr - sg->vmaddr <= sg->vmsize - s->size)
                            return s;
                    }
                }
            }
            p += lc->cmdsize;
        }
    }
    return NULL;
}

// 段之间的 DATA/空洞不属于可执行范围，不能只用所有可执行段的 min/max 判断。
static inline int dh_macho_contains_exec(const struct mach_header_64 *mh,
                                          intptr_t slide, uint64_t address) {
    if (!mh || mh->magic != MH_MAGIC_64) return 0;
    const uint8_t *p = (const uint8_t *)(mh + 1), *end = p + mh->sizeofcmds;
    for (uint32_t i = 0; i < mh->ncmds; i++) {
        if ((size_t)(end - p) < sizeof(struct load_command)) return 0;
        const struct load_command *lc = (const struct load_command *)p;
        if (lc->cmdsize < sizeof(*lc) || lc->cmdsize > (size_t)(end - p)) return 0;
        if (lc->cmd == LC_SEGMENT_64 && lc->cmdsize >= sizeof(struct segment_command_64)) {
            const struct segment_command_64 *sg = (const struct segment_command_64 *)p;
            uint64_t start = sg->vmaddr + (uint64_t)slide;
            if ((sg->initprot & VM_PROT_EXECUTE) && address >= start && address - start < sg->vmsize)
                return 1;
        }
        p += lc->cmdsize;
    }
    return 0;
}

static inline void dh_macho_copy_name16(const char src[16], char *dst, size_t dst_len) {
    if (!dst || dst_len == 0) return;
    size_t n = strnlen(src, 16);
    if (n >= dst_len) n = dst_len - 1;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static inline int dh_macho_is_stub_section(const char *sect, uint32_t flags) {
    if ((flags & SECTION_TYPE) == S_SYMBOL_STUBS) return 1;
    if (!sect || !sect[0]) return 0;
    return !strcmp(sect, "__stubs") || !strcmp(sect, "__auth_stubs") ||
           !strcmp(sect, "__objc_stubs") || !strcmp(sect, "__stub_helper");
}

static inline int dh_macho_is_code_section(const char *sect, uint32_t flags) {
    if (dh_macho_is_stub_section(sect, flags)) return 1;
    if (flags & (S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS)) return 1;
    return sect && sect[0] && dh_macho_code_section(sect);
}

// 在所有已映射段（__TEXT/__DATA/__DATA_CONST/__LINKEDIT 等，跳过 __PAGEZERO）中查找地址所属段/节。
// 命中返回 1；若地址在段内但不在任何具体 section（如 Mach-O header/段间填充），sect_out 置空且仍返回 1。
static inline int dh_macho_find_address_section(
        const struct mach_header_64 *mh, intptr_t slide, uint64_t address,
        char *seg_out, size_t seg_len, char *sect_out, size_t sect_len,
        uint64_t *sect_start_out, uint64_t *sect_end_out,
        vm_prot_t *seg_prot_out, uint32_t *sect_flags_out, uint32_t *stub_size_out) {
    if (seg_out && seg_len) seg_out[0] = '\0';
    if (sect_out && sect_len) sect_out[0] = '\0';
    if (sect_start_out) *sect_start_out = 0;
    if (sect_end_out) *sect_end_out = 0;
    if (seg_prot_out) *seg_prot_out = 0;
    if (sect_flags_out) *sect_flags_out = 0;
    if (stub_size_out) *stub_size_out = 0;
    if (!mh || mh->magic != MH_MAGIC_64) return 0;

    const uint8_t *p = (const uint8_t *)(mh + 1), *end = p + mh->sizeofcmds;
    for (uint32_t i = 0; i < mh->ncmds; i++) {
        if ((size_t)(end - p) < sizeof(struct load_command)) return 0;
        const struct load_command *lc = (const struct load_command *)p;
        if (lc->cmdsize < sizeof(*lc) || lc->cmdsize > (size_t)(end - p)) return 0;
        if (lc->cmd == LC_SEGMENT_64 && lc->cmdsize >= sizeof(struct segment_command_64)) {
            const struct segment_command_64 *sg = (const struct segment_command_64 *)p;
            if ((sg->initprot & (VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE)) == 0 ||
                sg->vmsize == 0) {
                p += lc->cmdsize;
                continue;
            }
            uint64_t seg_start = sg->vmaddr + (uint64_t)slide;
            if (address >= seg_start && address - seg_start < sg->vmsize) {
                dh_macho_copy_name16(sg->segname, seg_out, seg_len);
                if (seg_prot_out) *seg_prot_out = sg->initprot;
                if (sect_start_out) *sect_start_out = seg_start;
                if (sect_end_out) *sect_end_out = seg_start + sg->vmsize;
                if (sg->nsects <= (lc->cmdsize - sizeof(*sg)) / sizeof(struct section_64)) {
                    const struct section_64 *sections = (const struct section_64 *)(sg + 1);
                    for (uint32_t j = 0; j < sg->nsects; j++) {
                        const struct section_64 *s = &sections[j];
                        if (!s->size || s->addr < sg->vmaddr || s->size > sg->vmsize ||
                            s->addr - sg->vmaddr > sg->vmsize - s->size) continue;
                        uint64_t s_start = s->addr + (uint64_t)slide;
                        if (address >= s_start && address - s_start < s->size) {
                            dh_macho_copy_name16(s->sectname, sect_out, sect_len);
                            if (sect_start_out) *sect_start_out = s_start;
                            if (sect_end_out) *sect_end_out = s_start + s->size;
                            if (sect_flags_out) *sect_flags_out = s->flags;
                            if (stub_size_out) *stub_size_out = s->reserved2;
                            return 1;
                        }
                    }
                }
                return 1;
            }
        }
        p += lc->cmdsize;
    }
    return 0;
}

#endif

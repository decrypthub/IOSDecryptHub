"""Unified ELF64 / Mach-O 64-bit ARM64 offline binary loader, PAC stripper & CFString indexer."""
from __future__ import annotations

import struct
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

try:
    from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs
except ImportError:  # pragma: no cover - optional in bare component runtime
    CS_ARCH_ARM64 = CS_MODE_ARM = Cs = None  # type: ignore[assignment]


def _make_arm64_cs():
    if Cs is None:
        raise RuntimeError(
            "ARM64 VMP binary analysis/disassembly requires 'capstone' "
            "(install with: pip install capstone unicorn pyelftools)"
        )
    return Cs(CS_ARCH_ARM64, CS_MODE_ARM)


def strip_arm64_pac(addr: int) -> int:
    """Strip ARM64e PAC / TBI upper tag bits from a 64-bit user-space pointer."""
    val = int(addr) & 0xFFFFFFFFFFFFFFFF
    if (val >> 48) == 0xFFFF:
        return val
    return val & 0x0000FFFFFFFFFFFF



_LINUX_ARM64_SYSCALLS: dict[int, str] = {
    17: "getcwd", 23: "dup", 24: "dup3", 25: "fcntl", 29: "ioctl",
    35: "unlinkat", 48: "faccessat", 49: "chdir", 56: "openat", 57: "close",
    59: "pipe2", 61: "getdents64", 62: "lseek", 63: "read", 64: "write",
    65: "readv", 66: "writev", 67: "pread64", 68: "pwrite64",
    78: "readlinkat", 79: "newfstatat", 80: "fstat", 93: "exit", 94: "exit_group",
    96: "set_tid_address", 98: "futex", 101: "nanosleep", 113: "clock_gettime",
    115: "clock_nanosleep", 117: "ptrace", 124: "sched_yield", 129: "kill",
    130: "tkill", 131: "tgkill", 134: "rt_sigaction", 135: "rt_sigprocmask",
    139: "rt_sigreturn", 160: "uname", 167: "prctl", 169: "gettimeofday",
    172: "getpid", 173: "getppid", 174: "getuid", 175: "geteuid", 176: "getgid",
    177: "getegid", 178: "gettid", 179: "sysinfo", 198: "socket", 203: "connect",
    206: "sendto", 207: "recvfrom", 214: "brk", 215: "munmap", 216: "mremap",
    220: "clone", 221: "execve", 222: "mmap", 226: "mprotect", 233: "madvise",
    240: "rt_tgsigqueueinfo", 260: "wait4", 261: "prlimit64", 270: "process_vm_readv",
    271: "process_vm_writev", 278: "getrandom", 279: "memfd_create", 291: "statx",
}

_DARWIN_ARM64_SYSCALLS: dict[int, str] = {
    1: "exit", 3: "read", 4: "write", 5: "open", 6: "close", 20: "getpid",
    24: "getuid", 26: "ptrace", 33: "access", 37: "kill", 46: "sigaction",
    73: "munmap", 74: "mprotect", 116: "gettimeofday", 197: "mmap",
    202: "sysctl", 286: "gettid", 338: "stat64", 339: "fstat64", 340: "lstat64",
    366: "bsdthread_register", 372: "thread_selfid", 396: "read_nocancel",
    397: "write_nocancel", 398: "open_nocancel", 399: "close_nocancel",
    463: "openat", 466: "faccessat",
}


def lookup_arm64_syscall_name(nr: int | None, *, darwin: bool = False) -> str | None:
    """Resolve an ARM64 Linux (`svc #0`) or Darwin (`svc #0x80`) syscall number to its symbolic name."""
    if nr is None:
        return None
    table = _DARWIN_ARM64_SYSCALLS if darwin else _LINUX_ARM64_SYSCALLS
    return table.get(int(nr))


@dataclass
class Segment:
    name: str
    vaddr: int
    memsz: int
    fileoff: int
    filesz: int
    readable: bool
    writable: bool
    executable: bool


@dataclass
class Section:
    name: str
    segment: str
    vaddr: int
    size: int
    fileoff: int
    executable: bool
    writable: bool


@dataclass
class LoadedImage:
    path: str
    fmt: str  # "elf" or "macho"
    data: bytes
    segments: list[Segment] = field(default_factory=list)
    sections: list[Section] = field(default_factory=list)
    symbols: dict[str, int] = field(default_factory=dict)
    addr_to_sym: dict[int, str] = field(default_factory=dict)
    imports: dict[int, str] = field(default_factory=dict)  # got/slot vaddr -> symbol
    import_addends: dict[int, int] = field(default_factory=dict)  # optional non-zero addend on bind slot
    relatives: dict[int, int] = field(default_factory=dict)  # R_AARCH64_RELATIVE / Mach-O rebase slot vaddr -> target VA

    def va_to_off(self, va: int) -> int | None:
        for s in self.sections:
            if s.size > 0 and s.vaddr <= va < s.vaddr + s.size:
                off = s.fileoff + (va - s.vaddr)
                if 0 <= off < len(self.data):
                    return off
        for seg in self.segments:
            if seg.filesz > 0 and seg.vaddr <= va < seg.vaddr + seg.filesz:
                off = seg.fileoff + (va - seg.vaddr)
                if 0 <= off < len(self.data):
                    return off
        return None

    def read_va(self, va: int, size: int) -> bytes | None:
        off = self.va_to_off(va)
        if off is None or off + size > len(self.data):
            return None
        return self.data[off:off + size]

    def section_of(self, va: int) -> Section | None:
        for s in self.sections:
            if s.size > 0 and s.vaddr <= va < s.vaddr + s.size:
                return s
        return None

    def is_exec(self, va: int) -> bool:
        sec = self.section_of(va)
        if sec is not None:
            return sec.executable
        for seg in self.segments:
            if seg.vaddr <= va < seg.vaddr + seg.memsz:
                return seg.executable
        return False

    def exec_sections(self) -> list[Section]:
        res = [s for s in self.sections if s.executable and s.size > 0 and s.name not in {".plt", "__stubs", "__auth_stubs", "__objc_stubs"}]
        if res:
            return res
        return [
            Section(seg.name, seg.name, seg.vaddr, seg.filesz, seg.fileoff, True, seg.writable)
            for seg in self.segments
            if seg.executable and seg.filesz > 0
        ]

    def ro_sections(self) -> list[Section]:
        res = [
            s for s in self.sections
            if not s.executable and s.size > 0 and (not s.writable or s.segment == "__DATA_CONST")
        ]
        if res:
            return res
        return [
            Section(seg.name, seg.name, seg.vaddr, seg.filesz, seg.fileoff, False, False)
            for seg in self.segments
            if not seg.executable and not seg.writable and seg.filesz > 0
        ]


def _load_elf(path: Path, data: bytes) -> LoadedImage:
    from elftools.elf.elffile import ELFFile
    from elftools.elf.relocation import RelocationSection
    from elftools.elf.sections import SymbolTableSection
    import io

    img = LoadedImage(path=str(path), fmt="elf", data=data)
    elf = ELFFile(io.BytesIO(data))
    for seg in elf.iter_segments():
        if seg["p_type"] != "PT_LOAD":
            continue
        flags = int(seg["p_flags"])
        img.segments.append(Segment(
            name=f"PT_LOAD_{seg['p_vaddr']:#x}",
            vaddr=int(seg["p_vaddr"]),
            memsz=int(seg["p_memsz"]),
            fileoff=int(seg["p_offset"]),
            filesz=int(seg["p_filesz"]),
            readable=bool(flags & 4),
            writable=bool(flags & 2),
            executable=bool(flags & 1),
        ))
    for sec in elf.iter_sections():
        sh_flags = int(sec["sh_flags"])
        sh_addr = int(sec["sh_addr"])
        sh_size = int(sec["sh_size"])
        sh_off = int(sec["sh_offset"])
        if sec["sh_type"] != "SHT_NOBITS" and sh_size > 0 and sh_addr > 0:
            img.sections.append(Section(
                name=sec.name,
                segment="",
                vaddr=sh_addr,
                size=sh_size,
                fileoff=sh_off,
                executable=bool(sh_flags & 0x4),
                writable=bool(sh_flags & 0x1),
            ))
        if isinstance(sec, SymbolTableSection):
            for sym in sec.iter_symbols():
                val = int(sym["st_value"])
                if sym.name and val > 0:
                    img.symbols[sym.name] = val
                    img.addr_to_sym.setdefault(val, sym.name)
        if isinstance(sec, RelocationSection):
            symtab = elf.get_section(sec["sh_link"])
            for rel in sec.iter_relocations():
                r_type = rel["r_info_type"]
                r_off = int(rel["r_offset"])
                if r_type == 1027 and rel.is_RELA():  # R_AARCH64_RELATIVE
                    r_add = int(rel["r_addend"])
                    if r_add > 0:
                        img.relatives[r_off] = r_add
                    continue
                if isinstance(symtab, SymbolTableSection):
                    si = rel["r_info_sym"]
                    if si:
                        sym = symtab.get_symbol(si)
                        if sym and sym.name:
                            img.imports[r_off] = sym.name
    return img


def _load_macho(path: Path, data: bytes) -> LoadedImage:
    # Handle fat/universal binary by selecting arm64 slice (CPU_TYPE_ARM64 = 0x0100000c)
    magic = struct.unpack_from(">I", data, 0)[0]
    slice_off = 0
    slice_data = data
    if magic in (0xCAFEBABE, 0xCAFEBABF):
        nfat = struct.unpack_from(">I", data, 4)[0]
        for i in range(nfat):
            if magic == 0xCAFEBABE:
                cputype, _sub, off, sz, _align = struct.unpack_from(">IIIII", data, 8 + i * 20)
            else:
                cputype, _sub, off, sz, _align, _res = struct.unpack_from(">IIQQII", data, 8 + i * 32)
            if cputype == 0x0100000C:
                slice_off = off
                slice_data = data[off:off + sz]
                break

    mh_magic = struct.unpack_from("<I", slice_data, 0)[0]
    if mh_magic != 0xFEEDFACF:
        raise ValueError(f"Unsupported Mach-O magic: {mh_magic:#x}")

    _cputype, _cpusub, _filetype, ncmds, _sizeofcmds, _flags, _res = struct.unpack_from("<7I", slice_data, 4)
    img = LoadedImage(path=str(path), fmt="macho", data=slice_data)

    pos = 32
    symtab_cmd = None
    chained_fixups_cmd = None
    raw_segments: list[tuple[str, int, int, int]] = []
    text_base = 0
    for _ in range(ncmds):
        if pos + 8 > len(slice_data):
            break
        cmd, cmdsize = struct.unpack_from("<II", slice_data, pos)
        if cmdsize < 8 or pos + cmdsize > len(slice_data):
            break
        if cmd == 0x19:  # LC_SEGMENT_64
            segname = slice_data[pos + 8:pos + 24].split(b"\x00", 1)[0].decode("ascii", "replace")
            vmaddr, vmsize, fileoff, filesize, _maxprot, initprot, nsects, _sflags = struct.unpack_from(
                "<QQQQIIII", slice_data, pos + 24
            )
            raw_segments.append((segname, vmaddr, fileoff, filesize))
            if segname == "__TEXT":
                text_base = vmaddr
            if segname == "__PAGEZERO" or (initprot == 0 and filesize == 0 and nsects == 0):
                pos += cmdsize
                continue
            img.segments.append(Segment(
                name=segname,
                vaddr=vmaddr,
                memsz=vmsize,
                fileoff=fileoff,
                filesz=filesize,
                readable=bool(initprot & 1),
                writable=bool(initprot & 2),
                executable=bool(initprot & 4),
            ))
            spos = pos + 72
            for _si in range(nsects):
                sectname = slice_data[spos:spos + 16].split(b"\x00", 1)[0].decode("ascii", "replace")
                s_segname = slice_data[spos + 16:spos + 32].split(b"\x00", 1)[0].decode("ascii", "replace")
                s_addr, s_size, s_off, _align, _reloff, _nreloc, s_flags = struct.unpack_from(
                    "<QQIIIII", slice_data, spos + 32
                )
                is_exec = bool(s_flags & 0x80000400) or sectname in {
                    "__text", "__stubs", "__auth_stubs", "__objc_stubs", "__stub_helper"
                }
                is_wr = bool(initprot & 2) and s_segname != "__DATA_CONST"
                img.sections.append(Section(
                    name=sectname,
                    segment=s_segname,
                    vaddr=s_addr,
                    size=s_size,
                    fileoff=s_off,
                    executable=is_exec,
                    writable=is_wr,
                ))
                spos += 80
        elif cmd == 0x2:  # LC_SYMTAB
            symtab_cmd = struct.unpack_from("<IIII", slice_data, pos + 8)
        elif cmd == 0x80000034 and cmdsize >= 16:  # LC_DYLD_CHAINED_FIXUPS
            chained_fixups_cmd = struct.unpack_from("<II", slice_data, pos + 8)
        pos += cmdsize

    if symtab_cmd:
        symoff, nsyms, stroff, strsize = symtab_cmd
        strtab = slice_data[stroff:stroff + strsize]
        for i in range(min(nsyms, 500000)):
            n_strx, n_type, _n_sect, _n_desc, n_value = struct.unpack_from("<IBBHQ", slice_data, symoff + i * 16)
            if n_value > 0 and (n_type & 0x0E) == 0x0E and n_strx < len(strtab):
                end = strtab.find(b"\x00", n_strx)
                if end > n_strx:
                    name = strtab[n_strx:end].decode("utf-8", "replace")
                    img.symbols[name] = n_value
                    img.addr_to_sym.setdefault(n_value, name)
    if chained_fixups_cmd:
        _parse_macho_chained_fixups(
            slice_data,
            chained_fixups_cmd[0],
            chained_fixups_cmd[1],
            raw_segments,
            text_base,
            img,
        )
    _ = slice_off
    return img


def _parse_macho_chained_fixups(
    slice_data: bytes,
    dataoff: int,
    datasize: int,
    raw_segments: list[tuple[str, int, int, int]],
    text_base: int,
    img: LoadedImage,
) -> None:
    """Decode LC_DYLD_CHAINED_FIXUPS binds and rebases into `img.imports` and `img.relatives`."""
    if datasize < 28 or dataoff + datasize > len(slice_data):
        return
    fixups_ver, starts_off, imports_off, symbols_off, imports_cnt, imports_fmt, symbols_fmt = struct.unpack_from(
        "<7I", slice_data, dataoff
    )
    if fixups_ver != 0:
        return
    sym_start = dataoff + symbols_off
    sym_end = dataoff + datasize
    if sym_start > sym_end:
        return
    sym_raw = slice_data[sym_start:sym_end]
    if symbols_fmt == 1:
        try:
            sym_blob = zlib.decompress(sym_raw)
        except Exception:
            return
    elif symbols_fmt == 0:
        sym_blob = sym_raw
    else:
        return

    def _read_sym(off: int) -> str:
        if off < 0 or off >= len(sym_blob):
            return ""
        end = sym_blob.find(b"\x00", off)
        if end < 0:
            end = len(sym_blob)
        return sym_blob[off:end].decode("utf-8", "replace")

    imp_pos = dataoff + imports_off
    imports_list: list[tuple[str, int]] = []
    cnt = min(imports_cnt, 200000)
    if imports_fmt == 1:  # DYLD_CHAINED_IMPORT
        if imp_pos + cnt * 4 > len(slice_data):
            return
        for i in range(cnt):
            w = struct.unpack_from("<I", slice_data, imp_pos + i * 4)[0]
            imports_list.append((_read_sym((w >> 9) & 0x7FFFFF), 0))
    elif imports_fmt == 2:  # DYLD_CHAINED_IMPORT_ADDEND
        if imp_pos + cnt * 8 > len(slice_data):
            return
        for i in range(cnt):
            w, addend = struct.unpack_from("<Ii", slice_data, imp_pos + i * 8)
            imports_list.append((_read_sym((w >> 9) & 0x7FFFFF), int(addend)))
    elif imports_fmt == 3:  # DYLD_CHAINED_IMPORT_ADDEND64
        if imp_pos + cnt * 16 > len(slice_data):
            return
        for i in range(cnt):
            w, addend = struct.unpack_from("<Qq", slice_data, imp_pos + i * 16)
            imports_list.append((_read_sym((w >> 32) & 0xFFFFFFFF), int(addend)))
    else:
        return

    starts_base = dataoff + starts_off
    if starts_base + 4 > len(slice_data):
        return
    seg_count = struct.unpack_from("<I", slice_data, starts_base)[0]
    for si in range(min(seg_count, 256)):
        if starts_base + 4 + (si + 1) * 4 > len(slice_data):
            break
        seg_info_rel = struct.unpack_from("<I", slice_data, starts_base + 4 + si * 4)[0]
        if seg_info_rel == 0:
            continue
        seg_info_pos = starts_base + seg_info_rel
        if seg_info_pos + 22 > len(slice_data):
            continue
        _info_sz, page_size, ptr_fmt, seg_offset, _max_valid, page_count = struct.unpack_from(
            "<IHHQIH", slice_data, seg_info_pos
        )
        if page_size == 0 or page_count == 0:
            continue
        if si < len(raw_segments):
            _sname, seg_vmaddr, seg_fileoff, _seg_filesz = raw_segments[si]
        else:
            seg_vmaddr = text_base + seg_offset
            seg_fileoff = seg_offset
        starts_arr_pos = seg_info_pos + 22
        if starts_arr_pos + page_count * 2 > len(slice_data):
            continue
        for pi in range(page_count):
            ps = struct.unpack_from("<H", slice_data, starts_arr_pos + pi * 2)[0]
            if ps == 0xFFFF:  # DYLD_CHAINED_PTR_START_NONE
                continue
            chain_starts: list[int] = []
            if ps & 0x8000:  # DYLD_CHAINED_PTR_START_MULTI
                ov_idx = ps & 0x7FFF
                for _ in range(1024):
                    ov_pos = starts_arr_pos + ov_idx * 2
                    if ov_pos + 2 > len(slice_data):
                        break
                    sub = struct.unpack_from("<H", slice_data, ov_pos)[0]
                    chain_starts.append(sub & 0x7FFF)
                    if sub & 0x8000:  # DYLD_CHAINED_PTR_START_LAST
                        break
                    ov_idx += 1
            else:
                chain_starts.append(ps)
            page_file_base = seg_fileoff + pi * page_size
            page_vm_base = seg_vmaddr + pi * page_size
            max_steps = (page_size // 4) + 1
            for start_off in chain_starts:
                cur_off = start_off
                for _ in range(max_steps):
                    file_pos = page_file_base + cur_off
                    slot_va = page_vm_base + cur_off
                    if file_pos + 8 > len(slice_data):
                        break
                    raw = struct.unpack_from("<Q", slice_data, file_pos)[0]
                    if ptr_fmt in (2, 6):  # DYLD_CHAINED_PTR_64 / DYLD_CHAINED_PTR_64_OFFSET
                        is_bind = (raw >> 63) & 1
                        step = ((raw >> 51) & 0xFFF) * 4
                        if is_bind:
                            ordinal = raw & 0xFFFFFF
                            inline_addend = (raw >> 24) & 0xFF
                            if ordinal < len(imports_list):
                                sym_name, sym_addend = imports_list[ordinal]
                                if sym_name:
                                    img.imports[slot_va] = sym_name
                                    tot_add = sym_addend + inline_addend
                                    if tot_add:
                                        img.import_addends[slot_va] = tot_add
                        else:
                            target = raw & 0xFFFFFFFFF
                            high8 = (raw >> 36) & 0xFF
                            base_va = (text_base + target) if ptr_fmt == 6 else target
                            img.relatives[slot_va] = base_va | (high8 << 56)
                    elif ptr_fmt in (1, 7, 12):  # DYLD_CHAINED_PTR_ARM64E / _USERLAND / _USERLAND24
                        is_auth = (raw >> 63) & 1
                        is_bind = (raw >> 62) & 1
                        step = ((raw >> 51) & 0x7FF) * 8
                        if is_bind:
                            ordinal = (raw & 0xFFFFFF) if ptr_fmt == 12 else (raw & 0xFFFF)
                            inline_addend = 0
                            if not is_auth:
                                a19 = (raw >> 32) & 0x7FFFF
                                inline_addend = a19 - (1 << 19) if (a19 & (1 << 18)) else a19
                            if ordinal < len(imports_list):
                                sym_name, sym_addend = imports_list[ordinal]
                                if sym_name:
                                    img.imports[slot_va] = sym_name
                                    tot_add = sym_addend + inline_addend
                                    if tot_add:
                                        img.import_addends[slot_va] = tot_add
                        else:
                            if is_auth:
                                img.relatives[slot_va] = text_base + (raw & 0xFFFFFFFF)
                            else:
                                target = raw & 0x7FFFFFFFFFF
                                high8 = (raw >> 43) & 0xFF
                                base_va = (text_base + target) if ptr_fmt in (7, 12) else target
                                img.relatives[slot_va] = base_va | (high8 << 56)
                    else:
                        break
                    if step == 0:
                        break
                    cur_off += step


def load_binary(path: str | Path) -> LoadedImage:
    p = Path(path).expanduser()
    data = p.read_bytes()
    if data[:4] == b"\x7fELF":
        return _load_elf(p, data)
    return _load_macho(p, data)


# ---------------------------------------------------------------------------
# Mach-O ObjC / CFString Offline Indexer (automates Meituan method_index + cfstr_map)
# ---------------------------------------------------------------------------
def decode_chained_ptr(raw_u64: int, image_base: int = 0x100000000) -> int:
    """Decode arm64e/arm64 chained fixup rebase pointer when bit63 == 0."""
    if raw_u64 == 0:
        return 0
    if raw_u64 & (1 << 63):
        return 0  # bind, not rebase
    if raw_u64 >= image_base and raw_u64 < (image_base + 0x100000000):
        return raw_u64
    return image_base + (raw_u64 & 0xFFFFFFFFF)


def index_macho_cfstrings(img: LoadedImage, *, limit: int = 50000) -> list[dict[str, Any]]:
    """Fast offline index of Mach-O __cfstring entries (va -> text)."""
    if img.fmt != "macho":
        return []
    sec = next((s for s in img.sections if s.name == "__cfstring"), None)
    if sec is None:
        return []
    text_seg = next((s for s in img.segments if s.name == "__TEXT"), None)
    text_base = text_seg.vaddr if text_seg is not None else 0x100000000
    out: list[dict[str, Any]] = []
    # Each CFConstantString is 32 bytes: [isa, flags, data_ptr, length]
    count = min(sec.size // 32, limit)
    for i in range(count):
        va = sec.vaddr + i * 32
        off = sec.fileoff + i * 32
        if off + 32 > len(img.data):
            break
        _isa, flags, raw_ptr, length = struct.unpack_from("<QQQQ", img.data, off)
        if length > 4096:
            continue
        str_va = img.relatives.get(va + 16) or decode_chained_ptr(raw_ptr, image_base=text_base)
        is_utf16 = bool(flags & 0x10)
        byte_len = int(length) * (2 if is_utf16 else 1)
        raw_s = img.read_va(str_va, byte_len) if str_va else None
        if raw_s is None:
            continue
        try:
            text = raw_s.decode("utf-16-le" if is_utf16 else "utf-8", errors="replace")
        except Exception:
            continue
        out.append({"cfstrVa": hex(va), "strVa": hex(str_va), "len": int(length), "text": text})
    return out

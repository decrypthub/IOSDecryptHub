"""PC-side High-Speed Offline Binary Indexer & VMP Static Analyzer (ELF + Mach-O ARM64).

Designed for complex VMP targets (e.g., 140MB Mach-O binaries, stripped Android .so) where
on-device linear scanning is too slow or unsafe.

Capabilities:
- Unified ELF64 / Mach-O 64-bit ARM64 loader (segments, sections, symbols, relocations,
  Mach-O chained fixups, __objc_methlist 12-byte relative method lists, __cfstring)
- Automatic detection & BFS devirtualization of ARM64 `x30`-relative inline jump-table
  dispatchers (`ldr wN, [x30, wM, uxtw #2]; add x30, x30, wN, uxtw; ret`)
- Computed-goto indirect branch (`br xN`) VMP dispatcher & direct `svc #0` syscall scanning
- Static crypto primitive & white-box LUT discovery (AES S-box, OpenSSL T-table, SHA-256 K,
  SHA-1/256 IVs, ARMv8 crypto instruction clusters, high-entropy 4KB-256KB LUT candidates)
"""
from __future__ import annotations

import hashlib
import json
import math
import sqlite3
import struct
from collections import deque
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

# ---------------------------------------------------------------------------
# Known cryptographic signatures
# ---------------------------------------------------------------------------
_AES_SBOX_HEAD = bytes.fromhex("637c777bf26b6fc53001672bfed7ab76")
_AES_INV_SBOX_HEAD = bytes.fromhex("52096ad53036a538bf40a39e81f3d7fb")
_OPENSSL_AES_TTABLE = bytes.fromhex("a56363c6847c7cf8")
_SHA256_K_LE = struct.pack("<4I", 0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5)
_SHA256_K_BE = struct.pack(">4I", 0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5)
_SHA256_IV_LE = struct.pack("<4I", 0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A)
_SHA1_IV_LE = struct.pack("<5I", 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0)
_BASE64_STD = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

_ARMV8_CRYPTO_MNEMS = {
    "aese", "aesd", "aesmc", "aesimc",
    "sha1c", "sha1p", "sha1m", "sha1h", "sha1su0", "sha1su1",
    "sha256h", "sha256h2", "sha256su0", "sha256su1",
    "pmull", "pmull2",
}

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
    relatives: dict[int, int] = field(default_factory=dict)  # R_AARCH64_RELATIVE slot vaddr -> target addend VA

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
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", slice_data, pos)
        if cmd == 0x19:  # LC_SEGMENT_64
            segname = slice_data[pos + 8:pos + 24].split(b"\x00", 1)[0].decode("ascii", "replace")
            vmaddr, vmsize, fileoff, filesize, _maxprot, initprot, nsects, _sflags = struct.unpack_from(
                "<QQQQIIII", slice_data, pos + 24
            )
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
    _ = slice_off
    return img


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
    out: list[dict[str, Any]] = []
    # Each CFConstantString is 32 bytes: [isa, flags, data_ptr, length]
    count = min(sec.size // 32, limit)
    for i in range(count):
        va = sec.vaddr + i * 32
        off = sec.fileoff + i * 32
        _isa, flags, raw_ptr, length = struct.unpack_from("<QQQQ", img.data, off)
        if length > 4096:
            continue
        str_va = decode_chained_ptr(raw_ptr)
        raw_s = img.read_va(str_va, int(length)) if str_va else None
        if raw_s is None:
            continue
        is_utf16 = bool(flags & 0x10)
        try:
            text = raw_s.decode("utf-16-le" if is_utf16 else "utf-8", errors="replace")
        except Exception:
            continue
        out.append({"cfstrVa": hex(va), "strVa": hex(str_va), "len": int(length), "text": text})
    return out


# ---------------------------------------------------------------------------
# ARM64 x30-Relative Inline Jump-Table Dispatcher Detector & BFS Devirtualizer
# ---------------------------------------------------------------------------
def _decode_arm64_bl_target(insn_word: int, pc: int) -> int | None:
    if (insn_word & 0xFC000000) != 0x94000000:
        return None
    imm26 = insn_word & 0x03FFFFFF
    if imm26 & (1 << 25):
        imm26 -= (1 << 26)
    return pc + (imm26 << 2)


def _decode_arm64_b_target(insn_word: int, pc: int) -> int | None:
    if (insn_word & 0xFC000000) != 0x14000000:
        return None
    imm26 = insn_word & 0x03FFFFFF
    if imm26 & (1 << 25):
        imm26 -= (1 << 26)
    return pc + (imm26 << 2)


def detect_x30_dispatchers(img: LoadedImage) -> list[dict[str, Any]]:
    """Detect Meituan-style ARM64 `x30`-relative inline jump-table dispatchers:
        ldr wN, [x30, wM, uxtw #2]
        add x30, x30, wN, uxtw
        ...
        ret
    and automatically discover every `bl <dispatcher>` site and its inline u32 offset table.
    """
    md = _make_arm64_cs()
    found: list[dict[str, Any]] = []
    seen_disp: set[int] = set()

    for sec in img.exec_sections():
        raw = img.data[sec.fileoff:sec.fileoff + sec.size]
        # Fast pre-scan over 32-bit words for `add x30, x30, wN, uxtw` (encoding: 0x8b2043de | (Rm << 16))
        # ARM64 ADD (extended register, 64-bit): sf=1 op=0 S=0 01011 opt=00 1 Rm option=010(uxtw) imm3=000 Rn=30 Rd=30
        # => 1 0 0 01011 00 1 Rm[4:0] 010 000 11110 11110 = 0x8b2043de (mask ~0x001f0000)
        for off in range(4, len(raw) - 8, 4):
            w = struct.unpack_from("<I", raw, off)[0]
            if (w & 0xFFE0FFFF) != 0x8B2043DE:
                continue
            rm = (w >> 16) & 0x1F
            # Check previous instruction is `ldr w<rm>, [x30, w?, uxtw #2]`
            prev = struct.unpack_from("<I", raw, off - 4)[0]
            # LDR (register, 32-bit): 10 111 0 00 01 1 Rm[4:0] option=010(uxtw) S=1 10 Rn=30 Rt
            if (prev & 0xFFE0FFE0) != 0xB8605BC0:
                continue
            rt = prev & 0x1F
            if rt != rm:
                continue
            # Check `ret` (0xd65f03c0) within next 3 instructions
            has_ret = False
            for k in range(1, 5):
                if off + k * 4 + 4 <= len(raw):
                    nw = struct.unpack_from("<I", raw, off + k * 4)[0]
                    if nw == 0xD65F03C0:
                        has_ret = True
                        break
            if not has_ret:
                continue
            # Entry may have 1-2 prologue insns (e.g. `stp x0, x1, [sp, #-16]!`) before `ldr`
            entry_off = off - 4
            if entry_off >= 4:
                pre2 = struct.unpack_from("<I", raw, entry_off - 4)[0]
                # `stp x?, x?, [sp, #-imm]!` -> (pre2 & 0xFFC003E0) == 0xA98003E0
                if (pre2 & 0xFFC003E0) == 0xA98003E0:
                    entry_off -= 4
            disp_va = sec.vaddr + entry_off
            if disp_va in seen_disp:
                continue
            seen_disp.add(disp_va)
            insns = [f"{i.address:#x}: {i.mnemonic} {i.op_str}".strip() for i in md.disasm(raw[entry_off:off + 16], disp_va)]
            found.append({
                "dispatcherVa": hex(disp_va),
                "symbol": img.addr_to_sym.get(disp_va),
                "section": sec.name,
                "idxReg": f"w{(prev >> 16) & 0x1F}",
                "offsetReg": f"w{rm}",
                "disasm": insns[:6],
                "callSites": [],
            })

    if not found:
        return []

    disp_map = {int(d["dispatcherVa"], 16): d for d in found}
    disp_sym_to_va = {d["symbol"]: int(d["dispatcherVa"], 16) for d in found if d.get("symbol")}

    # Resolve 1-hop PLT / stub entries pointing to any detected x30 dispatcher (common in ELF .so)
    plt_to_disp: dict[int, int] = {}
    for sec in img.sections:
        if not sec.executable or sec.size < 16 or sec.name not in {".plt", "__stubs", "__auth_stubs"}:
            continue
        raw = img.data[sec.fileoff:sec.fileoff + sec.size]
        for off in range(0, len(raw) - 12, 4):
            w0 = struct.unpack_from("<I", raw, off)[0]
            # ADRP x16, #page: (w0 & 0x9F00001F) == 0x90000010
            if (w0 & 0x9F00001F) != 0x90000010:
                continue
            w1 = struct.unpack_from("<I", raw, off + 4)[0]
            # LDR x17, [x16, #uimm12*8]: (w1 & 0xFFC003FF) == 0xF9400211
            if (w1 & 0xFFC003FF) != 0xF9400211:
                continue
            stub_va = sec.vaddr + off
            immlo = (w0 >> 29) & 3
            immhi = (w0 >> 5) & 0x7FFFF
            imm = (immhi << 2) | immlo
            if imm & (1 << 20):
                imm -= (1 << 21)
            page = (stub_va & ~0xFFF) + (imm << 12)
            uimm12 = ((w1 >> 10) & 0xFFF) * 8
            got_va = page + uimm12
            sym = img.imports.get(got_va)
            if sym and sym in disp_sym_to_va:
                plt_to_disp[stub_va] = disp_sym_to_va[sym]

    # Scan all executable sections for `bl <dispatcherVa>` or `bl <dispatcher@plt>`
    for sec in img.exec_sections():
        raw = img.data[sec.fileoff:sec.fileoff + sec.size]
        for off in range(0, len(raw) - 4, 4):
            w = struct.unpack_from("<I", raw, off)[0]
            pc = sec.vaddr + off
            tgt = _decode_arm64_bl_target(w, pc)
            if tgt is None:
                continue
            real_disp = tgt if tgt in disp_map else plt_to_disp.get(tgt)
            if real_disp is not None:
                site = devirt_x30_site(img, pc, real_disp)
                if tgt != real_disp:
                    site["viaPltVa"] = hex(tgt)
                disp_map[real_disp]["callSites"].append(site)

    return found


def devirt_x30_site(img: LoadedImage, bl_va: int, dispatcher_va: int, *, max_states: int = 512) -> dict[str, Any]:
    """Extract inline u32 state table at `bl_va + 4` and BFS-recover reachable state blocks."""
    md = _make_arm64_cs()
    table_va = bl_va + 4
    table_off = img.va_to_off(table_va)
    sec = img.section_of(table_va)
    if table_off is None or sec is None:
        return {"blVa": hex(bl_va), "tableVa": hex(table_va), "states": {}, "blocks": []}

    # Read consecutive valid inline u32 relative offsets until hitting the first target or invalid entry
    states: dict[int, int] = {}
    first_target: int | None = None
    for idx in range(max_states):
        entry_va = table_va + idx * 4
        if first_target is not None and entry_va >= first_target:
            break
        o = table_off + idx * 4
        if o + 4 > len(img.data):
            break
        rel = struct.unpack_from("<I", img.data, o)[0]
        if rel == 0 or rel > 0x02000000 or (rel & 3) != 0:
            break
        tgt = table_va + rel
        if not (sec.vaddr <= tgt < sec.vaddr + sec.size):
            break
        probe = img.read_va(tgt, 4)
        if not probe:
            break
        dis = list(md.disasm(probe, tgt))
        if not dis or dis[0].mnemonic == "udf":
            break
        states[idx] = tgt
        if first_target is None or tgt < first_target:
            first_target = tgt

    # Detect initial state set immediately before `bl_va`
    start_state: int | None = None
    pre_bytes = img.read_va(bl_va - 16, 16)
    if pre_bytes:
        for ins in md.disasm(pre_bytes, bl_va - 16):
            if ins.mnemonic == "mov" and (ins.op_str.startswith("x0, #") or ins.op_str.startswith("w0, #")):
                try:
                    start_state = int(ins.op_str.split("#", 1)[1], 0)
                except ValueError:
                    pass
            elif ins.mnemonic == "ldr" and ins.op_str.startswith("w0, #"):
                try:
                    lit_va = int(ins.op_str.split("#", 1)[1], 0)
                    lb = img.read_va(lit_va, 4)
                    if lb:
                        start_state = struct.unpack("<I", lb)[0]
                except ValueError:
                    pass

    # BFS over state blocks
    blocks: list[dict[str, Any]] = []
    visited: set[int] = set()
    q: deque[int] = deque()
    if start_state is not None and start_state in states:
        q.append(states[start_state])
    for st_idx in sorted(states):
        if states[st_idx] not in q:
            q.append(states[st_idx])

    addr_to_states: dict[int, list[int]] = {}
    for st_idx, tgt in states.items():
        addr_to_states.setdefault(tgt, []).append(st_idx)

    while q and len(blocks) < 256:
        va = q.popleft()
        if va in visited:
            continue
        visited.add(va)
        code = img.read_va(va, 400)
        if not code:
            continue
        ins_list = []
        next_state: int | None = None
        tail_kind = "fallthrough"
        tail_target: int | None = None
        calls: list[str] = []

        for ins in md.disasm(code, va):
            ins_list.append(f"{ins.address:#x}: {ins.mnemonic} {ins.op_str}".strip())
            if ins.mnemonic == "mov" and (ins.op_str.startswith("x0, #") or ins.op_str.startswith("w0, #")):
                try:
                    next_state = int(ins.op_str.split("#", 1)[1], 0)
                except ValueError:
                    pass
            elif ins.mnemonic == "bl":
                try:
                    ct = int(ins.op_str.lstrip("#"), 0)
                    calls.append(img.addr_to_sym.get(ct) or hex(ct))
                except ValueError:
                    calls.append(ins.op_str)
            elif ins.mnemonic == "blr":
                calls.append(f"blr {ins.op_str}")
            elif ins.mnemonic == "b":
                try:
                    bt = int(ins.op_str.lstrip("#"), 0)
                    if bt == bl_va:
                        tail_kind = "dispatch"
                        tail_target = bt
                    else:
                        tail_kind = "branch"
                        tail_target = bt
                        if bt not in visited and img.is_exec(bt):
                            q.append(bt)
                except ValueError:
                    tail_kind = "branch"
                break
            elif ins.mnemonic in {"ret", "retaa", "retab"}:
                tail_kind = "ret"
                break
            if len(ins_list) >= 80:
                break

        blocks.append({
            "va": hex(va),
            "stateIds": addr_to_states.get(va, []),
            "insnCount": len(ins_list),
            "tail": tail_kind,
            "nextState": next_state,
            "calls": calls,
            "disasmPreview": ins_list[:16],
        })

    return {
        "blVa": hex(bl_va),
        "dispatcherVa": hex(dispatcher_va),
        "tableVa": hex(table_va),
        "startState": start_state,
        "stateCount": len(states),
        "states": {str(k): hex(v) for k, v in sorted(states.items())},
        "blocks": blocks,
    }


# ---------------------------------------------------------------------------
# General VMP Patterns, Direct Syscalls, and Crypto / White-Box LUT Scanner
# ---------------------------------------------------------------------------
def _shannon_entropy(buf: bytes) -> float:
    if not buf:
        return 0.0
    counts = [0] * 256
    for b in buf:
        counts[b] += 1
    n = float(len(buf))
    ent = 0.0
    for c in counts:
        if c:
            p = c / n
            ent -= p * math.log2(p)
    return ent


def scan_indirect_and_syscalls(img: LoadedImage, *, max_hits: int = 128) -> dict[str, Any]:
    """Scan executable sections for `br xN`/`braa*` indirect dispatchers, `svc #0` direct syscalls,
    ARM64e PAC usage, and ARMv8 hardware crypto instruction clusters.
    """
    md = _make_arm64_cs()
    br_sites: list[dict[str, Any]] = []
    svc_sites: list[dict[str, Any]] = []
    crypto_clusters: dict[int, int] = {}
    pac_fn_count = 0

    for sec in img.exec_sections():
        raw = img.data[sec.fileoff:sec.fileoff + sec.size]
        for off in range(0, len(raw) - 4, 4):
            w = struct.unpack_from("<I", raw, off)[0]
            va = sec.vaddr + off
            # ARM64e `pacibsp` (0xd503237f) / `paciasp` (0xd503233f)
            if w in (0xD503237F, 0xD503233F):
                pac_fn_count += 1
                continue
            # ARM64 `svc #0`: 0xd4000001 (Linux/Android) or `svc #0x80`: 0xd4001001 (Darwin/iOS)
            if w in (0xD4000001, 0xD4001001) and len(svc_sites) < max_hits:
                nr_guess = None
                lo = max(0, off - 24)
                pre = list(md.disasm(raw[lo:off + 4], sec.vaddr + lo))
                for ins in reversed(pre[:-1]):
                    if ins.mnemonic == "mov" and (ins.op_str.startswith("x8, #") or ins.op_str.startswith("w8, #") or ins.op_str.startswith("x16, #") or ins.op_str.startswith("w16, #")):
                        try:
                            nr_guess = int(ins.op_str.split("#", 1)[1], 0)
                            break
                        except ValueError:
                            pass
                svc_sites.append({
                    "va": hex(va),
                    "section": sec.name,
                    "svcImm": 0x80 if w == 0xD4001001 else 0,
                    "syscallNr": nr_guess,
                    "syscallName": lookup_arm64_syscall_name(nr_guess, darwin=(w == 0xD4001001)),
                    "context": [f"{i.address:#x}: {i.mnemonic} {i.op_str}" for i in pre[-4:]],
                })
            # ARM64 `br xN`: (w & 0xFFFFFC1F) == 0xD61F0000
            # ARM64e `braaz`/`brabz`: (w & 0xFFFFFC1F) in (0xD61F081F, 0xD61F0C1F)
            # ARM64e `braa`/`brab`: (w & 0xFFFFFC00) in (0xD71F0800, 0xD71F0C00)
            elif (
                (w & 0xFFFFFC1F) == 0xD61F0000
                or (w & 0xFFFFFC1F) in (0xD61F081F, 0xD61F0C1F)
                or (w & 0xFFFFFC00) in (0xD71F0800, 0xD71F0C00)
            ) and len(br_sites) < max_hits:
                rn = (w >> 5) & 0x1F
                if rn not in (16, 17):  # skip PLT/linker veneers
                    lo = max(0, off - 16)
                    pre = [f"{i.address:#x}: {i.mnemonic} {i.op_str}" for i in md.disasm(raw[lo:off + 4], sec.vaddr + lo)]
                    is_pac = (w & 0xFFFFFC1F) != 0xD61F0000
                    br_sites.append({
                        "va": hex(va),
                        "section": sec.name,
                        "reg": f"x{rn}",
                        "pac": is_pac,
                        "context": pre,
                    })
            # ARMv8 crypto extension instructions (AESE/AESD/AESMC/AESIMC/SHA1*/SHA256*/PMULL)
            elif (w & 0xFF3E0C00) in (0x4E280800, 0x5E280800) or (w & 0xFF208C00) == 0x5E000000:
                dis = list(md.disasm(raw[off:off + 4], va))
                if dis and dis[0].mnemonic in _ARMV8_CRYPTO_MNEMS:
                    bucket = va & ~0xFFF
                    crypto_clusters[bucket] = crypto_clusters.get(bucket, 0) + 1

    return {
        "indirectBranches": br_sites,
        "directSyscalls": svc_sites,
        "pacFunctionCount": pac_fn_count,
        "armv8CryptoPages": [
            {"page": hex(p), "cryptoInsns": c}
            for p, c in sorted(crypto_clusters.items(), key=lambda kv: -kv[1])[:16]
        ],
    }


def scan_crypto_and_whitebox(img: LoadedImage) -> dict[str, Any]:
    """Scan binary for standard crypto constants and high-entropy white-box LUT tables."""
    sigs = [
        ("AES_SBOX", _AES_SBOX_HEAD),
        ("AES_INV_SBOX", _AES_INV_SBOX_HEAD),
        ("OPENSSL_AES_TTABLE", _OPENSSL_AES_TTABLE),
        ("SHA256_K_LE", _SHA256_K_LE),
        ("SHA256_K_BE", _SHA256_K_BE),
        ("SHA256_IV_LE", _SHA256_IV_LE),
        ("SHA1_IV_LE", _SHA1_IV_LE),
        ("BASE64_ALPHABET", _BASE64_STD),
    ]
    const_hits: list[dict[str, Any]] = []
    wb_candidates: list[dict[str, Any]] = []

    for sec in img.ro_sections():
        blob = img.data[sec.fileoff:sec.fileoff + sec.size]
        for label, needle in sigs:
            start = 0
            while True:
                idx = blob.find(needle, start)
                if idx < 0:
                    break
                const_hits.append({
                    "kind": label,
                    "va": hex(sec.vaddr + idx),
                    "section": sec.name,
                    "symbol": img.addr_to_sym.get(sec.vaddr + idx),
                })
                start = idx + 1
                if len(const_hits) >= 128:
                    break

        # Sliding 4KB high-entropy window scan for White-Box AES / large LUTs
        step = 4096
        if len(blob) >= step:
            cur_start: int | None = None
            cur_ents: list[float] = []
            for off in range(0, len(blob) - step + 1, step):
                ent = _shannon_entropy(blob[off:off + step])
                if ent >= 7.55:
                    if cur_start is None:
                        cur_start = off
                        cur_ents = [ent]
                    else:
                        cur_ents.append(ent)
                else:
                    if cur_start is not None:
                        span = len(cur_ents) * step
                        if span >= 8192:
                            wb_candidates.append({
                                "va": hex(sec.vaddr + cur_start),
                                "end": hex(sec.vaddr + cur_start + span),
                                "sizeBytes": span,
                                "avgEntropy": round(sum(cur_ents) / len(cur_ents), 3),
                                "section": sec.name,
                                "hint": "white-box AES / large encrypted LUT candidate",
                            })
                        cur_start = None
                        cur_ents = []
            if cur_start is not None:
                span = len(cur_ents) * step
                if span >= 8192:
                    wb_candidates.append({
                        "va": hex(sec.vaddr + cur_start),
                        "end": hex(sec.vaddr + cur_start + span),
                        "sizeBytes": span,
                        "avgEntropy": round(sum(cur_ents) / len(cur_ents), 3),
                        "section": sec.name,
                        "hint": "white-box AES / large encrypted LUT candidate",
                    })

    wb_candidates.sort(key=lambda x: (-x["sizeBytes"], -x["avgEntropy"]))
    return {
        "cryptoConstants": const_hits,
        "whiteboxLutCandidates": wb_candidates[:16],
    }


def _resolve_plt_stub_target(img: LoadedImage, stub_va: int) -> str | None:
    """Resolve a 1-hop ARM64 ADRP+LDR .plt / __stubs entry to its imported symbol name."""
    raw = img.read_va(stub_va, 12)
    if not raw or len(raw) < 8:
        return None
    w0, w1 = struct.unpack_from("<II", raw, 0)
    if (w0 & 0x9F00001F) != 0x90000010 or (w1 & 0xFFC003FF) != 0xF9400211:
        return None
    immlo = (w0 >> 29) & 3
    immhi = (w0 >> 5) & 0x7FFFF
    imm = (immhi << 2) | immlo
    if imm & (1 << 20):
        imm -= (1 << 21)
    page = (stub_va & ~0xFFF) + (imm << 12)
    got_va = page + (((w1 >> 10) & 0xFFF) * 8)
    return img.imports.get(got_va)


def cluster_interpreter_calls(
    img: LoadedImage,
    interpreter_va: int,
    *,
    max_sites: int = 256,
) -> dict[str, Any]:
    """Find all `bl`/`b <interpreter_va>` callsites (including tail-call `b` and 1-hop PLT stubs)
    and backward-resolve constant `x0`/`x1`/`x2` arguments (`adrp+add` / `adr` / `mov`) to cluster
    multi-program interpreter invocations (Meituan `progs.py` style).
    """
    md = _make_arm64_cs()
    sites: list[dict[str, Any]] = []
    clusters: dict[tuple[int | None, int | None, int | None], list[str]] = {}
    _STOP_MNEMS = {"ret", "retaa", "retab", "b", "br", "bl", "blr", "udf", "brk"}

    for sec in img.exec_sections():
        raw = img.data[sec.fileoff:sec.fileoff + sec.size]
        for off in range(0, len(raw) - 4, 4):
            w = struct.unpack_from("<I", raw, off)[0]
            op_hi = w & 0xFC000000
            if op_hi not in (0x94000000, 0x14000000):  # BL or tail-call B
                continue
            va = sec.vaddr + off
            imm26 = w & 0x03FFFFFF
            if imm26 & 0x02000000:
                imm26 -= 0x04000000
            target = va + (imm26 << 2)
            if target != interpreter_va:
                # Check 1-hop stub (.plt / __stubs)
                sym_name = _resolve_plt_stub_target(img, target)
                if not sym_name or img.symbols.get(sym_name) != interpreter_va:
                    continue
            lo = max(0, off - 64)
            all_pre = list(md.disasm(raw[lo:off], sec.vaddr + lo))
            # Restrict to current basic block (don't bleed across previous function's ret/b/bl)
            bb_start = 0
            for idx in range(len(all_pre) - 1, -1, -1):
                if all_pre[idx].mnemonic in _STOP_MNEMS:
                    bb_start = idx + 1
                    break
            pre = all_pre[bb_start:]
            regs: dict[str, int] = {}
            for ins in pre:
                mnem = ins.mnemonic
                ops = [p.strip() for p in ins.op_str.split(",")]
                if mnem == "adrp" and len(ops) == 2 and ops[1].startswith("#"):
                    try:
                        regs[ops[0]] = int(ops[1][1:], 0)
                    except ValueError:
                        pass
                elif mnem == "adr" and len(ops) == 2 and ops[1].startswith("#"):
                    try:
                        regs[ops[0]] = int(ops[1][1:], 0)
                    except ValueError:
                        pass
                elif mnem == "add" and len(ops) == 3 and ops[2].startswith("#"):
                    src = "x" + ops[1][1:] if ops[1].startswith("w") else ops[1]
                    dst = "x" + ops[0][1:] if ops[0].startswith("w") else ops[0]
                    if src in regs:
                        try:
                            regs[dst] = regs[src] + int(ops[2][1:], 0)
                        except ValueError:
                            pass
                elif mnem in ("mov", "movz") and len(ops) == 2 and ops[1].startswith("#"):
                    try:
                        dst = "x" + ops[0][1:] if ops[0].startswith("w") else ops[0]
                        regs[dst] = int(ops[1][1:], 0)
                    except ValueError:
                        pass
                elif mnem == "mov" and len(ops) == 2:
                    src = "x" + ops[1][1:] if ops[1].startswith("w") else ops[1]
                    dst = "x" + ops[0][1:] if ops[0].startswith("w") else ops[0]
                    if src in regs:
                        regs[dst] = regs[src]
            x0, x1, x2 = regs.get("x0"), regs.get("x1"), regs.get("x2")
            key = (x0, x1, x2)
            clusters.setdefault(key, []).append(hex(va))
            sites.append({
                "callsiteVa": hex(va),
                "kind": "bl" if op_hi == 0x94000000 else "tail_b",
                "x0": hex(x0) if x0 is not None else None,
                "x1": hex(x1) if x1 is not None else None,
                "x2": hex(x2) if x2 is not None else None,
            })
            if len(sites) >= max_sites:
                break

    grouped = [
        {
            "x0": hex(k[0]) if k[0] is not None else None,
            "x1": hex(k[1]) if k[1] is not None else None,
            "x2": hex(k[2]) if k[2] is not None else None,
            "callCount": len(v),
            "callsites": v[:16],
        }
        for k, v in sorted(clusters.items(), key=lambda kv: -len(kv[1]))
    ]
    return {
        "interpreterVa": hex(interpreter_va),
        "interpreterSymbol": img.addr_to_sym.get(interpreter_va),
        "totalCallsites": len(sites),
        "uniqueProgramGroups": len(grouped),
        "groups": grouped[:64],
    }


def _file_quick_fingerprint(p: Path) -> tuple[int, int, str]:
    st = p.stat()
    h = hashlib.sha256()
    with p.open("rb") as f:
        while True:
            chunk = f.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return st.st_size, int(st.st_mtime_ns), h.hexdigest()


class BinaryIndexCache:
    """SQLite persistent binary index cache (<binary>.dhidx.sqlite) for instant repeat queries."""

    SCHEMA_VERSION = 2

    def __init__(self, binary_path: str | Path, cache_path: str | Path | None = None) -> None:
        self.binary_path = Path(binary_path).resolve()
        self.cache_path = Path(cache_path) if cache_path else Path(str(self.binary_path) + ".dhidx.sqlite")

    def load_if_fresh(self) -> dict[str, Any] | None:
        if not self.cache_path.is_file():
            return None
        con: sqlite3.Connection | None = None
        try:
            size, mtime_ns, sha = _file_quick_fingerprint(self.binary_path)
            con = sqlite3.connect(str(self.cache_path))
            row = con.execute(
                "SELECT schema_ver, size, mtime_ns, sha256, report_json FROM meta WHERE id = 1"
            ).fetchone()
            if not row:
                return None
            if row[0] == self.SCHEMA_VERSION and row[1] == size and row[3] == sha:
                report = json.loads(row[4])
                report["fromCache"] = True
                report["cachePath"] = str(self.cache_path)
                return report
        except Exception:
            return None
        finally:
            if con is not None:
                try:
                    con.close()
                except Exception:
                    pass
        return None

    def save(self, img: LoadedImage, report: dict[str, Any]) -> None:
        size, mtime_ns, sha = _file_quick_fingerprint(self.binary_path)
        tmp = self.cache_path.with_suffix(".sqlite.tmp")
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                return
        con: sqlite3.Connection | None = None
        try:
            con = sqlite3.connect(str(tmp))
            con.execute(
                "CREATE TABLE meta (id INTEGER PRIMARY KEY, schema_ver INTEGER, size INTEGER, mtime_ns INTEGER, sha256 TEXT, report_json TEXT)"
            )
            con.execute("CREATE TABLE symbols (name TEXT, va INTEGER)")
            con.execute("CREATE INDEX idx_sym_name ON symbols(name)")
            con.execute("CREATE INDEX idx_sym_va ON symbols(va)")
            con.execute(
                "INSERT INTO meta VALUES (1, ?, ?, ?, ?, ?)",
                (self.SCHEMA_VERSION, size, mtime_ns, sha, json.dumps(report, ensure_ascii=False)),
            )
            con.executemany("INSERT INTO symbols VALUES (?, ?)", list(img.symbols.items()))
            con.commit()
            con.close()
            con = None
            tmp.replace(self.cache_path)
        except Exception:
            if con is not None:
                try:
                    con.close()
                except Exception:
                    pass
            if tmp.exists():
                try:
                    tmp.unlink()
                except OSError:
                    pass


def analyze_binary_vmp(
    path: str | Path,
    *,
    use_cache: bool = False,
    cluster_interpreter: int | str | None = None,
) -> dict[str, Any]:
    """Full offline VMP & cryptographic triage report for an ELF or Mach-O ARM64 binary."""
    p = Path(path).resolve()
    cache = BinaryIndexCache(p) if use_cache else None
    if cache is not None and cluster_interpreter is None:
        cached = cache.load_if_fresh()
        if cached is not None:
            return cached

    img = load_binary(p)
    if cluster_interpreter is not None:
        if isinstance(cluster_interpreter, str):
            iva = img.symbols.get(cluster_interpreter) or img.symbols.get("_" + cluster_interpreter)
            if iva is None:
                iva = int(cluster_interpreter, 0)
        else:
            iva = int(cluster_interpreter)
        return {
            "path": str(p),
            "format": img.fmt,
            "clusterOnly": True,
            "interpreterClusters": cluster_interpreter_calls(img, iva),
        }

    x30 = detect_x30_dispatchers(img)
    ctrl = scan_indirect_and_syscalls(img)
    crypto = scan_crypto_and_whitebox(img)
    sym_entries: list[dict[str, Any]] = []
    for sname, sva in sorted(img.symbols.items(), key=lambda kv: (kv[1], kv[0])):
        if sname.startswith(("$x", "$d", "$a", "$t")):
            continue
        sec = img.section_of(sva)
        sym_entries.append({
            "name": sname,
            "va": hex(sva),
            "section": sec.name if sec else None,
        })
    out: dict[str, Any] = {
        "path": str(p),
        "format": img.fmt,
        "segments": len(img.segments),
        "sections": len(img.sections),
        "sectionsDetail": [
            {
                "name": s.name,
                "segment": s.segment or None,
                "va": hex(s.vaddr),
                "size": s.size,
                "executable": s.executable,
                "writable": s.writable,
            }
            for s in img.sections[:64]
        ],
        "symbolCount": len(img.symbols),
        "symbols": sym_entries[:160],
        "pacFunctionCount": ctrl.get("pacFunctionCount", 0),
        "x30InlineDispatchers": x30,
        "indirectBranches": ctrl["indirectBranches"],
        "directSyscalls": ctrl["directSyscalls"],
        "armv8CryptoPages": ctrl["armv8CryptoPages"],
        "cryptoConstants": crypto["cryptoConstants"],
        "whiteboxLutCandidates": crypto["whiteboxLutCandidates"],
        "fromCache": False,
    }
    if img.fmt == "macho":
        cf = index_macho_cfstrings(img, limit=2000)
        out["cfstringCountSampled"] = len(cf)
    if x30:
        # Automatically cluster callsites to detected x30 dispatchers if multi-site
        iva = int(x30[0]["dispatcherVa"], 16)
        out["interpreterClusters"] = cluster_interpreter_calls(img, iva)
    if cache is not None:
        cache.save(img, out)
        out["cachePath"] = str(cache.cache_path)
    return out


def _resolve_inspect_va(img: LoadedImage, target: str | int) -> tuple[int, str | None, str | None]:
    """Resolve a symbol name, file VA, or Unicorn PIE runtime VA (`0x100000000+va`) to `(file_va, sym, normalized_from)`."""
    if isinstance(target, str):
        t = target.strip()
        if t in img.symbols:
            va = img.symbols[t]
            return va, t, None
        if ("_" + t) in img.symbols:
            va = img.symbols["_" + t]
            return va, "_" + t, None
        raw_va = int(t, 0)
    else:
        raw_va = int(target)
    if img.va_to_off(raw_va) is not None:
        return raw_va, img.addr_to_sym.get(raw_va), None
    # Auto-strip default Unicorn PIE image base (0x1_0000_0000) so agents can paste runtime VAs directly
    if raw_va >= 0x1_0000_0000 and img.va_to_off(raw_va - 0x1_0000_0000) is not None:
        va = raw_va - 0x1_0000_0000
        return va, img.addr_to_sym.get(va), hex(raw_va)
    raise ValueError(f"Target VA/symbol {target!r} is not mapped in {img.path}")


def _preview_data_at(img: LoadedImage, va: int) -> str | None:
    sym = img.addr_to_sym.get(va)
    imp = img.imports.get(va)
    if imp:
        return f"GOT:{imp}"
    rel_tgt = img.relatives.get(va)
    if rel_tgt is not None:
        rsym = img.addr_to_sym.get(rel_tgt)
        return f"RELA->{rel_tgt:#x}" + (f" ({rsym})" if rsym else "")
    raw = img.read_va(va, 48)
    if not raw:
        return sym
    nul = raw.find(b"\x00")
    cand = raw[:nul] if nul >= 0 else raw[:32]
    if len(cand) >= 3 and all(32 <= b < 127 or b in (9, 10, 13) for b in cand):
        s = cand.decode("ascii", "replace").replace("\n", "\\n").replace("\r", "\\r")[:40]
        return f"{sym + ' ' if sym else ''}{s!r}"
    hx = raw[:16].hex()
    return f"{sym + ' ' if sym else ''}[{hx}]"


def inspect_binary_vmp(
    path: str | Path,
    *,
    mode: str = "disasm",
    target: str | int | None = None,
    count: int = 80,
    size: int = 256,
    filter_text: str | None = None,
    min_str_len: int = 5,
    limit: int = 120,
) -> dict[str, Any]:
    """Static ARM64 binary inspector: annotated disassembly, raw data/table hex+word dump, symbols, and strings."""
    img = load_binary(path)
    m = (mode or "disasm").strip().lower()

    if m == "symbols":
        needle = (filter_text or "").lower()
        lim = max(1, min(int(limit), 500))
        matches: list[dict[str, Any]] = []
        for sname, sva in sorted(img.symbols.items(), key=lambda kv: (kv[1], kv[0])):
            if sname.startswith(("$x", "$d", "$a", "$t")):
                continue
            if needle and needle not in sname.lower():
                continue
            sec = img.section_of(sva)
            matches.append({"name": sname, "va": hex(sva), "section": sec.name if sec else None})
        return {
            "path": img.path,
            "format": img.fmt,
            "mode": "symbols",
            "totalMatches": len(matches),
            "symbols": matches[:lim],
        }

    if m == "strings":
        needle = (filter_text or "").lower()
        lim = max(1, min(int(limit), 200))
        min_l = max(4, min(int(min_str_len), 64))
        hits: list[dict[str, Any]] = []
        seen_secs = img.sections if img.sections else [
            Section(seg.name, seg.name, seg.vaddr, seg.filesz, seg.fileoff, seg.executable, seg.writable)
            for seg in img.segments if seg.filesz > 0
        ]
        _WORD_CHARS = set(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_./:=&-%@+ ")
        for sec in seen_secs:
            if sec.executable or sec.size <= 0:
                continue
            blob = img.data[sec.fileoff:sec.fileoff + sec.size]
            i = 0
            n = len(blob)
            while i < n:
                if 32 <= blob[i] < 127:
                    j = i
                    while j < n and 32 <= blob[j] < 127:
                        j += 1
                    slen = j - i
                    if slen >= min_l:
                        raw_s = blob[i:j]
                        # Suppress high-entropy LUT / table false positives: require NUL termination
                        # and >= 75% word/path characters (real C/ObjC literals in .rodata/__cstring).
                        nul_term = (j < n and blob[j] == 0)
                        word_ratio = sum(1 for b in raw_s if b in _WORD_CHARS) / slen
                        if nul_term and word_ratio >= 0.75:
                            s_val = raw_s.decode("ascii", "replace")
                            if not needle or needle in s_val.lower():
                                hits.append({
                                    "va": hex(sec.vaddr + i),
                                    "section": sec.name,
                                    "value": s_val[:160],
                                })
                                if len(hits) >= lim:
                                    break
                    i = j + 1
                else:
                    i += 1
            if len(hits) >= lim:
                break
        return {
            "path": img.path,
            "format": img.fmt,
            "mode": "strings",
            "totalMatches": len(hits),
            "strings": hits,
        }

    if target is None:
        raise ValueError(f"mode={m!r} requires `target` (symbol name or hex VA)")

    va, sym, norm_from = _resolve_inspect_va(img, target)
    sec = img.section_of(va)

    if m == "bytes":
        sz = max(1, min(int(size), 4096))
        raw = img.read_va(va, sz)
        if raw is None:
            # Clamp to section/file end
            off = img.va_to_off(va)
            if off is None:
                raise ValueError(f"VA {hex(va)} unreadable")
            raw = img.data[off:min(len(img.data), off + sz)]
        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in raw[:512])
        res: dict[str, Any] = {
            "path": img.path,
            "format": img.fmt,
            "mode": "bytes",
            "va": hex(va),
            "section": sec.name if sec else None,
            "symbol": sym,
            "size": len(raw),
            "hex": raw.hex(),
            "asciiPreview": asc,
        }
        if norm_from:
            res["normalizedFrom"] = norm_from
        if len(raw) >= 4 and len(raw) <= 512:
            n32 = min(len(raw) // 4, 64)
            res["u32Le"] = [hex(x) for x in struct.unpack_from(f"<{n32}I", raw, 0)]
        if len(raw) >= 8 and len(raw) <= 512:
            n64 = min(len(raw) // 8, 64)
            qwords = struct.unpack_from(f"<{n64}Q", raw, 0)
            u64_out: list[str] = []
            rela_targets: list[dict[str, Any]] = []
            for idx_q, q in enumerate(qwords):
                slot_va = va + idx_q * 8
                rel_tgt = img.relatives.get(slot_va)
                if rel_tgt is not None:
                    rsym = img.addr_to_sym.get(rel_tgt)
                    u64_out.append(f"{rel_tgt:#x} [RELA" + (f" {rsym}]" if rsym else "]"))
                    rela_targets.append({
                        "index": idx_q,
                        "slotVa": hex(slot_va),
                        "targetVa": hex(rel_tgt),
                        "symbol": rsym,
                    })
                elif q in img.addr_to_sym:
                    u64_out.append(f"{q:#x} ({img.addr_to_sym[q]})")
                else:
                    u64_out.append(hex(q))
            res["u64Le"] = u64_out
            if rela_targets:
                res["relocatedTargets"] = rela_targets
        return res

    if m == "disasm":
        cnt = max(1, min(int(count), 400))
        off = img.va_to_off(va)
        if off is None:
            raise ValueError(f"VA {hex(va)} unreadable")
        max_bytes = cnt * 4
        if sec is not None:
            sec_rem = (sec.vaddr + sec.size) - va
            max_bytes = min(max_bytes, max(4, sec_rem))
        code = img.data[off:min(len(img.data), off + max_bytes)]
        md = _make_arm64_cs()
        adrp_pages: dict[str, int] = {}
        last_sys_nr: int | None = None
        lines: list[str] = []
        end_va = va
        for ins in md.disasm(code, va):
            mnem = ins.mnemonic
            ops_str = ins.op_str
            note = ""
            if ins.address != va and ins.address in img.addr_to_sym:
                lines.append(f"; --- {img.addr_to_sym[ins.address]} ({ins.address:#x}) ---")
            parts = [p.strip() for p in ops_str.split(",")]
            if mnem == "adrp" and len(parts) == 2 and parts[1].startswith("#"):
                try:
                    adrp_pages[parts[0]] = int(parts[1][1:], 0)
                except ValueError:
                    pass
            elif mnem == "add" and len(parts) == 3 and parts[1] in adrp_pages and parts[2].startswith("#"):
                try:
                    tva = adrp_pages[parts[1]] + int(parts[2][1:], 0)
                    prev = _preview_data_at(img, tva)
                    note = f" ; -> {tva:#x}" + (f" {prev}" if prev else "")
                except ValueError:
                    pass
            elif mnem == "ldr" and len(parts) >= 2 and "[" in ops_str:
                # e.g. ldr x8, [x8, #0x420]
                inside = ops_str[ops_str.find("[") + 1:ops_str.find("]")]
                bparts = [p.strip() for p in inside.split(",")]
                if bparts and bparts[0] in adrp_pages:
                    try:
                        boff = int(bparts[1][1:], 0) if len(bparts) > 1 and bparts[1].startswith("#") else 0
                        tva = adrp_pages[bparts[0]] + boff
                        prev = _preview_data_at(img, tva)
                        note = f" ; -> [{tva:#x}]" + (f" {prev}" if prev else "")
                    except ValueError:
                        pass
            elif mnem in ("bl", "b") or mnem.startswith("b.") or mnem in ("cbz", "cbnz", "tbz", "tbnz"):
                imm_tok = parts[-1] if parts else ""
                if imm_tok.startswith("#"):
                    try:
                        tva = int(imm_tok[1:], 0)
                        tsym = img.addr_to_sym.get(tva)
                        if not tsym and mnem in ("bl", "b"):
                            psym = _resolve_plt_stub_target(img, tva)
                            if psym:
                                tsym = f"{psym}@plt"
                        if tsym:
                            note = f" ; -> {tsym}"
                    except ValueError:
                        pass
            elif mnem in ("mov", "movz") and len(parts) == 2 and parts[0] in ("w8", "x8", "w16", "x16") and parts[1].startswith("#"):
                try:
                    last_sys_nr = int(parts[1][1:], 0)
                except ValueError:
                    pass
            elif mnem == "svc":
                is_darwin = ("0x80" in ops_str)
                sname = lookup_arm64_syscall_name(last_sys_nr, darwin=is_darwin)
                if sname:
                    note = f" ; syscall {sname} ({last_sys_nr})"
            # Invalidate adrp cache if destination register was overwritten by non-adrp
            if mnem != "adrp" and parts and parts[0] in adrp_pages and mnem not in ("str", "stp", "cmp", "cmn", "tst", "cbz", "cbnz", "tbz", "tbnz"):
                adrp_pages.pop(parts[0], None)

            lines.append(f"{ins.address:#x}: {mnem} {ops_str}".strip() + note)
            end_va = ins.address + ins.size
            if len(lines) >= cnt + 32:
                break

        res = {
            "path": img.path,
            "format": img.fmt,
            "mode": "disasm",
            "startVa": hex(va),
            "endVa": hex(end_va),
            "nextVa": hex(end_va),
            "section": sec.name if sec else None,
            "symbol": sym,
            "instructionCount": sum(1 for ln in lines if not ln.startswith(";")),
            "lines": lines,
        }
        if norm_from:
            res["normalizedFrom"] = norm_from
        return res

    raise ValueError(f"Unsupported inspect mode: {mode!r} (expected 'disasm', 'bytes', 'symbols', or 'strings')")

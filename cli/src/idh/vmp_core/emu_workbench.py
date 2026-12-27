"""Snapshot-to-Unicorn ARM64 Hybrid Emulation Workbench (shared ADH & IDH PC-side VMP engine).

Productizes the offline emulation workflow proven on Google DroidGuard & Taobao VMP:
- Loads an ELF64 (.so), Mach-O 64-bit, or a live-dumped `emu_bundle/` (manifest + regs + segments)
- Fixes every ARM64 Unicorn pitfall encountered in real VMP analysis:
  * Free-list heap allocator (malloc/calloc/realloc/free) + anonymous mmap/munmap
  * Observable libc stubs (memcpy/memmove/memset/strlen/strcmp/snprintf/gettimeofday/pthread_once/pthread_create)
  * Realistic ARM64 HWCAP (AES/SHA1/SHA2/PMULL) via getauxval
  * Safe Linux ARM64 `svc #0` UC_HOOK_INTR handler (NO erroneous double PC+=4!)
- Built-in VMP Reverse-Engineering Primitives:
  * `run_call()` with optional instruction + memory-access JSONL trace (compatible with trace_analysis.py)
  * `diff_calls()` differential execution on two inputs (first PC/register/memory divergence)
  * `scan_live_aes_schedules()` FIPS-197 44-word AES-128 key schedule scanner across live emulator memory
  * `probe_inline_tamper()` detects silent prologue CRC32 tamper traps by comparing clean vs patched runs
"""
from __future__ import annotations

import json
import struct
from pathlib import Path
from typing import Any, Callable

try:
    from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs
    from unicorn import (
        UC_ARCH_ARM64,
        UC_HOOK_BLOCK,
        UC_HOOK_CODE,
        UC_HOOK_INTR,
        UC_HOOK_MEM_READ,
        UC_HOOK_MEM_READ_UNMAPPED,
        UC_HOOK_MEM_WRITE,
        UC_HOOK_MEM_WRITE_UNMAPPED,
        UC_MODE_ARM,
        UC_PROT_ALL,
        UC_PROT_EXEC,
        UC_PROT_READ,
        UC_PROT_WRITE,
        Uc,
        arm64_const as A,
    )
    _XREGS = [getattr(A, f"UC_ARM64_REG_X{i}") for i in range(31)]
except ImportError:  # pragma: no cover - optional in bare component runtime
    CS_ARCH_ARM64 = CS_MODE_ARM = Cs = None  # type: ignore[assignment]
    UC_ARCH_ARM64 = UC_HOOK_BLOCK = UC_HOOK_CODE = UC_HOOK_INTR = 0
    UC_HOOK_MEM_READ = UC_HOOK_MEM_READ_UNMAPPED = UC_HOOK_MEM_WRITE = UC_HOOK_MEM_WRITE_UNMAPPED = 0
    UC_MODE_ARM = UC_PROT_ALL = UC_PROT_EXEC = UC_PROT_READ = UC_PROT_WRITE = 0
    Uc = A = None  # type: ignore[assignment]
    _XREGS = []

from .binary_vmp import LoadedImage, load_binary, lookup_arm64_syscall_name, strip_arm64_pac
from .emu_bundle import EmuBundle

_PAGE = 0x1000
_IMG_BASE = 0x0000_0001_0000_0000
_STACK_BASE = 0x0000_0007_0000_0000
_STACK_SIZE = 0x0020_0000  # 2 MiB
_TLS_BASE = 0x0000_0007_8000_0000
_HEAP_BASE = 0x0000_0004_0000_0000
_HEAP_SIZE = 0x0400_0000   # 64 MiB
_STUB_BASE = 0x0000_0006_0000_0000
_STUB_SIZE = 0x0010_0000   # 1 MiB
_SENTINEL = 0x0000_0006_000F_FFF0

# FIPS-197 AES S-box & RCON for live 44-word AES-128 key-schedule scanning
_AES_SBOX = bytes([
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
])
_AES_RCON = (
    0x01000000, 0x02000000, 0x04000000, 0x08000000, 0x10000000,
    0x20000000, 0x40000000, 0x80000000, 0x1B000000, 0x36000000,
)


def _subword(w: int) -> int:
    return (
        (_AES_SBOX[(w >> 24) & 0xFF] << 24)
        | (_AES_SBOX[(w >> 16) & 0xFF] << 16)
        | (_AES_SBOX[(w >> 8) & 0xFF] << 8)
        | _AES_SBOX[w & 0xFF]
    )


def _rotword(w: int) -> int:
    return ((w << 8) | (w >> 24)) & 0xFFFFFFFF


def scan_buffer_aes128_schedules(buf: bytes, base_addr: int) -> list[dict[str, Any]]:
    """Scan a raw memory region for valid FIPS-197 44-word AES-128 key schedules (LE or BE u32 words)."""
    hits: list[dict[str, Any]] = []
    n = len(buf)
    if n < 176:
        return hits
    for endian, fmt in (("le32", "<44I"), ("be32", ">44I")):
        step = 4
        for off in range(0, n - 175, step):
            w0, w1, w2, w3, w4, w5 = struct.unpack_from(fmt[:1] + "6I", buf, off)
            if w0 == 0 and w1 == 0 and w2 == 0 and w3 == 0:
                continue
            t = _subword(_rotword(w3)) ^ _AES_RCON[0]
            if w4 != (w0 ^ t) or w5 != (w1 ^ w4):
                continue
            words = struct.unpack_from(fmt, buf, off)
            ok = True
            for i in range(6, 44):
                prev = words[i - 1]
                x = (_subword(_rotword(prev)) ^ _AES_RCON[i // 4 - 1]) if (i & 3) == 0 else prev
                if words[i] != (words[i - 4] ^ x):
                    ok = False
                    break
            if ok:
                key_bytes = struct.pack(">4I", *words[:4])
                hits.append({
                    "addr": hex(base_addr + off),
                    "wordEndian": endian,
                    "keyBits": 128,
                    "keyHex": key_bytes.hex(),
                })
    return hits


def scan_buffer_aes256_schedules(buf: bytes, base_addr: int) -> list[dict[str, Any]]:
    """Scan a raw memory region for valid FIPS-197 60-word AES-256 key schedules (LE or BE u32 words)."""
    hits: list[dict[str, Any]] = []
    n = len(buf)
    if n < 240:
        return hits
    for endian, fmt in (("le32", "<60I"), ("be32", ">60I")):
        for off in range(0, n - 239, 4):
            w = struct.unpack_from(fmt[:1] + "10I", buf, off)
            if all(x == 0 for x in w[:8]):
                continue
            t = _subword(_rotword(w[7])) ^ _AES_RCON[0]
            if w[8] != (w[0] ^ t) or w[9] != (w[1] ^ w[8]):
                continue
            words = struct.unpack_from(fmt, buf, off)
            ok = True
            for i in range(10, 60):
                prev = words[i - 1]
                rem = i % 8
                if rem == 0:
                    x = _subword(_rotword(prev)) ^ _AES_RCON[i // 8 - 1]
                elif rem == 4:
                    x = _subword(prev)
                else:
                    x = prev
                if words[i] != (words[i - 8] ^ x):
                    ok = False
                    break
            if ok:
                key_bytes = struct.pack(">8I", *words[:8])
                hits.append({
                    "addr": hex(base_addr + off),
                    "wordEndian": endian,
                    "keyBits": 256,
                    "keyHex": key_bytes.hex(),
                })
    return hits


def _align_down(v: int, a: int = _PAGE) -> int:
    return v & ~(a - 1)


def _align_up(v: int, a: int = _PAGE) -> int:
    return (v + a - 1) & ~(a - 1)


class Arm64EmuWorkbench:
    """Self-contained ARM64 Unicorn emulator with realistic Android/iOS libc & syscall stubs."""

    def __init__(
        self,
        binary_path: str | Path | None = None,
        *,
        image_base: int = _IMG_BASE,
        tracer_pid: int = 0,
        fixed_time_sec: int = 1798300000,
        page_fetcher: Callable[[int, int], bytes | None] | None = None,
        max_lazy_pages: int = 256,
    ) -> None:
        if Uc is None or Cs is None:
            raise RuntimeError(
                "ARM64 VMP emulation requires 'unicorn' and 'capstone' "
                "(install with: pip install capstone unicorn pyelftools)"
            )
        self.uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        self.md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
        self.image_base = image_base
        self.tracer_pid = tracer_pid
        self.fixed_time_sec = fixed_time_sec
        self.img: LoadedImage | None = None
        self.image_slide = 0
        self.bundle: EmuBundle | None = None
        self._page_fetcher = page_fetcher
        self._max_lazy_pages = max(0, int(max_lazy_pages))
        self.lazy_pages_fetched: list[dict[str, Any]] = []
        self._lazy_failed_pages: set[int] = set()

        # Memory allocator state (bump + free-list)
        self._heap_cursor = _HEAP_BASE
        self._allocs: dict[int, int] = {}
        self._free_list: list[tuple[int, int]] = []
        self._mmap_regions: dict[int, int] = {}
        self._fds: dict[int, tuple[bytes, int]] = {}
        self._next_fd = 32
        self._pthread_once_done: set[int] = set()

        # JNI stub state (allocated lazily via setup_jni_env)
        self._jni_env_ptr: int = 0
        self._jni_objects: dict[int, Any] = {}
        self._jni_next_handle: int = 0x1001
        self._jni_callbacks: dict[str, Callable[..., Any]] = {}
        self._jni_calls: list[dict[str, Any]] = []

        # External stub dispatch table
        self._stubs: dict[int, tuple[str, Callable[[], None]]] = {}
        self._stub_by_name: dict[str, int] = {}
        self._stub_cursor = _STUB_BASE

        # Observable event logs
        self.syscalls: list[dict[str, Any]] = []
        self.stub_calls: list[dict[str, Any]] = []
        self.aes_schedules_captured: list[dict[str, Any]] = []
        self._seen_keys: set[str] = set()

        # Map stack, TLS (for stack-protector canary at tpidr_el0+0x28), heap, and stub pages
        self.uc.mem_map(_STACK_BASE, _STACK_SIZE, UC_PROT_READ | UC_PROT_WRITE)
        self.uc.mem_map(_TLS_BASE, _PAGE, UC_PROT_READ | UC_PROT_WRITE)
        self.uc.mem_write(_TLS_BASE + 0x28, struct.pack("<Q", 0x5A5A_CAFE_BABE_1337))
        self.uc.reg_write(A.UC_ARM64_REG_TPIDR_EL0, _TLS_BASE)
        self.uc.mem_map(_HEAP_BASE, _HEAP_SIZE, UC_PROT_READ | UC_PROT_WRITE)
        self.uc.mem_map(_STUB_BASE, _STUB_SIZE, UC_PROT_ALL)
        # Sentinel RET instruction at _SENTINEL
        self.uc.mem_write(_SENTINEL, struct.pack("<I", 0xD65F03C0))

        self._register_default_stubs()
        self.uc.hook_add(UC_HOOK_CODE, self._on_stub_code, begin=_STUB_BASE, end=_STUB_BASE + _STUB_SIZE - 1)
        self.uc.hook_add(UC_HOOK_INTR, self._on_intr)
        self.uc.hook_add(UC_HOOK_MEM_READ_UNMAPPED | UC_HOOK_MEM_WRITE_UNMAPPED, self._on_mem_unmapped)

        if binary_path is not None:
            self.load_image(binary_path)

    def _on_mem_unmapped(self, uc: Uc, access: int, address: int, size: int, value: int, _u: Any) -> bool:
        """Lazy Live-Fetch hook: pulls missing 4KB pages from bundle cache or online device on demand."""
        clean_addr = strip_arm64_pac(address)
        if clean_addr < 0x10000:
            return False
        page = _align_down(clean_addr)
        if page in self._lazy_failed_pages:
            return False
        if len(self.lazy_pages_fetched) >= self._max_lazy_pages:
            return False
        blob: bytes | None = None
        source = "bundle-cache"
        if self.bundle is not None:
            blob = self.bundle.get_lazy_page(page)
        if blob is None and self._page_fetcher is not None:
            source = "live-device"
            try:
                blob = self._page_fetcher(page, _PAGE)
            except Exception:
                blob = None
            if blob is not None and self.bundle is not None:
                padded = blob[:_PAGE].ljust(_PAGE, b"\x00")
                self.bundle.cache_lazy_page(page, padded)
                blob = padded
        if blob is None:
            self._lazy_failed_pages.add(page)
            return False
        padded = blob[:_PAGE].ljust(_PAGE, b"\x00")
        try:
            uc.mem_map(page, _PAGE, UC_PROT_ALL)
        except Exception:
            pass
        uc.mem_write(page, padded)
        self.lazy_pages_fetched.append({
            "page": hex(page),
            "accessAddr": hex(address),
            "size": int(size),
            "op": "write" if access == UC_HOOK_MEM_WRITE_UNMAPPED else "read",
            "source": source,
            "pc": hex(uc.reg_read(A.UC_ARM64_REG_PC)),
        })
        return True

    # ------------------------------------------------------------------
    # Memory & String Helpers
    # ------------------------------------------------------------------
    def malloc(self, size: int) -> int:
        sz = max(16, _align_up(size, 16))
        for i, (addr, cap) in enumerate(self._free_list):
            if cap >= sz:
                self._free_list.pop(i)
                self._allocs[addr] = cap
                return addr
        addr = self._heap_cursor
        if addr + sz > _HEAP_BASE + _HEAP_SIZE:
            raise MemoryError("Emulator heap exhausted")
        self._heap_cursor += sz
        self._allocs[addr] = sz
        return addr

    def free(self, addr: int) -> None:
        if addr == 0:
            return
        cap = self._allocs.pop(addr, None)
        if cap is not None:
            self._free_list.append((addr, cap))

    def alloc_bytes(self, data: bytes) -> int:
        addr = self.malloc(len(data) + 16)
        self.uc.mem_write(addr, data)
        return addr

    def alloc_cstr(self, text: str | bytes) -> int:
        raw = text.encode("utf-8") if isinstance(text, str) else text
        return self.alloc_bytes(raw + b"\x00")

    def read_cstr(self, addr: int, max_len: int = 4096) -> bytes:
        if addr == 0:
            return b""
        raw = bytes(self.uc.mem_read(addr, min(max_len, 4096)))
        nul = raw.find(b"\x00")
        return raw[:nul] if nul >= 0 else raw

    def resolve_symbol(self, name_or_addr: str | int) -> int:
        if isinstance(name_or_addr, int):
            return name_or_addr
        if name_or_addr.startswith(("0x", "0X")):
            return int(name_or_addr, 16)
        if self.img is None:
            raise ValueError("No binary image loaded")
        if name_or_addr in self.img.symbols:
            return self.img.symbols[name_or_addr] + self.image_slide
        if ("_" + name_or_addr) in self.img.symbols:
            return self.img.symbols["_" + name_or_addr] + self.image_slide
        raise KeyError(f"Symbol not found: {name_or_addr}")

    # ------------------------------------------------------------------
    # Image / Snapshot Loading
    # ------------------------------------------------------------------
    def load_image(self, path: str | Path) -> None:
        self.img = load_binary(path)
        min_va = min(seg.vaddr for seg in self.img.segments)
        max_va = max(seg.vaddr + seg.memsz for seg in self.img.segments)
        # If ELF starts near 0 (PIE), relocate to self.image_base
        self.image_slide = self.image_base if min_va < 0x10000000 else 0
        lo = _align_down(min_va + self.image_slide)
        hi = _align_up(max_va + self.image_slide)
        self.uc.mem_map(lo, hi - lo, UC_PROT_ALL)
        for seg in self.img.segments:
            if seg.filesz > 0:
                blob = self.img.data[seg.fileoff:seg.fileoff + seg.filesz]
                self.uc.mem_write(seg.vaddr + self.image_slide, blob)

        # Apply ELF relocations (RELATIVE + GLOB_DAT / JUMP_SLOT / ABS64)
        if self.img.fmt == "elf":
            self._apply_elf_relocations(Path(path))

    def _apply_elf_relocations(self, path: Path) -> None:
        from elftools.elf.elffile import ELFFile
        from elftools.elf.relocation import RelocationSection
        from elftools.elf.sections import SymbolTableSection
        import io

        assert self.img is not None
        elf = ELFFile(io.BytesIO(self.img.data))
        for sec in elf.iter_sections():
            if not isinstance(sec, RelocationSection):
                continue
            symtab = elf.get_section(sec["sh_link"])
            for rel in sec.iter_relocations():
                r_type = rel["r_info_type"]
                r_off = int(rel["r_offset"]) + self.image_slide
                r_add = int(rel["r_addend"]) if rel.is_RELA() else 0
                # R_AARCH64_RELATIVE = 1027
                if r_type == 1027:
                    self.uc.mem_write(r_off, struct.pack("<Q", (self.image_slide + r_add) & 0xFFFFFFFFFFFFFFFF))
                # R_AARCH64_ABS64=257, R_AARCH64_GLOB_DAT=1025, R_AARCH64_JUMP_SLOT=1026
                elif r_type in (257, 1025, 1026) and isinstance(symtab, SymbolTableSection):
                    si = rel["r_info_sym"]
                    sym = symtab.get_symbol(si) if si else None
                    if sym and sym.name:
                        val = int(sym["st_value"])
                        if val > 0:
                            target = val + self.image_slide + r_add
                        else:
                            target = self._get_or_create_stub(sym.name)
                        self.uc.mem_write(r_off, struct.pack("<Q", target & 0xFFFFFFFFFFFFFFFF))

    def load_snapshot_bundle(self, bundle_dir: str | Path) -> dict[str, Any]:
        """Load a standardized `emu_bundle/` captured from a live device (including cached lazy pages)."""
        root = Path(bundle_dir).expanduser().resolve()
        manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
        bundle: EmuBundle | None = None
        if manifest.get("schemaVersion"):
            bundle = EmuBundle.load(root)
            self.bundle = bundle
            if bundle.image_path and Path(bundle.image_path).is_file() and self.img is None:
                self.image_base = bundle.image_base
                self.load_image(bundle.image_path)
            for seg in bundle.segments:
                base = _align_down(seg.va)
                end = _align_up(seg.va + max(seg.size, 1))
                try:
                    self.uc.mem_map(base, end - base, UC_PROT_ALL)
                except Exception:
                    pass
                self.uc.mem_write(seg.va, bundle.read_segment_bytes(seg))
            for page_va, blob in bundle.list_lazy_pages():
                try:
                    self.uc.mem_map(page_va, _PAGE, UC_PROT_ALL)
                except Exception:
                    pass
                self.uc.mem_write(page_va, blob[:_PAGE].ljust(_PAGE, b"\x00"))
            regs = bundle.regs
        else:
            for seg in manifest.get("segments", []):
                va_raw = seg.get("va") if "va" in seg else seg["base"]
                va = int(va_raw, 0) if isinstance(va_raw, str) else int(va_raw)
                size = _align_up(int(seg["size"]))
                try:
                    self.uc.mem_map(_align_down(va), size, UC_PROT_ALL)
                except Exception:
                    pass
                self.uc.mem_write(va, (root / seg["file"]).read_bytes())
            regs_raw = json.loads((root / "regs.json").read_text(encoding="utf-8")) if (root / "regs.json").is_file() else {}
            regs = {str(k).lower(): (int(v, 0) if isinstance(v, str) else int(v)) for k, v in regs_raw.items()}

        for i in range(31):
            k = f"x{i}"
            if k in regs:
                self.uc.reg_write(_XREGS[i], regs[k])
        if "sp" in regs:
            self.uc.reg_write(A.UC_ARM64_REG_SP, regs["sp"])
        if "pc" in regs:
            self.uc.reg_write(A.UC_ARM64_REG_PC, regs["pc"])
        if "tpidr_el0" in regs:
            self.uc.reg_write(A.UC_ARM64_REG_TPIDR_EL0, regs["tpidr_el0"])
        return manifest

    # ------------------------------------------------------------------
    # Configurable Android JNIEnv Stub Vtable (for DroidGuard / L4 JNI-callback VMP)
    # ------------------------------------------------------------------
    def jni_register_object(self, value: Any) -> int:
        handle = self._jni_next_handle
        self._jni_next_handle += 8
        self._jni_objects[handle] = value
        return handle

    def jni_get_object(self, handle: int) -> Any:
        return self._jni_objects.get(handle)

    def setup_jni_env(self, callbacks: dict[str, Any] | None = None) -> int:
        """Allocate a realistic 232-slot ARM64 JNINativeInterface + JNIEnv* for emulating JNI functions."""
        if callbacks:
            for k, v in callbacks.items():
                self._jni_callbacks[k] = v if callable(v) else (lambda *_a, _v=v: _v)
        if self._jni_env_ptr:
            return self._jni_env_ptr

        uc = self.uc
        vtable_slots = 232
        vtable_ptr = self.malloc(vtable_slots * 8)
        env_ptr = self.malloc(16)
        uc.mem_write(env_ptr, struct.pack("<Q", vtable_ptr))

        def _reg_jni(slot: int, name: str, fn: Callable[[], None]) -> None:
            stub_addr = self._register_stub(f"JNIEnv::{name}", fn)
            uc.mem_write(vtable_ptr + slot * 8, struct.pack("<Q", stub_addr))

        def _default_jni(slot: int) -> Callable[[], None]:
            def _fn() -> None:
                self._jni_calls.append({"slot": slot, "unhandled": True})
                uc.reg_write(A.UC_ARM64_REG_X0, 0)
            return _fn

        # Populate default no-op for all 232 slots first
        unhandled_stub = self._register_stub("JNIEnv::unhandled", _default_jni(-1))
        uc.mem_write(vtable_ptr, struct.pack(f"<{vtable_slots}Q", *([unhandled_stub] * vtable_slots)))

        # Key JNI slot indices (standard NDK jni.h JNINativeInterface)
        def j_get_version() -> None:
            uc.reg_write(A.UC_ARM64_REG_X0, 0x00010006)  # JNI_VERSION_1_6

        def j_find_class() -> None:
            cname = self.read_cstr(int(uc.reg_read(A.UC_ARM64_REG_X1))).decode("utf-8", "replace")
            h = self.jni_register_object(("class", cname))
            self._jni_calls.append({"op": "FindClass", "name": cname, "handle": h})
            uc.reg_write(A.UC_ARM64_REG_X0, h)

        def j_delete_local_ref() -> None:
            pass

        def j_get_method_id(is_static: bool = False) -> Callable[[], None]:
            def _fn() -> None:
                cls_h = int(uc.reg_read(A.UC_ARM64_REG_X1))
                mname = self.read_cstr(int(uc.reg_read(A.UC_ARM64_REG_X2))).decode("utf-8", "replace")
                msig = self.read_cstr(int(uc.reg_read(A.UC_ARM64_REG_X3))).decode("utf-8", "replace")
                cls_obj = self._jni_objects.get(cls_h, ("class", "?"))
                cname = cls_obj[1] if isinstance(cls_obj, tuple) and len(cls_obj) > 1 else str(cls_obj)
                mid = self.jni_register_object(("method", cname, mname, msig, is_static))
                self._jni_calls.append({"op": "GetStaticMethodID" if is_static else "GetMethodID", "class": cname, "name": mname, "sig": msig, "id": mid})
                uc.reg_write(A.UC_ARM64_REG_X0, mid)
            return _fn

        def _invoke_jni_method(kind: str) -> Callable[[], None]:
            def _fn() -> None:
                target_h = int(uc.reg_read(A.UC_ARM64_REG_X1))
                mid = int(uc.reg_read(A.UC_ARM64_REG_X2))
                meta = self._jni_objects.get(mid)
                cname, mname = ("?", "?")
                if isinstance(meta, tuple) and len(meta) >= 3:
                    cname, mname = str(meta[1]), str(meta[2])
                raw_args = [int(uc.reg_read(_XREGS[i])) for i in range(3, 8)]
                self._jni_calls.append({"op": kind, "class": cname, "method": mname, "target": target_h})
                cb = (
                    self._jni_callbacks.get(f"{cname}.{mname}")
                    or self._jni_callbacks.get(mname)
                )
                val = cb(self, target_h, raw_args) if cb else None
                if kind in ("CallIntMethod", "CallStaticIntMethod", "CallLongMethod", "CallStaticLongMethod"):
                    uc.reg_write(A.UC_ARM64_REG_X0, int(val or 0) & 0xFFFFFFFFFFFFFFFF)
                else:
                    if val is None:
                        uc.reg_write(A.UC_ARM64_REG_X0, 0)
                    elif isinstance(val, int) and val in self._jni_objects:
                        uc.reg_write(A.UC_ARM64_REG_X0, val)
                    else:
                        uc.reg_write(A.UC_ARM64_REG_X0, self.jni_register_object(val))
            return _fn

        def j_new_string_utf() -> None:
            s = self.read_cstr(int(uc.reg_read(A.UC_ARM64_REG_X1))).decode("utf-8", "replace")
            uc.reg_write(A.UC_ARM64_REG_X0, self.jni_register_object(s))

        def j_get_string_utf_chars() -> None:
            obj = self._jni_objects.get(int(uc.reg_read(A.UC_ARM64_REG_X1)), "")
            text = obj if isinstance(obj, str) else str(obj)
            ptr = self.alloc_cstr(text)
            is_copy = int(uc.reg_read(A.UC_ARM64_REG_X2))
            if is_copy:
                uc.mem_write(is_copy, b"\x01")
            uc.reg_write(A.UC_ARM64_REG_X0, ptr)

        def j_release_string_utf_chars() -> None:
            self.free(int(uc.reg_read(A.UC_ARM64_REG_X2)))

        def j_get_string_utf_length() -> None:
            obj = self._jni_objects.get(int(uc.reg_read(A.UC_ARM64_REG_X1)), "")
            uc.reg_write(A.UC_ARM64_REG_X0, len(str(obj).encode("utf-8")))

        def j_get_array_length() -> None:
            obj = self._jni_objects.get(int(uc.reg_read(A.UC_ARM64_REG_X1)), b"")
            uc.reg_write(A.UC_ARM64_REG_X0, len(obj) if isinstance(obj, (bytes, bytearray, list)) else 0)

        def j_new_byte_array() -> None:
            ln = int(uc.reg_read(A.UC_ARM64_REG_X1))
            uc.reg_write(A.UC_ARM64_REG_X0, self.jni_register_object(bytearray(max(0, ln))))

        def j_get_byte_array_elements() -> None:
            h = int(uc.reg_read(A.UC_ARM64_REG_X1))
            raw = bytes(self._jni_objects.get(h, b""))
            ptr = self.alloc_bytes(raw)
            is_copy = int(uc.reg_read(A.UC_ARM64_REG_X2))
            if is_copy:
                uc.mem_write(is_copy, b"\x01")
            uc.reg_write(A.UC_ARM64_REG_X0, ptr)

        def j_release_byte_array_elements() -> None:
            h = int(uc.reg_read(A.UC_ARM64_REG_X1))
            ptr = int(uc.reg_read(A.UC_ARM64_REG_X2))
            mode = int(uc.reg_read(A.UC_ARM64_REG_X3))
            cur = self._jni_objects.get(h)
            if isinstance(cur, bytearray) and ptr and mode != 2:  # not JNI_ABORT
                cur[:] = bytes(uc.mem_read(ptr, len(cur)))
            if ptr and mode != 1:  # not JNI_COMMIT
                self.free(ptr)

        def j_get_byte_array_region() -> None:
            h = int(uc.reg_read(A.UC_ARM64_REG_X1))
            start = int(uc.reg_read(A.UC_ARM64_REG_X2))
            ln = int(uc.reg_read(A.UC_ARM64_REG_X3))
            dst = int(uc.reg_read(A.UC_ARM64_REG_X4))
            raw = bytes(self._jni_objects.get(h, b""))
            if dst and ln > 0:
                uc.mem_write(dst, raw[start:start + ln])

        def j_set_byte_array_region() -> None:
            h = int(uc.reg_read(A.UC_ARM64_REG_X1))
            start = int(uc.reg_read(A.UC_ARM64_REG_X2))
            ln = int(uc.reg_read(A.UC_ARM64_REG_X3))
            src = int(uc.reg_read(A.UC_ARM64_REG_X4))
            cur = self._jni_objects.get(h)
            if isinstance(cur, bytearray) and src and ln > 0:
                cur[start:start + ln] = bytes(uc.mem_read(src, ln))

        def j_exception_check() -> None:
            uc.reg_write(A.UC_ARM64_REG_X0, 0)

        def j_exception_clear() -> None:
            pass

        _reg_jni(4, "GetVersion", j_get_version)
        _reg_jni(6, "FindClass", j_find_class)
        _reg_jni(16, "ExceptionClear", j_exception_clear)
        _reg_jni(23, "DeleteLocalRef", j_delete_local_ref)
        _reg_jni(33, "GetMethodID", j_get_method_id(False))
        _reg_jni(34, "CallObjectMethod", _invoke_jni_method("CallObjectMethod"))
        _reg_jni(49, "CallIntMethod", _invoke_jni_method("CallIntMethod"))
        _reg_jni(52, "CallLongMethod", _invoke_jni_method("CallLongMethod"))
        _reg_jni(113, "GetStaticMethodID", j_get_method_id(True))
        _reg_jni(114, "CallStaticObjectMethod", _invoke_jni_method("CallStaticObjectMethod"))
        _reg_jni(129, "CallStaticIntMethod", _invoke_jni_method("CallStaticIntMethod"))
        _reg_jni(132, "CallStaticLongMethod", _invoke_jni_method("CallStaticLongMethod"))
        _reg_jni(167, "NewStringUTF", j_new_string_utf)
        _reg_jni(168, "GetStringUTFLength", j_get_string_utf_length)
        _reg_jni(169, "GetStringUTFChars", j_get_string_utf_chars)
        _reg_jni(170, "ReleaseStringUTFChars", j_release_string_utf_chars)
        _reg_jni(171, "GetArrayLength", j_get_array_length)
        _reg_jni(176, "NewByteArray", j_new_byte_array)
        _reg_jni(184, "GetByteArrayElements", j_get_byte_array_elements)
        _reg_jni(192, "ReleaseByteArrayElements", j_release_byte_array_elements)
        _reg_jni(200, "GetByteArrayRegion", j_get_byte_array_region)
        _reg_jni(208, "SetByteArrayRegion", j_set_byte_array_region)
        _reg_jni(228, "ExceptionCheck", j_exception_check)

        self._jni_env_ptr = env_ptr
        return env_ptr

    # ------------------------------------------------------------------
    # Libc / POSIX / Runtime Stubs
    # ------------------------------------------------------------------
    def _register_stub(self, name: str, fn: Callable[[], None]) -> int:
        addr = self._stub_cursor
        self._stub_cursor += 8
        # Emit `ret` at stub addr; UC_HOOK_CODE intercepts before executing `ret`
        self.uc.mem_write(addr, struct.pack("<I", 0xD65F03C0))
        self._stubs[addr] = (name, fn)
        self._stub_by_name[name] = addr
        return addr

    def _get_or_create_stub(self, name: str) -> int:
        if name in self._stub_by_name:
            return self._stub_by_name[name]
        # Strip version suffix like `memcpy@LIBC`
        base = name.split("@", 1)[0]
        if base in self._stub_by_name:
            return self._stub_by_name[base]

        def _default_noop() -> None:
            self.stub_calls.append({"name": name, "unhandled": True})
            self.uc.reg_write(A.UC_ARM64_REG_X0, 0)

        return self._register_stub(name, _default_noop)

    def _on_stub_code(self, uc: Uc, addr: int, size: int, user_data: Any) -> None:
        if addr == _SENTINEL:
            uc.emu_stop()
            return
        entry = self._stubs.get(addr)
        if entry is not None:
            _name, fn = entry
            fn()

    def _register_default_stubs(self) -> None:
        uc = self.uc

        def s_malloc() -> None:
            sz = uc.reg_read(A.UC_ARM64_REG_X0)
            uc.reg_write(A.UC_ARM64_REG_X0, self.malloc(int(sz)))

        def s_calloc() -> None:
            nm = int(uc.reg_read(A.UC_ARM64_REG_X0))
            sz = int(uc.reg_read(A.UC_ARM64_REG_X1))
            total = max(1, nm * sz)
            p = self.malloc(total)
            uc.mem_write(p, b"\x00" * total)
            uc.reg_write(A.UC_ARM64_REG_X0, p)

        def s_free() -> None:
            p = int(uc.reg_read(A.UC_ARM64_REG_X0))
            # Scan buffer right before free for ephemeral AES-128 key schedules (e.g. L3 st->mix_aes!)
            cap = self._allocs.get(p)
            if cap and cap >= 176:
                try:
                    raw = bytes(uc.mem_read(p, min(cap, 65536)))
                    for h in scan_buffer_aes128_schedules(raw, p):
                        if h["keyHex"] not in self._seen_keys:
                            self._seen_keys.add(h["keyHex"])
                            self.aes_schedules_captured.append({
                                **h,
                                "region": self._classify_addr_region(int(h["addr"], 16)),
                                "source": "pre-free-scan",
                            })
                except Exception:
                    pass
            self.free(p)

        def s_memcpy() -> None:
            dst = int(uc.reg_read(A.UC_ARM64_REG_X0))
            src = int(uc.reg_read(A.UC_ARM64_REG_X1))
            n = int(uc.reg_read(A.UC_ARM64_REG_X2))
            if n > 0:
                uc.mem_write(dst, bytes(uc.mem_read(src, n)))
            uc.reg_write(A.UC_ARM64_REG_X0, dst)

        def s_memset() -> None:
            dst = int(uc.reg_read(A.UC_ARM64_REG_X0))
            val = int(uc.reg_read(A.UC_ARM64_REG_X1)) & 0xFF
            n = int(uc.reg_read(A.UC_ARM64_REG_X2))
            if n >= 176 and val == 0:
                # Capture any AES-128 key schedule right before it gets zeroized!
                try:
                    raw = bytes(uc.mem_read(dst, min(n, 65536)))
                    for h in scan_buffer_aes128_schedules(raw, dst):
                        if h["keyHex"] not in self._seen_keys:
                            self._seen_keys.add(h["keyHex"])
                            self.aes_schedules_captured.append({
                                **h,
                                "region": self._classify_addr_region(int(h["addr"], 16)),
                                "source": "pre-zeroize-scan",
                            })
                except Exception:
                    pass
            if n > 0:
                uc.mem_write(dst, bytes([val]) * n)
            uc.reg_write(A.UC_ARM64_REG_X0, dst)

        def s_strlen() -> None:
            s = self.read_cstr(int(uc.reg_read(A.UC_ARM64_REG_X0)))
            uc.reg_write(A.UC_ARM64_REG_X0, len(s))

        def s_strstr() -> None:
            hay_ptr = int(uc.reg_read(A.UC_ARM64_REG_X0))
            hay = self.read_cstr(hay_ptr)
            ndl = self.read_cstr(int(uc.reg_read(A.UC_ARM64_REG_X1)))
            idx = hay.find(ndl)
            uc.reg_write(A.UC_ARM64_REG_X0, (hay_ptr + idx) if idx >= 0 else 0)

        def s_atoi() -> None:
            s = self.read_cstr(int(uc.reg_read(A.UC_ARM64_REG_X0))).decode("ascii", "ignore").strip()
            val = 0
            sign = 1
            if s.startswith("-"):
                sign = -1
                s = s[1:]
            digits = ""
            for ch in s:
                if ch.isdigit():
                    digits += ch
                else:
                    break
            if digits:
                val = sign * int(digits)
            uc.reg_write(A.UC_ARM64_REG_X0, val & 0xFFFFFFFF)

        def _format_from_args(dst: int, cap: int, fmt_ptr: int, var_regs: list[int]) -> None:
            fmt = self.read_cstr(fmt_ptr).decode("latin1")
            vi = 0
            out = []
            i = 0
            while i < len(fmt):
                if fmt[i] == "%" and i + 1 < len(fmt):
                    j = i + 1
                    while j < len(fmt) and fmt[j] in "0123456789.-+ #llz":
                        j += 1
                    spec = fmt[i + 1:j + 1] if j < len(fmt) else ""
                    conv = fmt[j] if j < len(fmt) else ""
                    if conv == "%":
                        out.append("%")
                    elif conv in ("d", "i", "u"):
                        v = var_regs[vi] if vi < len(var_regs) else 0
                        vi += 1
                        if conv == "u" and "ll" not in spec:
                            v &= 0xFFFFFFFF
                        out.append(str(v))
                    elif conv in ("x", "X"):
                        v = var_regs[vi] if vi < len(var_regs) else 0
                        vi += 1
                        if "ll" not in spec:
                            v &= 0xFFFFFFFF
                        width_str = "".join(c for c in spec[:-1] if c.isdigit())
                        pad_zero = spec.startswith("0")
                        width = int(width_str) if width_str else 0
                        s_val = format(v, f"{'0' if pad_zero else ''}{width}{conv}")
                        out.append(s_val)
                    elif conv == "s":
                        ptr = var_regs[vi] if vi < len(var_regs) else 0
                        vi += 1
                        out.append(self.read_cstr(ptr).decode("latin1"))
                    i = j + 1
                else:
                    out.append(fmt[i])
                    i += 1
            rendered = "".join(out).encode("latin1")
            if cap > 0:
                trimmed = rendered[:cap - 1]
                uc.mem_write(dst, trimmed + b"\x00")
            uc.reg_write(A.UC_ARM64_REG_X0, len(rendered))

        def _read_aapcs64_va_list(ap_ptr: int, max_args: int = 8) -> list[int]:
            """Read GP integer/pointer args from an ARM64 AAPCS64 va_list struct."""
            stack_p, gr_top, _vr_top, gr_offs, _vr_offs = struct.unpack("<QQQii", bytes(uc.mem_read(ap_ptr, 32)))
            args: list[int] = []
            while len(args) < max_args:
                if gr_offs < 0:
                    addr = gr_top + gr_offs
                    gr_offs += 8
                else:
                    addr = stack_p
                    stack_p += 8
                try:
                    args.append(struct.unpack("<Q", bytes(uc.mem_read(addr, 8)))[0])
                except Exception:
                    break
            return args

        def s_snprintf() -> None:
            dst = int(uc.reg_read(A.UC_ARM64_REG_X0))
            cap = int(uc.reg_read(A.UC_ARM64_REG_X1))
            fmt_ptr = int(uc.reg_read(A.UC_ARM64_REG_X2))
            _format_from_args(dst, cap, fmt_ptr, [int(uc.reg_read(_XREGS[i])) for i in range(3, 8)])

        def s_snprintf_chk() -> None:
            dst = int(uc.reg_read(A.UC_ARM64_REG_X0))
            cap = int(uc.reg_read(A.UC_ARM64_REG_X1))
            fmt_ptr = int(uc.reg_read(A.UC_ARM64_REG_X4))
            _format_from_args(dst, cap, fmt_ptr, [int(uc.reg_read(_XREGS[i])) for i in range(5, 8)])

        def s_vsnprintf() -> None:
            dst = int(uc.reg_read(A.UC_ARM64_REG_X0))
            cap = int(uc.reg_read(A.UC_ARM64_REG_X1))
            fmt_ptr = int(uc.reg_read(A.UC_ARM64_REG_X2))
            ap_ptr = int(uc.reg_read(A.UC_ARM64_REG_X3))
            _format_from_args(dst, cap, fmt_ptr, _read_aapcs64_va_list(ap_ptr))

        def s_vsnprintf_chk() -> None:
            dst = int(uc.reg_read(A.UC_ARM64_REG_X0))
            cap = int(uc.reg_read(A.UC_ARM64_REG_X1))
            fmt_ptr = int(uc.reg_read(A.UC_ARM64_REG_X4))
            ap_ptr = int(uc.reg_read(A.UC_ARM64_REG_X5))
            _format_from_args(dst, cap, fmt_ptr, _read_aapcs64_va_list(ap_ptr))

        def s_gettimeofday() -> None:
            tv = int(uc.reg_read(A.UC_ARM64_REG_X0))
            if tv:
                uc.mem_write(tv, struct.pack("<QQ", self.fixed_time_sec, 123456))
            uc.reg_write(A.UC_ARM64_REG_X0, 0)

        def s_mmap() -> None:
            sz = _align_up(max(4096, int(uc.reg_read(A.UC_ARM64_REG_X1))))
            p = self.malloc(sz)
            uc.mem_write(p, b"\x00" * sz)
            self._mmap_regions[p] = sz
            uc.reg_write(A.UC_ARM64_REG_X0, p)

        def s_munmap() -> None:
            p = int(uc.reg_read(A.UC_ARM64_REG_X0))
            self._mmap_regions.pop(p, None)
            self.free(p)
            uc.reg_write(A.UC_ARM64_REG_X0, 0)

        def s_getauxval() -> None:
            kind = int(uc.reg_read(A.UC_ARM64_REG_X0))
            # Realistic ARM64 HWCAP (AES + PMULL + SHA1 + SHA2) — fixes DroidGuard vpaes mismatch!
            val = {16: 0x1FFC7FFF, 26: 0x1F, 6: 4096, 17: 100}.get(kind, 0)
            uc.reg_write(A.UC_ARM64_REG_X0, val)

        def s_stack_chk_fail() -> None:
            uc.emu_stop()
            raise RuntimeError("__stack_chk_fail triggered inside emulator")

        def s_pthread_once() -> None:
            once_ptr = int(uc.reg_read(A.UC_ARM64_REG_X0))
            init_fn = int(uc.reg_read(A.UC_ARM64_REG_X1))
            if once_ptr not in self._pthread_once_done and init_fn:
                self._pthread_once_done.add(once_ptr)
                # Execute init_fn synchronously preserving caller LR
                saved_lr = uc.reg_read(A.UC_ARM64_REG_LR)
                uc.reg_write(A.UC_ARM64_REG_LR, _SENTINEL)
                uc.emu_start(init_fn, _SENTINEL, count=2_000_000)
                uc.reg_write(A.UC_ARM64_REG_LR, saved_lr)
            uc.reg_write(A.UC_ARM64_REG_X0, 0)

        def s_realloc() -> None:
            old_p = int(uc.reg_read(A.UC_ARM64_REG_X0))
            new_sz = int(uc.reg_read(A.UC_ARM64_REG_X1))
            if old_p == 0:
                uc.reg_write(A.UC_ARM64_REG_X0, self.malloc(new_sz))
                return
            if new_sz == 0:
                self.free(old_p)
                uc.reg_write(A.UC_ARM64_REG_X0, 0)
                return
            old_cap = self._allocs.get(old_p, 0)
            if old_cap >= new_sz:
                uc.reg_write(A.UC_ARM64_REG_X0, old_p)
                return
            new_p = self.malloc(new_sz)
            if old_cap > 0:
                uc.mem_write(new_p, bytes(uc.mem_read(old_p, old_cap)))
            self.free(old_p)
            uc.reg_write(A.UC_ARM64_REG_X0, new_p)

        def s_strcpy() -> None:
            dst = int(uc.reg_read(A.UC_ARM64_REG_X0))
            src = int(uc.reg_read(A.UC_ARM64_REG_X1))
            s = self.read_cstr(src)
            uc.mem_write(dst, s + b"\x00")
            uc.reg_write(A.UC_ARM64_REG_X0, dst)

        def s_strncpy() -> None:
            dst = int(uc.reg_read(A.UC_ARM64_REG_X0))
            src = int(uc.reg_read(A.UC_ARM64_REG_X1))
            n = int(uc.reg_read(A.UC_ARM64_REG_X2))
            s = self.read_cstr(src, max_len=n)
            if len(s) < n:
                s = s + b"\x00" * (n - len(s))
            else:
                s = s[:n]
            if n > 0:
                uc.mem_write(dst, s)
            uc.reg_write(A.UC_ARM64_REG_X0, dst)

        def s_strcmp() -> None:
            a = self.read_cstr(int(uc.reg_read(A.UC_ARM64_REG_X0)))
            b = self.read_cstr(int(uc.reg_read(A.UC_ARM64_REG_X1)))
            uc.reg_write(A.UC_ARM64_REG_X0, 0 if a == b else (1 if a > b else 0xFFFFFFFF))

        def s_strncmp() -> None:
            n = int(uc.reg_read(A.UC_ARM64_REG_X2))
            a = self.read_cstr(int(uc.reg_read(A.UC_ARM64_REG_X0)), max_len=n)[:n]
            b = self.read_cstr(int(uc.reg_read(A.UC_ARM64_REG_X1)), max_len=n)[:n]
            uc.reg_write(A.UC_ARM64_REG_X0, 0 if a == b else (1 if a > b else 0xFFFFFFFF))

        def s_memcmp() -> None:
            p1 = int(uc.reg_read(A.UC_ARM64_REG_X0))
            p2 = int(uc.reg_read(A.UC_ARM64_REG_X1))
            n = int(uc.reg_read(A.UC_ARM64_REG_X2))
            a = bytes(uc.mem_read(p1, n)) if n > 0 else b""
            b = bytes(uc.mem_read(p2, n)) if n > 0 else b""
            uc.reg_write(A.UC_ARM64_REG_X0, 0 if a == b else (1 if a > b else 0xFFFFFFFF))

        def s_strchr() -> None:
            p = int(uc.reg_read(A.UC_ARM64_REG_X0))
            ch = int(uc.reg_read(A.UC_ARM64_REG_X1)) & 0xFF
            s = self.read_cstr(p)
            if ch == 0:
                uc.reg_write(A.UC_ARM64_REG_X0, p + len(s))
                return
            idx = s.find(bytes([ch]))
            uc.reg_write(A.UC_ARM64_REG_X0, (p + idx) if idx >= 0 else 0)

        def s_memchr() -> None:
            p = int(uc.reg_read(A.UC_ARM64_REG_X0))
            ch = int(uc.reg_read(A.UC_ARM64_REG_X1)) & 0xFF
            n = int(uc.reg_read(A.UC_ARM64_REG_X2))
            buf = bytes(uc.mem_read(p, n)) if n > 0 else b""
            idx = buf.find(bytes([ch]))
            uc.reg_write(A.UC_ARM64_REG_X0, (p + idx) if idx >= 0 else 0)

        for name, fn in [
            ("malloc", s_malloc),
            ("calloc", s_calloc),
            ("realloc", s_realloc),
            ("free", s_free),
            ("memcpy", s_memcpy),
            ("__memcpy_chk", s_memcpy),
            ("memmove", s_memcpy),
            ("__memmove_chk", s_memcpy),
            ("memset", s_memset),
            ("__memset_chk", s_memset),
            ("memcmp", s_memcmp),
            ("memchr", s_memchr),
            ("strlen", s_strlen),
            ("__strlen_chk", s_strlen),
            ("strcpy", s_strcpy),
            ("__strcpy_chk", s_strcpy),
            ("strncpy", s_strncpy),
            ("__strncpy_chk", s_strncpy),
            ("strcmp", s_strcmp),
            ("strncmp", s_strncmp),
            ("strchr", s_strchr),
            ("strstr", s_strstr),
            ("atoi", s_atoi),
            ("snprintf", s_snprintf),
            ("__snprintf_chk", s_snprintf_chk),
            ("vsnprintf", s_vsnprintf),
            ("__vsnprintf_chk", s_vsnprintf_chk),
            ("gettimeofday", s_gettimeofday),
            ("mmap", s_mmap),
            ("munmap", s_munmap),
            ("getauxval", s_getauxval),
            ("pthread_once", s_pthread_once),
            ("__stack_chk_fail", s_stack_chk_fail),
            ("__cxa_atexit", lambda: uc.reg_write(A.UC_ARM64_REG_X0, 0)),
        ]:
            self._register_stub(name, fn)

    def _classify_addr_region(self, addr: int) -> str:
        if _HEAP_BASE <= addr < _HEAP_BASE + _HEAP_SIZE:
            return "heap"
        if _STACK_BASE <= addr < _STACK_BASE + _STACK_SIZE:
            return "stack"
        if _TLS_BASE <= addr < _TLS_BASE + _PAGE:
            return "tls"
        if _STUB_BASE <= addr < _STUB_BASE + _STUB_SIZE:
            return "stub"
        if self.img is not None:
            for seg in self.img.segments:
                lo = seg.vaddr + self.image_slide
                if lo <= addr < lo + seg.memsz:
                    return "image"
        return "other"

    def memory_map_summary(self) -> dict[str, Any]:
        return {
            "imageBase": hex(self.image_base),
            "imageSlide": hex(self.image_slide),
            "heapBase": hex(_HEAP_BASE),
            "heapSize": _HEAP_SIZE,
            "stackBase": hex(_STACK_BASE),
            "stackTop": hex(_STACK_BASE + _STACK_SIZE),
            "tlsBase": hex(_TLS_BASE),
        }

    # ------------------------------------------------------------------
    # Linux ARM64 Direct Syscall (`svc #0`) Handler — NO double PC+=4!
    # ------------------------------------------------------------------
    def _on_intr(self, uc: Uc, intno: int, user_data: Any) -> None:
        nr = int(uc.reg_read(A.UC_ARM64_REG_X8))
        x0 = int(uc.reg_read(A.UC_ARM64_REG_X0))
        x1 = int(uc.reg_read(A.UC_ARM64_REG_X1))
        x2 = int(uc.reg_read(A.UC_ARM64_REG_X2))
        ret = -38  # -ENOSYS
        detail: dict[str, Any] = {
            "nr": nr,
            "name": lookup_arm64_syscall_name(nr, darwin=False),
            "pc": hex(uc.reg_read(A.UC_ARM64_REG_PC)),
        }

        if nr == 56:  # openat
            path = self.read_cstr(x1).decode("utf-8", "replace")
            detail["path"] = path
            if path == "/proc/self/status":
                content = f"Name:\tvmp_emu\nPid:\t12345\nTracerPid:\t{self.tracer_pid}\n".encode("ascii")
                fd = self._next_fd
                self._next_fd += 1
                self._fds[fd] = (content, 0)
                ret = fd
            else:
                ret = -2  # -ENOENT
        elif nr == 63:  # read
            entry = self._fds.get(x0)
            if entry is None:
                ret = -9  # -EBADF
            else:
                data, pos = entry
                chunk = data[pos:pos + x2]
                if chunk:
                    uc.mem_write(x1, chunk)
                self._fds[x0] = (data, pos + len(chunk))
                ret = len(chunk)
        elif nr == 57:  # close
            self._fds.pop(x0, None)
            ret = 0
        elif nr == 178:  # gettid
            ret = 12345
        elif nr == 172:  # getpid
            ret = 12345
        elif nr == 113:  # clock_gettime
            if x1:
                uc.mem_write(x1, struct.pack("<QQ", self.fixed_time_sec, 123456000))
            ret = 0
        elif nr == 278:  # getrandom
            if x0 and x1:
                uc.mem_write(x0, bytes((i * 37 + 11) & 0xFF for i in range(min(x1, 4096))))
                ret = min(x1, 4096)
            else:
                ret = 0

        detail["ret"] = ret
        self.syscalls.append(detail)
        uc.reg_write(A.UC_ARM64_REG_X0, ret & 0xFFFFFFFFFFFFFFFF)

    # ------------------------------------------------------------------
    # High-Level Execution & VMP Primitives
    # ------------------------------------------------------------------
    def run_call(
        self,
        target: str | int,
        args: list[int] | tuple[int, ...] = (),
        *,
        max_insns: int = 25_000_000,
        record_trace: bool = False,
        record_mem: bool = False,
        max_trace_rows: int = 262144,
        skip_insns: int = 0,
        count_insns: bool = False,
        hook_pcs: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        addr = self.resolve_symbol(target)
        sp = _STACK_BASE + _STACK_SIZE - 0x4000
        self.uc.reg_write(A.UC_ARM64_REG_SP, sp)
        self.uc.reg_write(A.UC_ARM64_REG_X29, sp)
        self.uc.reg_write(A.UC_ARM64_REG_LR, _SENTINEL)
        for i in range(8):
            self.uc.reg_write(_XREGS[i], int(args[i]) if i < len(args) else 0)
        for i in range(8, len(args)):
            self.uc.mem_write(sp + (i - 8) * 8, struct.pack("<Q", int(args[i]) & 0xFFFFFFFFFFFFFFFF))

        trace_rows: list[dict[str, Any]] = []
        hook_hits: list[dict[str, Any]] = []
        hooks: list[int] = []
        insn_count = [0]

        def _reg_id(rname: str) -> int | None:
            rn = rname.strip().lower()
            if rn == "sp":
                return A.UC_ARM64_REG_SP
            if rn in ("lr", "x30"):
                return A.UC_ARM64_REG_LR
            if rn == "pc":
                return A.UC_ARM64_REG_PC
            if rn.startswith(("x", "w")) and rn[1:].isdigit():
                idx = int(rn[1:])
                if 0 <= idx <= 30:
                    return _XREGS[idx]
            return None

        if hook_pcs:
            for spec in hook_pcs[:8]:
                raw_pc = spec.get("pc")
                if raw_pc is None:
                    continue
                if isinstance(raw_pc, str) and not raw_pc.startswith(("0x", "0X")) and not raw_pc.isdigit():
                    hpc = self.resolve_symbol(raw_pc)
                else:
                    hpc = int(raw_pc, 0) if isinstance(raw_pc, str) else int(raw_pc)
                    if hpc < _IMG_BASE and self.image_slide:
                        hpc += self.image_slide
                max_h = max(1, min(int(spec.get("max_hits", 16)), 128))
                reg_names = [str(r).lower() for r in (spec.get("regs") or ["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "sp", "lr"])]
                derefs = list(spec.get("deref") or [])[:6]
                label = str(spec.get("label") or raw_pc)
                hit_ctr = [0]

                def _make_bp(
                    _hpc: int = hpc,
                    _label: str = label,
                    _max_h: int = max_h,
                    _regs: list[str] = reg_names,
                    _derefs: list[dict[str, Any]] = derefs,
                    _ctr: list[int] = hit_ctr,
                ) -> Callable[..., None]:
                    def _on_bp(uc_b: Uc, pc_b: int, _sz: int, _u: Any) -> None:
                        if _ctr[0] >= _max_h:
                            return
                        _ctr[0] += 1
                        reg_vals: dict[str, str] = {}
                        for rn in _regs:
                            rid = _reg_id(rn)
                            if rid is not None:
                                v = int(uc_b.reg_read(rid))
                                if rn.startswith("w"):
                                    v &= 0xFFFFFFFF
                                reg_vals[rn] = hex(v)
                        deref_out: list[dict[str, Any]] = []
                        for d in _derefs:
                            dr = str(d.get("reg") or "").lower()
                            rid = _reg_id(dr)
                            dsz = max(1, min(int(d.get("size", 64)), 4096))
                            doff = int(d.get("offset", 0))
                            if rid is None:
                                continue
                            ptr = (int(uc_b.reg_read(rid)) + doff) & 0xFFFFFFFFFFFFFFFF
                            try:
                                raw_b = bytes(uc_b.mem_read(ptr, dsz))
                                asc = "".join(chr(b) if 32 <= b < 127 else "." for b in raw_b[:256])
                                deref_out.append({
                                    "reg": dr,
                                    "addr": hex(ptr),
                                    "region": self._classify_addr_region(ptr),
                                    "size": len(raw_b),
                                    "hex": raw_b.hex(),
                                    "asciiPreview": asc,
                                })
                            except Exception as exc:
                                deref_out.append({"reg": dr, "addr": hex(ptr), "error": str(exc)})
                        entry: dict[str, Any] = {
                            "label": _label,
                            "hit": _ctr[0],
                            "pc": hex(pc_b),
                            "fileVa": hex(pc_b - self.image_slide) if self.image_slide and pc_b >= self.image_slide else hex(pc_b),
                            "regs": reg_vals,
                        }
                        if deref_out:
                            entry["deref"] = deref_out
                        hook_hits.append(entry)
                    return _on_bp

                hooks.append(self.uc.hook_add(UC_HOOK_CODE, _make_bp(), begin=hpc, end=hpc))

        if record_trace:
            def _on_insn(uc: Uc, pc: int, size: int, _u: Any) -> None:
                if _STUB_BASE <= pc < _STUB_BASE + _STUB_SIZE:
                    return
                seq = insn_count[0]
                insn_count[0] = seq + 1
                if seq < skip_insns or len(trace_rows) >= max_trace_rows:
                    return
                raw = bytes(uc.mem_read(pc, 4))
                dis = list(self.md.disasm(raw, pc))
                text = f"{dis[0].mnemonic} {dis[0].op_str}".strip() if dis else f".word {struct.unpack('<I', raw)[0]:#x}"
                trace_rows.append({
                    "seq": seq,
                    "addr": hex(pc),
                    "text": text,
                    "sp": hex(uc.reg_read(A.UC_ARM64_REG_SP)),
                })

            hooks.append(self.uc.hook_add(UC_HOOK_CODE, _on_insn))

            if record_mem:
                def _on_mem(uc: Uc, access: int, maddr: int, msize: int, value: int, _u: Any) -> None:
                    if not trace_rows:
                        return
                    row = trace_rows[-1]
                    mem_list = row.setdefault("mem", [])
                    if len(mem_list) >= 2:
                        return
                    is_write = access == UC_HOOK_MEM_WRITE
                    if not is_write:
                        try:
                            raw_v = bytes(uc.mem_read(maddr, min(msize, 8)))
                            val_int = int.from_bytes(raw_v, "little")
                        except Exception:
                            val_int = 0
                    else:
                        val_int = value & ((1 << (min(msize, 8) * 8)) - 1)
                    mem_list.append({
                        "op": "w" if is_write else "r",
                        "addr": hex(maddr),
                        "size": int(msize),
                        "val": hex(val_int),
                    })

                hooks.append(self.uc.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, _on_mem))
        elif count_insns:
            def _on_block(_uc: Uc, pc: int, size: int, _u: Any) -> None:
                if _STUB_BASE <= pc < _STUB_BASE + _STUB_SIZE:
                    return
                insn_count[0] += max(1, size // 4)

            hooks.append(self.uc.hook_add(UC_HOOK_BLOCK, _on_block))

        try:
            self.uc.emu_start(addr, _SENTINEL, count=max_insns)
        finally:
            for h in hooks:
                self.uc.hook_del(h)

        # Scan active heap & stack for live AES-128 and AES-256 schedules
        end_pc = int(self.uc.reg_read(A.UC_ARM64_REG_PC))
        completed = (end_pc == _SENTINEL)
        live_scheds = self.scan_live_aes_schedules()
        out: dict[str, Any] = {
            "target": hex(addr),
            "returnX0": int(self.uc.reg_read(A.UC_ARM64_REG_X0)),
            "completed": completed,
            "endPc": hex(end_pc),
            "stopReason": "returned" if completed else "max_insns_reached",
            "executedInsns": insn_count[0] if (record_trace or count_insns) else None,
            "memoryMap": self.memory_map_summary(),
            "syscalls": list(self.syscalls),
            "jniCalls": list(self._jni_calls),
            "lazyPagesFetched": list(self.lazy_pages_fetched),
            "aesSchedules": live_scheds,
            "traceRows": trace_rows,
        }
        if hook_pcs:
            out["hookHits"] = hook_hits
        return out

    def scan_live_aes_schedules(self) -> list[dict[str, Any]]:
        found = list(self.aes_schedules_captured)
        seen = {h["keyHex"] for h in found}

        def _collect(buf: bytes, base: int, source: str) -> None:
            for h in scan_buffer_aes128_schedules(buf, base) + scan_buffer_aes256_schedules(buf, base):
                if h["keyHex"] not in seen:
                    seen.add(h["keyHex"])
                    found.append({
                        **h,
                        "region": self._classify_addr_region(int(h["addr"], 16)),
                        "source": source,
                    })

        # 1. Scan active heap
        used = self._heap_cursor - _HEAP_BASE
        if used >= 176:
            heap_bytes = bytes(self.uc.mem_read(_HEAP_BASE, min(used, 4 * 1024 * 1024)))
            _collect(heap_bytes, _HEAP_BASE, "live-heap-scan")
        # 2. Scan active stack frame window (catches stack-allocated transient key schedules)
        stack_top = _STACK_BASE + _STACK_SIZE
        stack_lo = max(_STACK_BASE, stack_top - 0x20000)
        stack_bytes = bytes(self.uc.mem_read(stack_lo, stack_top - stack_lo))
        _collect(stack_bytes, stack_lo, "live-stack-scan")
        return found

    def trace_dispatch(
        self,
        target: str | int,
        args: list[int] | tuple[int, ...] = (),
        *,
        dispatch_pc: int | str,
        target_reg: str | None = None,
        opcode_reg: str | None = None,
        max_insns: int = 5_000_000,
        max_events: int = 4096,
        probe_opcodes: bool = False,
        probe_range: int = 256,
        probe_steps: int = 40,
    ) -> dict[str, Any]:
        """Observe dynamic VMP dispatch hits at `dispatch_pc` and optionally snapshot CPU state at the
        first hit to actively probe `0..probe_range-1` opcodes -> handler targets (DroidGuard sim_dispatch).
        """
        entry_addr = self.resolve_symbol(target)
        disp_va = int(dispatch_pc, 0) if isinstance(dispatch_pc, str) else int(dispatch_pc)
        if disp_va < _IMG_BASE and self.image_slide:
            disp_va += self.image_slide

        def _reg_const(name: str | None) -> int | None:
            if not name:
                return None
            n = name.strip().lower()
            if n.startswith(("x", "w")) and n[1:].isdigit():
                idx = int(n[1:])
                if 0 <= idx <= 30:
                    return _XREGS[idx]
            return None

        tgt_rc = _reg_const(target_reg)
        op_rc = _reg_const(opcode_reg)

        sp = _STACK_BASE + _STACK_SIZE - 0x4000
        self.uc.reg_write(A.UC_ARM64_REG_SP, sp)
        self.uc.reg_write(A.UC_ARM64_REG_X29, sp)
        self.uc.reg_write(A.UC_ARM64_REG_LR, _SENTINEL)
        for i in range(8):
            self.uc.reg_write(_XREGS[i], int(args[i]) if i < len(args) else 0)
        for i in range(8, len(args)):
            self.uc.mem_write(sp + (i - 8) * 8, struct.pack("<Q", int(args[i]) & 0xFFFFFFFFFFFFFFFF))

        events: list[dict[str, Any]] = []
        handler_counts: dict[str, int] = {}
        opcode_to_handler: dict[str, str] = {}
        wait_next = [False]
        snapshot_ctx: list[Any] = []
        snapshot_regs: dict[str, int] = {}

        def _on_code(uc: Uc, pc: int, size: int, _u: Any) -> None:
            if wait_next[0]:
                wait_next[0] = False
                if events:
                    h_hex = hex(pc)
                    events[-1]["handlerPc"] = h_hex
                    handler_counts[h_hex] = handler_counts.get(h_hex, 0) + 1
                    op_val = events[-1].get("opcode")
                    if op_val is not None:
                        opcode_to_handler[str(op_val)] = h_hex
            if pc == disp_va:
                if probe_opcodes and not snapshot_ctx:
                    snapshot_ctx.append(uc.context_save())
                    snapshot_regs["pc"] = pc
                ev: dict[str, Any] = {"hit": len(events), "pc": hex(pc)}
                if op_rc is not None:
                    ev["opcode"] = int(uc.reg_read(op_rc)) & 0xFFFF
                if tgt_rc is not None:
                    ev["targetRegVal"] = hex(int(uc.reg_read(tgt_rc)))
                if len(events) < max_events:
                    events.append(ev)
                    wait_next[0] = True

        h = self.uc.hook_add(UC_HOOK_CODE, _on_code)
        try:
            self.uc.emu_start(entry_addr, _SENTINEL, count=max_insns)
        finally:
            self.uc.hook_del(h)

        ret_x0 = int(self.uc.reg_read(A.UC_ARM64_REG_X0))
        probed_map: dict[str, str] = {}
        if probe_opcodes and snapshot_ctx and op_rc is not None:
            saved_ctx = snapshot_ctx[0]
            # Snapshot active stack frame for rollback between probes
            sp_now = int(self.uc.reg_read(A.UC_ARM64_REG_SP))
            st_lo = max(_STACK_BASE, _align_down(sp_now - 0x4000))
            st_hi = min(_STACK_BASE + _STACK_SIZE, st_lo + 0x10000)
            saved_stack = bytes(self.uc.mem_read(st_lo, st_hi - st_lo))
            for cand in range(max(1, min(probe_range, 256))):
                self.uc.context_restore(saved_ctx)
                self.uc.mem_write(st_lo, saved_stack)
                self.uc.reg_write(op_rc, cand)
                landing: list[int] = []

                def _probe_cb(uc_p: Uc, pc_p: int, _sz: int, _u: Any) -> None:
                    if pc_p != disp_va and not landing:
                        landing.append(pc_p)
                        uc_p.emu_stop()

                ph = self.uc.hook_add(UC_HOOK_CODE, _probe_cb)
                try:
                    self.uc.emu_start(disp_va, _SENTINEL, count=probe_steps)
                except Exception:
                    pass
                finally:
                    self.uc.hook_del(ph)
                if landing:
                    probed_map[str(cand)] = hex(landing[0])
            self.uc.context_restore(saved_ctx)
            self.uc.mem_write(st_lo, saved_stack)

        handler_disasm: dict[str, list[str]] = {}
        ordered_handlers: list[str] = [h for h, _ in sorted(handler_counts.items(), key=lambda kv: -kv[1])]
        for hv in probed_map.values():
            if hv not in ordered_handlers:
                ordered_handlers.append(hv)
        for h_hex in ordered_handlers[:32]:
            try:
                h_va = int(h_hex, 16)
                code = bytes(self.uc.mem_read(h_va, 48))
                lines: list[str] = []
                for ins in self.md.disasm(code, h_va):
                    fva = ins.address - self.image_slide if (self.image_slide and ins.address >= self.image_slide) else ins.address
                    lines.append(f"{fva:#x}: {ins.mnemonic} {ins.op_str}".strip())
                    if ins.mnemonic in {"b", "br", "ret", "retaa", "retab"} and len(lines) >= 2:
                        break
                handler_disasm[h_hex] = lines
            except Exception:
                pass

        return {
            "target": hex(entry_addr),
            "dispatchPc": hex(disp_va),
            "imageSlide": hex(self.image_slide),
            "returnX0": ret_x0,
            "totalDispatchHits": len(events),
            "uniqueHandlers": len(handler_counts),
            "handlerCounts": dict(sorted(handler_counts.items(), key=lambda kv: -kv[1])[:64]),
            "observedOpcodeMap": opcode_to_handler,
            "probedOpcodeMap": probed_map,
            "handlerDisasm": handler_disasm,
            "sampleEvents": events[:64],
            "aesSchedules": self.scan_live_aes_schedules(),
        }

    @classmethod
    def diff_calls(
        cls,
        binary_path: str | Path,
        target: str | int,
        setup_a: Callable[["Arm64EmuWorkbench"], tuple[list[int], Callable[["Arm64EmuWorkbench"], bytes]]],
        setup_b: Callable[["Arm64EmuWorkbench"], tuple[list[int], Callable[["Arm64EmuWorkbench"], bytes]]],
        *,
        max_insns: int = 2_000_000,
        max_trace_rows: int = 32768,
        image_base: int = _IMG_BASE,
    ) -> dict[str, Any]:
        """Run two isolated emulations on different inputs and locate the exact first PC & memory divergence."""
        wb_a = cls(binary_path, image_base=image_base)
        args_a, read_a = setup_a(wb_a)
        res_a = wb_a.run_call(target, args_a, max_insns=max_insns, record_trace=True, record_mem=True, max_trace_rows=max_trace_rows)
        out_a = read_a(wb_a)

        wb_b = cls(binary_path, image_base=image_base)
        args_b, read_b = setup_b(wb_b)
        res_b = wb_b.run_call(target, args_b, max_insns=max_insns, record_trace=True, record_mem=True, max_trace_rows=max_trace_rows)
        out_b = read_b(wb_b)

        rows_a, rows_b = res_a["traceRows"], res_b["traceRows"]
        first_pc_div: dict[str, Any] | None = None
        first_mem_div: dict[str, Any] | None = None
        for i in range(min(len(rows_a), len(rows_b))):
            ra, rb = rows_a[i], rows_b[i]
            if first_pc_div is None and ra["addr"] != rb["addr"]:
                first_pc_div = {"seq": i, "pcA": ra["addr"], "textA": ra["text"], "pcB": rb["addr"], "textB": rb["text"]}
            if first_mem_div is None:
                ma = ra.get("mem") or []
                mb = rb.get("mem") or []
                if ma != mb:
                    first_mem_div = {"seq": i, "pc": ra["addr"], "text": ra["text"], "memA": ma, "memB": mb}
            if first_pc_div and first_mem_div:
                break

        diff_bytes = [i for i in range(min(len(out_a), len(out_b))) if out_a[i] != out_b[i]]
        return {
            "target": res_a["target"],
            "returnA": res_a["returnX0"],
            "returnB": res_b["returnX0"],
            "outputAHex": out_a.hex(),
            "outputBHex": out_b.hex(),
            "outputByteDiffCount": len(diff_bytes),
            "outputDiffIndices": diff_bytes[:64],
            "traceLenA": len(rows_a),
            "traceLenB": len(rows_b),
            "firstPcDivergence": first_pc_div,
            "firstMemDivergence": first_mem_div,
        }

    @classmethod
    def probe_crypto_oracle(
        cls,
        binary_path: str | Path,
        target: str | int,
        base_payload: bytes,
        make_call: Callable[["Arm64EmuWorkbench", bytes], tuple[list[int], Callable[["Arm64EmuWorkbench"], bytes]]],
        *,
        max_probe_bytes: int = 16,
        max_insns: int = 3_000_000,
        image_base: int = _IMG_BASE,
    ) -> dict[str, Any]:
        """Differential byte-flip avalanche & live crypto-schedule probe over a black-box/white-box function."""
        wb0 = cls(binary_path, image_base=image_base)
        args0, read0 = make_call(wb0, base_payload)
        res0 = wb0.run_call(target, args0, max_insns=max_insns, record_trace=True, record_mem=True, max_trace_rows=16384)
        base_out = read0(wb0)

        probe_n = min(len(base_payload), max(1, max_probe_bytes))
        byte_influence: list[dict[str, Any]] = []
        total_changed_ratio = 0.0
        for idx in range(probe_n):
            mut = bytearray(base_payload)
            mut[idx] ^= 0x01
            wb = cls(binary_path, image_base=image_base)
            args_m, read_m = make_call(wb, bytes(mut))
            wb.run_call(target, args_m, max_insns=max_insns)
            out_m = read_m(wb)
            changed_positions = [j for j in range(min(len(base_out), len(out_m))) if base_out[j] != out_m[j]]
            bit_flips = sum((base_out[j] ^ out_m[j]).bit_count() for j in changed_positions)
            ratio = len(changed_positions) / max(1, len(base_out))
            total_changed_ratio += ratio
            byte_influence.append({
                "inputByte": idx,
                "changedOutBytes": len(changed_positions),
                "changedBitFlips": bit_flips,
                "firstOutByte": changed_positions[0] if changed_positions else None,
                "lastOutByte": changed_positions[-1] if changed_positions else None,
            })

        avg_spread = total_changed_ratio / probe_n if probe_n else 0.0
        if avg_spread >= 0.85:
            classification = "full-avalanche-hash-or-wide-cipher"
        elif avg_spread >= 0.35:
            classification = "block-cipher-or-partial-mix"
        else:
            classification = "stream-cipher-or-byte-local-transform"

        return {
            "target": res0["target"],
            "baseOutputHex": base_out.hex(),
            "outputLen": len(base_out),
            "probedInputBytes": probe_n,
            "avgOutputByteSpread": round(avg_spread, 3),
            "classification": classification,
            "byteInfluence": byte_influence,
            "aesSchedules": res0["aesSchedules"],
            "syscalls": res0["syscalls"],
        }

    def patch_bytes(self, target: str | int, data: bytes) -> bytes:
        addr = self.resolve_symbol(target)
        orig = bytes(self.uc.mem_read(addr, len(data)))
        self.uc.mem_write(addr, data)
        return orig

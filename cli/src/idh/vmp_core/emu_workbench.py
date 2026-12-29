"""Snapshot-to-Unicorn ARM64 Hybrid Emulation Workbench (IDH PC-side VMP engine).

Composes:
- `aes_scanner.py`: FIPS-197 AES-128 / AES-256 endianness-invariant live memory key-schedule scanner
- `emu_jni.py`: 232-slot ARM64 `JNINativeInterface*` (`JNIEnv*`) callback & array/string vtable mixin
- `emu_stubs.py`: Heap/mmap allocator, libc/Bionic/crypto/zlib stubs, `svc #0` syscalls & boundary replay mixin
"""
from __future__ import annotations

import hashlib
import json
import re
import struct
import zlib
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
        UC_MEM_WRITE,
        UC_MODE_ARM,
        UC_PROT_ALL,
        UC_PROT_EXEC,
        UC_PROT_READ,
        UC_PROT_WRITE,
        Uc,
        arm64_const as A,
    )
    _XREGS = [getattr(A, f"UC_ARM64_REG_X{i}") for i in range(31)]
except ImportError:  # pragma: no cover
    CS_ARCH_ARM64 = CS_MODE_ARM = Cs = None  # type: ignore[assignment]
    UC_ARCH_ARM64 = UC_HOOK_BLOCK = UC_HOOK_CODE = UC_HOOK_INTR = 0
    UC_HOOK_MEM_READ = UC_HOOK_MEM_READ_UNMAPPED = UC_HOOK_MEM_WRITE = UC_HOOK_MEM_WRITE_UNMAPPED = 0
    UC_MEM_WRITE = 17
    UC_MODE_ARM = UC_PROT_ALL = UC_PROT_EXEC = UC_PROT_READ = UC_PROT_WRITE = 0
    Uc = A = None  # type: ignore[assignment]
    _XREGS = []

from .aes_scanner import (
    _AES_RCON,
    _AES_SBOX,
    _rotword,
    _subword,
    scan_buffer_aes128_schedules,
    scan_buffer_aes256_schedules,
)
from .binary_vmp import (
    LoadedImage,
    detect_x30_dispatchers,
    load_binary,
    lookup_arm64_syscall_name,
    scan_indirect_and_syscalls,
    strip_arm64_pac,
)
from .emu_bundle import EmuBundle
from .emu_jni import JniEnvMixin, _s32, _u32
from .emu_stubs import (
    PosixStubsMixin,
    _HEAP_BASE,
    _HEAP_SIZE,
    _IMG_BASE,
    _PAGE,
    _SENTINEL,
    _STACK_BASE,
    _STACK_SIZE,
    _STUB_BASE,
    _STUB_SIZE,
    _TLS_BASE,
    _ZERO_CHUNK,
    _align_down,
    _align_up,
)


class Arm64EmuWorkbench(JniEnvMixin, PosixStubsMixin):
    """Self-contained ARM64 Unicorn emulator with realistic Android/iOS JNI, libc & syscall stubs."""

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
        # Enable ARMv8.1+ LSE atomics (ldaddal/casal) & ARMv8.3+ PAC emitted by Xcode for iOS/macOS arm64/arm64e
        if hasattr(A, "UC_CPU_ARM64_MAX") and hasattr(self.uc, "ctl_set_cpu_model"):
            try:
                self.uc.ctl_set_cpu_model(A.UC_CPU_ARM64_MAX)
            except Exception:
                pass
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
        self._external_stub_names: set[str] = set()
        self._external_stub_out_specs: dict[str, list[tuple[int, int]]] = {}
        self._last_stub_ret_blob: tuple[str, Any] | None = None
        self._stub_cursor = _STUB_BASE

        # Observable event logs
        self.syscalls: list[dict[str, Any]] = []
        self.stub_calls: list[dict[str, Any]] = []
        self.aes_schedules_captured: list[dict[str, Any]] = []
        self._seen_keys: set[str] = set()
        self._record_boundaries: bool = False
        self._max_boundaries: int = 4096
        self._boundary_events: list[dict[str, Any]] = []
        self._replay_boundaries: list[dict[str, Any]] | None = None
        self._replay_cursor: int = 0
        self._replay_stats: dict[str, int] = {"matched": 0, "missed": 0, "skipped": 0}
        self._active_seq_ref: list[int] | None = None
        self._capture_ephemeral: bool = False
        self.ephemeral_buffers: list[dict[str, Any]] = []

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
        loadable = [
            seg for seg in self.img.segments
            if seg.memsz > 0 and seg.name != "__PAGEZERO" and (seg.readable or seg.writable or seg.executable)
        ]
        if not loadable:
            raise ValueError(f"Binary image contains no loadable segments: {path}")
        min_va = min(seg.vaddr for seg in loadable)
        # Relocate PIE ELF / Mach-O dylib starting near 0 to self.image_base; preserve Mach-O MH_EXECUTE at 0x100000000
        self.image_slide = self.image_base if min_va < 0x10000000 else 0
        # Map merged page-aligned segment intervals individually so huge Mach-O gaps never cause OOM or collide with heap/stubs
        intervals = sorted(
            (_align_down(seg.vaddr + self.image_slide), _align_up(seg.vaddr + seg.memsz + self.image_slide))
            for seg in loadable
        )
        merged: list[list[int]] = []
        for lo, hi in intervals:
            if merged and lo <= merged[-1][1]:
                merged[-1][1] = max(merged[-1][1], hi)
            else:
                merged.append([lo, hi])
        for lo, hi in merged:
            if hi > lo:
                self.uc.mem_map(lo, hi - lo, UC_PROT_ALL)
        for seg in loadable:
            if seg.filesz > 0:
                blob = self.img.data[seg.fileoff:seg.fileoff + seg.filesz]
                self.uc.mem_write(seg.vaddr + self.image_slide, blob)

        # Apply ELF or Mach-O chained fixup relocations & imports
        if self.img.fmt == "elf":
            self._apply_elf_relocations(Path(path))
        elif self.img.fmt == "macho":
            self._apply_macho_relocations()

    def _apply_macho_relocations(self) -> None:
        assert self.img is not None
        for slot_va, target_va in self.img.relatives.items():
            hi8 = target_va & (0xFF << 56)
            lo = (target_va & 0x00FFFFFFFFFFFFFF) + self.image_slide
            resolved = hi8 | (lo & 0x00FFFFFFFFFFFFFF)
            self.uc.mem_write(slot_va + self.image_slide, struct.pack("<Q", resolved & 0xFFFFFFFFFFFFFFFF))
        for slot_va, sym_name in self.img.imports.items():
            addend = self.img.import_addends.get(slot_va, 0)
            if sym_name in ("___stack_chk_guard", "__stack_chk_guard"):
                target = _TLS_BASE + 0x28 + addend
            elif sym_name in self.img.symbols:
                target = self.img.symbols[sym_name] + self.image_slide + addend
            else:
                target = self._get_or_create_stub(sym_name) + addend
            self.uc.mem_write(slot_va + self.image_slide, struct.pack("<Q", target & 0xFFFFFFFFFFFFFFFF))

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

    def _decode_branch_target_reg(self, va: int) -> int | None:
        """Inspect the ARM64 instruction at `va` to find the target register for br/blr/ret."""
        try:
            raw = bytes(self.uc.mem_read(va, 4))
            dis = list(self.md.disasm(raw, va))
            if not dis:
                return None
            mnem = dis[0].mnemonic.lower()
            op = dis[0].op_str.strip().lower()
            if mnem in {"ret", "retaa", "retab"}:
                if op and op.startswith("x") and op[1:].isdigit():
                    idx = int(op[1:])
                    if 0 <= idx <= 30:
                        return _XREGS[idx]
                return A.UC_ARM64_REG_LR
            if mnem in {"br", "blr", "braa", "braaz", "brab", "brabz", "blraa", "blraaz", "blrab", "blrabz"}:
                first = op.split(",", 1)[0].strip()
                if first.startswith("x") and first[1:].isdigit():
                    idx = int(first[1:])
                    if 0 <= idx <= 30:
                        return _XREGS[idx]
                if first == "lr":
                    return A.UC_ARM64_REG_LR
        except Exception:
            return None
        return None

    def _infer_pre_dispatch_vpc_hint(self, va: int) -> tuple[int | None, int]:
        """Inspect up to 10 ARM64 instructions preceding a dispatcher `br`/`ret` to find a
        pre-incremented or loaded VPC pointer register `(reg_idx, pre_increment_bytes)`.
        """
        try:
            start = max(0, va - 40)
            raw = bytes(self.uc.mem_read(start, va - start))
            insns = list(self.md.disasm(raw, start))
        except Exception:
            return None, 0
        # 1. Strongest signal: `add xN, xN, #imm` right before `br` (e.g. L3 `add x23, x23, #0x10`)
        for ins in reversed(insns[-8:]):
            m = ins.mnemonic.lower()
            op = ins.op_str.strip().lower()
            if m == "add":
                mm = re.match(r"^x(\d+),\s*x(\d+),\s*#(0x[0-9a-f]+|\d+)$", op)
                if mm and mm.group(1) == mm.group(2):
                    idx = int(mm.group(1))
                    delta = int(mm.group(3), 0)
                    if 0 <= idx <= 28 and 1 <= delta <= 64:
                        return idx, delta
            if m.startswith("ldr"):
                mm = re.search(r"\[x(\d+)\],\s*#(0x[0-9a-f]+|\d+)", op)
                if mm:
                    idx = int(mm.group(1))
                    delta = int(mm.group(2), 0)
                    if 0 <= idx <= 28 and 1 <= delta <= 64:
                        return idx, delta
        # 2. Fallback: base register loaded multiple times in pre-dispatch window
        base_counts: dict[int, int] = {}
        for ins in insns[-8:]:
            if ins.mnemonic.lower().startswith("ldr"):
                mm = re.search(r"\[x(\d+)\b", ins.op_str.lower())
                if mm:
                    idx = int(mm.group(1))
                    if 0 <= idx <= 28:
                        base_counts[idx] = base_counts.get(idx, 0) + 1
        if base_counts:
            best = max(base_counts.items(), key=lambda kv: kv[1])
            if best[1] >= 2:
                return best[0], 0
        return None, 0

    def _auto_discover_dispatcher_pcs(self) -> list[int]:
        """Auto-discover indirect `br` and `x30`-ret VMP dispatchers from the loaded image (works stripped!)."""
        if self.img is None:
            return []
        found: list[int] = []
        try:
            ind_rep = scan_indirect_and_syscalls(self.img)
            for item in ind_rep.get("indirectBranches") or ():
                va_raw = item.get("va")
                if va_raw:
                    va = int(va_raw, 0) + self.image_slide
                    if va not in found:
                        found.append(va)
        except Exception:
            pass
        try:
            for d in detect_x30_dispatchers(self.img):
                # Hook the `ret` inside the x30 dispatcher where x30 already holds the computed target VA!
                ret_va: int | None = None
                for ln in d.get("disasm") or ():
                    parts = ln.split(":", 1)
                    if len(parts) == 2 and parts[1].strip().lower().startswith("ret"):
                        ret_va = int(parts[0].strip(), 0) + self.image_slide
                        break
                if ret_va is not None and ret_va not in found:
                    found.append(ret_va)
        except Exception:
            pass
        return found[:16]

    def run_call(
        self,
        target: str | int,
        args: list[int] | tuple[int, ...] = (),
        *,
        max_insns: int = 25_000_000,
        record_trace: bool = False,
        record_mem: bool = False,
        trace_mode: str = "full",
        dispatcher_pcs: list[int | str] | None = None,
        vpc_reg: str | None = None,
        vpc_bytes_len: int = 32,
        record_boundaries: bool = False,
        replay_boundaries: list[dict[str, Any]] | None = None,
        capture_ephemeral_buffers: bool | None = None,
        scan_aes_schedules: bool = True,
        max_trace_rows: int = 262144,
        skip_insns: int = 0,
        count_insns: bool = False,
        hook_pcs: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        mode = (trace_mode or "full").strip().lower()
        if mode not in {"full", "edge", "dispatcher"}:
            raise ValueError(f"trace_mode must be 'full', 'edge', or 'dispatcher' (got {trace_mode!r})")
        if mode in {"edge", "dispatcher"}:
            record_trace = True
        max_trace_rows = max(1, min(int(max_trace_rows), 2_000_000))
        want_ephemeral = (mode == "dispatcher") if capture_ephemeral_buffers is None else bool(capture_ephemeral_buffers)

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

        prev_rec_boundaries = self._record_boundaries
        prev_replay = self._replay_boundaries
        prev_replay_cur = self._replay_cursor
        prev_replay_stats = self._replay_stats
        prev_seq_ref = self._active_seq_ref
        prev_cap_eph = self._capture_ephemeral
        self._boundary_events = []
        self._record_boundaries = bool(record_boundaries)
        self._replay_boundaries = (
            [ev for ev in replay_boundaries if self._is_replayable_boundary_event(ev)]
            if replay_boundaries is not None
            else None
        )
        self._replay_cursor = 0
        self._replay_stats = {"matched": 0, "missed": 0, "skipped": 0}
        self._active_seq_ref = insn_count
        self._capture_ephemeral = want_ephemeral
        self.ephemeral_buffers = []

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

        if record_trace and mode == "edge":
            prev_block_end: list[int | None] = [None]
            edge_idx = [0]

            def _on_edge_block(_uc: Uc, pc: int, size: int, _u: Any) -> None:
                if _STUB_BASE <= pc < _STUB_BASE + _STUB_SIZE:
                    return
                block_insns = max(1, size // 4)
                seq = insn_count[0]
                insn_count[0] = seq + block_insns
                prev_end = prev_block_end[0]
                prev_block_end[0] = pc + size
                if prev_end is not None and prev_end != pc and seq >= skip_insns and len(trace_rows) < max_trace_rows:
                    from_pc = prev_end - 4
                    e_i = edge_idx[0]
                    edge_idx[0] = e_i + 1
                    trace_rows.append({
                        "seq": seq,
                        "edgeIndex": e_i,
                        "from": hex(from_pc),
                        "to": hex(pc),
                        "addr": hex(pc),
                        "blockSize": int(size),
                        "blockInsns": block_insns,
                        "text": "",
                    })

            hooks.append(self.uc.hook_add(UC_HOOK_BLOCK, _on_edge_block))
        elif record_trace and mode == "dispatcher":
            resolved_dpcs: list[int] = []
            for raw_dpc in (dispatcher_pcs or [])[:16]:
                if isinstance(raw_dpc, str) and not raw_dpc.startswith(("0x", "0X")) and not raw_dpc.isdigit():
                    dva = self.resolve_symbol(raw_dpc)
                else:
                    dva = int(raw_dpc, 0) if isinstance(raw_dpc, str) else int(raw_dpc)
                    if dva < _IMG_BASE and self.image_slide:
                        dva += self.image_slide
                if dva not in resolved_dpcs:
                    resolved_dpcs.append(dva)
            if not resolved_dpcs:
                resolved_dpcs = self._auto_discover_dispatcher_pcs()
            if not resolved_dpcs:
                raise ValueError("trace_mode='dispatcher' could not auto-discover any dispatcher; pass dispatcher_pcs explicitly")

            explicit_vpc_idx: int | None = None
            if vpc_reg:
                rn = vpc_reg.strip().lower()
                if rn.startswith(("x", "w")) and rn[1:].isdigit():
                    idx_v = int(rn[1:])
                    if 0 <= idx_v <= 28:
                        explicit_vpc_idx = idx_v
            v_bytes_len = max(8, min(int(vpc_bytes_len), 64))

            # Block counter keeps accurate instruction seq with minimal overhead.
            def _on_disp_block(_uc: Uc, pc: int, size: int, _u: Any) -> None:
                if _STUB_BASE <= pc < _STUB_BASE + _STUB_SIZE:
                    return
                insn_count[0] += max(1, size // 4)

            hooks.append(self.uc.hook_add(UC_HOOK_BLOCK, _on_disp_block))

            for dpc in resolved_dpcs:
                tgt_reg = self._decode_branch_target_reg(dpc)
                hint_idx, hint_pre_delta = self._infer_pre_dispatch_vpc_hint(dpc)
                use_vpc_idx = explicit_vpc_idx if explicit_vpc_idx is not None else hint_idx
                use_pre_delta = 0 if (explicit_vpc_idx is not None and explicit_vpc_idx != hint_idx) else hint_pre_delta

                def _make_disp_hook(
                    _dpc: int = dpc,
                    _tgt_reg: int | None = tgt_reg,
                    _vpc_idx: int | None = use_vpc_idx,
                    _pre_delta: int = use_pre_delta,
                ) -> Callable[..., None]:
                    dpc_hex = hex(_dpc)

                    def _on_disp(uc_d: Uc, _pc: int, _sz: int, _u: Any) -> None:
                        seq = insn_count[0]
                        if seq < skip_insns or len(trace_rows) >= max_trace_rows:
                            return
                        raw_regs = [int(uc_d.reg_read(rc)) for rc in _XREGS]
                        regs_list = [hex(v) for v in raw_regs]
                        sp_val = hex(int(uc_d.reg_read(A.UC_ARM64_REG_SP)))
                        h_pc = int(uc_d.reg_read(_tgt_reg)) if _tgt_reg is not None else _dpc
                        h_hex = hex(h_pc)
                        row_d: dict[str, Any] = {
                            "seq": seq,
                            "dispatchIndex": len(trace_rows),
                            "dispatchPc": dpc_hex,
                            "from": dpc_hex,
                            "to": h_hex,
                            "handlerPc": h_hex,
                            "addr": h_hex,
                            "text": "",
                            "sp": sp_val,
                            "regs": regs_list,
                        }
                        if _vpc_idx is not None:
                            v_ptr = raw_regs[_vpc_idx]
                            word_va = v_ptr - _pre_delta if (v_ptr >= _pre_delta + 0x10000) else v_ptr
                            if word_va >= 0x10000:
                                try:
                                    v_raw = bytes(uc_d.mem_read(word_va, v_bytes_len))
                                    row_d["vpcReg"] = f"x{_vpc_idx}"
                                    row_d["vpcAddr"] = hex(word_va)
                                    row_d["vpcPreDelta"] = _pre_delta
                                    row_d["vpcBytesHex"] = v_raw.hex()
                                except Exception:
                                    pass
                        trace_rows.append(row_d)
                    return _on_disp

                hooks.append(self.uc.hook_add(UC_HOOK_CODE, _make_disp_hook(), begin=dpc, end=dpc))
        elif record_trace:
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
                    is_write = access == UC_MEM_WRITE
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
            replay_summary = dict(self._replay_stats) if self._replay_boundaries is not None else None
            self._record_boundaries = prev_rec_boundaries
            self._replay_boundaries = prev_replay
            self._replay_cursor = prev_replay_cur
            self._replay_stats = prev_replay_stats
            self._active_seq_ref = prev_seq_ref
            self._capture_ephemeral = prev_cap_eph

        # Scan active heap & stack for live AES-128 and AES-256 schedules
        end_pc = int(self.uc.reg_read(A.UC_ARM64_REG_PC))
        completed = (end_pc == _SENTINEL)
        live_scheds = self.scan_live_aes_schedules() if scan_aes_schedules else list(self.aes_schedules_captured)
        out: dict[str, Any] = {
            "target": hex(addr),
            "returnX0": int(self.uc.reg_read(A.UC_ARM64_REG_X0)),
            "completed": completed,
            "endPc": hex(end_pc),
            "stopReason": "returned" if completed else "max_insns_reached",
            "traceMode": mode if record_trace else "none",
            "executedInsns": insn_count[0] if (record_trace or count_insns) else None,
            **(
                {
                    "executedInsnsAccuracy": "block-hook-lower-bound (QEMU TCG chains tight direct loops; all indirect/VMP branches are captured)"
                }
                if (record_trace and mode in {"edge", "dispatcher"}) or (not record_trace and count_insns)
                else {}
            ),
            "memoryMap": self.memory_map_summary(),
            "syscalls": list(self.syscalls),
            "jniCalls": list(self._jni_calls),
            "lazyPagesFetched": list(self.lazy_pages_fetched),
            "aesSchedules": live_scheds,
            "traceRows": trace_rows,
        }
        if record_boundaries:
            out["boundaries"] = list(self._boundary_events)
        if replay_summary is not None:
            out["boundaryReplay"] = replay_summary
        if self.ephemeral_buffers:
            out["ephemeralBuffers"] = [
                {k: v for k, v in b.items() if k != "_raw"}
                for b in self.ephemeral_buffers
            ]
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

"""Heap/mmap allocator, POSIX/Bionic/crypto/zlib stubs, Linux ARM64 `svc #0` syscalls & deterministic boundary replay."""
from __future__ import annotations

import hashlib
import re
import struct
import zlib
from typing import TYPE_CHECKING, Any, Callable

try:
    from unicorn import UC_PROT_ALL, Uc, arm64_const as A
    _XREGS = [getattr(A, f"UC_ARM64_REG_X{i}") for i in range(31)]
except ImportError:  # pragma: no cover
    UC_PROT_ALL = 0
    Uc = A = None  # type: ignore[assignment]
    _XREGS = []

from .binary_loader import lookup_arm64_syscall_name
from .emu_jni import _s32, _u32

if TYPE_CHECKING:
    from .emu_workbench import Arm64EmuWorkbench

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
_ZERO_CHUNK = b"\x00" * 65536


def _align_down(v: int, a: int = _PAGE) -> int:
    return v & ~(a - 1)


def _align_up(v: int, a: int = _PAGE) -> int:
    return (v + a - 1) & ~(a - 1)


class PosixStubsMixin:
    """Allocator, libc/crypto/zlib stubs, `svc #0` handler, and bounded-lookahead boundary replay."""

    def _zero_mem_chunked(self, addr: int, size: int) -> None:
        rem = int(size)
        cur = int(addr)
        while rem > 0:
            step = min(rem, len(_ZERO_CHUNK))
            self.uc.mem_write(cur, _ZERO_CHUNK[:step])
            cur += step
            rem -= step

    def malloc(self, size: int) -> int:
        if size < 0 or size > _HEAP_SIZE:
            raise MemoryError(f"Invalid or oversized emulator malloc request: {size}")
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
        # Strip ELF version suffix (`memcpy@LIBC`) and Mach-O leading underscore (`_memcpy`)
        base = name.split("@", 1)[0]
        if base in self._stub_by_name:
            return self._stub_by_name[base]
        if base.startswith("_") and base[1:] in self._stub_by_name:
            return self._stub_by_name[base[1:]]

        def _default_noop() -> None:
            self.stub_calls.append({"name": name, "unhandled": True})
            self.uc.reg_write(A.UC_ARM64_REG_X0, 0)

        return self._register_stub(name, _default_noop)

    _REPLAYABLE_STUBS = {
        "gettimeofday", "getauxval", "clock_gettime", "time", "getpid", "gettid",
        "arc4random", "RAND_bytes", "SHA256", "MD5",
    }
    _NON_REPLAYED_JNI = {
        "JNIEnv::NewByteArray", "JNIEnv::SetByteArrayRegion", "JNIEnv::NewStringUTF",
        "JNIEnv::ReleaseStringUTFChars", "JNIEnv::ReleaseByteArrayElements",
        "JNIEnv::DeleteLocalRef", "JNIEnv::ExceptionCheck", "JNIEnv::ExceptionClear",
    }

    def register_external_stub(
        self,
        name: str,
        handler: Callable[["Arm64EmuWorkbench"], Any] | dict[str, Any],
        *,
        out_arg_specs: list[tuple[int, int]] | None = None,
    ) -> int:
        """Register or override an external `.so` symbol stub (e.g. libcrypto/libz/companion .so)
        in-place so already-relocated GOT entries immediately invoke it and participate in
        deterministic `record_boundaries` / `replay_boundaries`.
        """
        uc = self.uc
        if isinstance(handler, dict):
            spec = dict(handler)
            builtin_k = str(spec.get("builtin") or "").strip().lower()
            if builtin_k:
                builtin_map = {
                    "sha256": "SHA256",
                    "md5": "MD5",
                    "crc32": "crc32",
                    "adler32": "adler32",
                    "rand_bytes": "RAND_bytes",
                    "compress2": "compress2",
                    "uncompress": "uncompress",
                }
                if builtin_k == "noop":
                    def _fn() -> None:
                        uc.reg_write(A.UC_ARM64_REG_X0, 0)
                else:
                    target_bn = builtin_map.get(builtin_k)
                    if not target_bn or target_bn not in self._stub_by_name:
                        raise ValueError(f"unknown external stub builtin: {builtin_k!r}")
                    _fn = self._stubs[self._stub_by_name[target_bn]][1]
            else:
                def _fn() -> None:
                    self.stub_calls.append({"name": name, "externalStub": True})
                    applied_writes: list[dict[str, Any]] = []
                    for mw in spec.get("outMemWrites") or ():
                        raw_hex = mw.get("hex")
                        if not raw_hex:
                            continue
                        blob = bytes.fromhex(str(raw_hex))
                        arg_i = int(mw.get("argIndex", 0))
                        off = int(mw.get("offset", 0) or 0)
                        if 0 <= arg_i <= 7:
                            dst_ptr = int(uc.reg_read(_XREGS[arg_i])) + off
                            if dst_ptr >= 0x10000 and blob:
                                uc.mem_write(dst_ptr, blob)
                                applied_writes.append({"argIndex": arg_i, "offset": off, "hex": blob.hex()})
                    if "returnCstr" in spec:
                        raw_s = str(spec["returnCstr"]).encode("utf-8") + b"\x00"
                        ptr = self.alloc_bytes(raw_s)
                        uc.reg_write(A.UC_ARM64_REG_X0, ptr)
                        self._last_stub_ret_blob = ("cstr", raw_s, applied_writes)
                    elif "returnBytesHex" in spec:
                        raw_b = bytes.fromhex(str(spec["returnBytesHex"]))
                        ptr = self.alloc_bytes(raw_b)
                        uc.reg_write(A.UC_ARM64_REG_X0, ptr)
                        self._last_stub_ret_blob = ("buf", raw_b, applied_writes)
                    else:
                        rv = spec.get("return", 0)
                        rv_i = int(rv, 0) if isinstance(rv, str) else int(rv)
                        uc.reg_write(A.UC_ARM64_REG_X0, rv_i & 0xFFFFFFFFFFFFFFFF)
                        if applied_writes:
                            self._last_stub_ret_blob = ("writes", b"", applied_writes)
        else:
            user_fn = handler

            def _fn() -> None:
                self.stub_calls.append({"name": name, "externalStub": True})
                rv = user_fn(self)
                if isinstance(rv, int):
                    uc.reg_write(A.UC_ARM64_REG_X0, rv & 0xFFFFFFFFFFFFFFFF)
                elif isinstance(rv, str):
                    raw_s = rv.encode("utf-8") + b"\x00"
                    ptr = self.alloc_bytes(raw_s)
                    uc.reg_write(A.UC_ARM64_REG_X0, ptr)
                    self._last_stub_ret_blob = ("cstr", raw_s, [])
                elif isinstance(rv, (bytes, bytearray)):
                    raw_b = bytes(rv)
                    ptr = self.alloc_bytes(raw_b)
                    uc.reg_write(A.UC_ARM64_REG_X0, ptr)
                    self._last_stub_ret_blob = ("buf", raw_b, [])

        self._external_stub_names.add(name)
        if out_arg_specs:
            self._external_stub_out_specs[name] = list(out_arg_specs)
        # Patch ALL matching GOT stubs in-place (including versioned `sym@VER` aliases) if load_image() already bound them
        matched_addrs: list[int] = []
        for k, v in list(self._stub_by_name.items()):
            if k == name or k.split("@", 1)[0] == name:
                self._external_stub_names.add(k)
                if out_arg_specs:
                    self._external_stub_out_specs[k] = list(out_arg_specs)
                self._stubs[v] = (name, _fn)
                if v not in matched_addrs:
                    matched_addrs.append(v)
        if matched_addrs:
            self._stub_by_name[name] = matched_addrs[0]
            return matched_addrs[0]
        return self._register_stub(name, _fn)

    _MAX_REPLAY_LOOKAHEAD = 6

    def _is_replayable_boundary_event(self, ev: dict[str, Any]) -> bool:
        """Return True iff `ev` represents an external boundary consumed during deterministic replay
        (filtering out internal allocator/memory/release stubs like `malloc`, `memcpy`, `Release*`).
        """
        k = ev.get("kind")
        n = str(ev.get("name") or "")
        if k in {"syscall", "external_stub"}:
            return True
        if k == "jni":
            return n not in self._NON_REPLAYED_JNI
        if k == "libc_stub":
            base = n.split("@", 1)[0]
            return base in self._REPLAYABLE_STUBS or n in self._external_stub_names or base in self._external_stub_names
        return False

    def _try_replay_boundary(self, kind: str, name: str | None) -> bool:
        """Consume the next matching recorded ExternalBoundary within a bounded lookahead window.

        Checks the queue head first (preventing runaway cursor jumps across skipped code paths)
        and tracks any skipped events in `_replay_stats["skipped"]`.
        """
        if not self._replay_boundaries or not name:
            return False
        base_name = name.split("@", 1)[0]
        caller_lr = int(self.uc.reg_read(A.UC_ARM64_REG_LR))
        caller_fva = hex(caller_lr - self.image_slide if (self.image_slide and caller_lr >= self.image_slide) else caller_lr)

        def _matches(ev: dict[str, Any]) -> bool:
            ev_k = ev.get("kind")
            ev_n = str(ev.get("name") or "")
            if ev_n != name and ev_n.split("@", 1)[0] != base_name:
                return False
            if ev_k == kind:
                return True
            # Allow seamless replay when a built-in stub (e.g. SHA256) was overridden via register_external_stub
            return {ev_k, kind} <= {"libc_stub", "external_stub"} and base_name in self._REPLAYABLE_STUBS

        hi = min(len(self._replay_boundaries), self._replay_cursor + self._MAX_REPLAY_LOOKAHEAD)
        chosen: int | None = None
        if self._replay_cursor < hi and _matches(self._replay_boundaries[self._replay_cursor]):
            chosen = self._replay_cursor
        else:
            # Prefer exact callerFileVa match inside the bounded lookahead window, else nearest match
            for idx in range(self._replay_cursor + 1, hi):
                ev_c = self._replay_boundaries[idx]
                if _matches(ev_c) and ev_c.get("callerFileVa") == caller_fva:
                    chosen = idx
                    break
            if chosen is None:
                for idx in range(self._replay_cursor + 1, hi):
                    if _matches(self._replay_boundaries[idx]):
                        chosen = idx
                        break

        if chosen is not None:
            ev = self._replay_boundaries[chosen]
            skipped = chosen - self._replay_cursor
            if skipped > 0:
                self._replay_stats["skipped"] = self._replay_stats.get("skipped", 0) + skipped
            self._replay_cursor = chosen + 1
            self._replay_stats["matched"] += 1
            for mw in ev.get("outMemWrites") or ():
                raw_hex = mw.get("hex")
                if not raw_hex:
                    continue
                blob = bytes.fromhex(raw_hex)
                arg_i = mw.get("argIndex")
                off = int(mw.get("offset", 0) or 0)
                if isinstance(arg_i, int) and 0 <= arg_i <= 7:
                    dst_ptr = int(self.uc.reg_read(_XREGS[arg_i])) + off
                elif mw.get("addr"):
                    dst_ptr = int(str(mw["addr"]), 0) + off
                else:
                    continue
                if dst_ptr >= 0x10000 and blob:
                    self.uc.mem_write(dst_ptr, blob)
            if "returnCstrHex" in ev:
                ptr = self.alloc_bytes(bytes.fromhex(ev["returnCstrHex"]))
                self.uc.reg_write(A.UC_ARM64_REG_X0, ptr)
                return True
            if "returnBufHex" in ev:
                ptr = self.alloc_bytes(bytes.fromhex(ev["returnBufHex"]))
                self.uc.reg_write(A.UC_ARM64_REG_X0, ptr)
                return True
            if "returnJniObject" in ev:
                jobj = ev["returnJniObject"]
                jtype = jobj.get("type")
                if jtype == "str":
                    val_o: Any = str(jobj.get("value", ""))
                elif jtype == "bytes":
                    val_o = bytearray(bytes.fromhex(str(jobj.get("hex", ""))))
                elif jtype == "tuple":
                    val_o = tuple(jobj.get("items") or ())
                else:
                    val_o = jobj.get("value")
                orig_h = int(str(ev.get("returnX0", "0")), 0)
                if orig_h > 0 and orig_h not in self._jni_objects:
                    self._jni_objects[orig_h] = val_o
                    if orig_h >= self._jni_next_handle:
                        self._jni_next_handle = orig_h + 8
                    h_out = orig_h
                else:
                    h_out = self.jni_register_object(val_o)
                self.uc.reg_write(A.UC_ARM64_REG_X0, h_out)
                return True
            ret_raw = ev.get("returnX0", 0)
            ret_val = int(ret_raw, 0) if isinstance(ret_raw, str) else int(ret_raw)
            self.uc.reg_write(A.UC_ARM64_REG_X0, ret_val & 0xFFFFFFFFFFFFFFFF)
            return True
        self._replay_stats["missed"] += 1
        return False

    def _snapshot_ephemeral(self, addr: int, size: int, kind: str) -> None:
        """Preserve decrypted-then-unmapped/freed heap buffers (e.g. L3 anonymous mmap VM bytecode)."""
        if not self._capture_ephemeral or len(self.ephemeral_buffers) >= 16:
            return
        cap = min(max(0, int(size)), 262144)
        if cap < 32:
            return
        try:
            blob = bytes(self.uc.mem_read(addr, cap))
        except Exception:
            return
        # Trim trailing zero padding for cleaner hashes/previews while recording real mapped size
        trimmed = blob.rstrip(b"\x00")
        if len(trimmed) < 16:
            return
        sha = hashlib.sha256(trimmed).hexdigest()
        if any(b["sha256"] == sha and b["addr"] == hex(addr) for b in self.ephemeral_buffers):
            return
        caller_lr = int(self.uc.reg_read(A.UC_ARM64_REG_LR))
        caller_fva = caller_lr - self.image_slide if (self.image_slide and caller_lr >= self.image_slide) else caller_lr
        self.ephemeral_buffers.append({
            "addr": hex(addr),
            "mappedSize": int(size),
            "nonZeroBytes": len(trimmed),
            "kind": kind,
            "callerPc": hex(caller_lr),
            "callerFileVa": hex(caller_fva),
            "sha256": sha,
            "previewHex": trimmed[:128].hex(),
            "_raw": trimmed,
        })

    def _on_stub_code(self, uc: Uc, addr: int, size: int, user_data: Any) -> None:
        if addr == _SENTINEL:
            uc.emu_stop()
            return
        entry = self._stubs.get(addr)
        if entry is not None:
            name, fn = entry
            kind = (
                "jni"
                if name.startswith("JNIEnv::")
                else ("external_stub" if name in self._external_stub_names else "libc_stub")
            )
            should_replay = (
                self._replay_boundaries is not None
                and (
                    (kind == "jni" and name not in self._NON_REPLAYED_JNI)
                    or kind == "external_stub"
                    or name in self._REPLAYABLE_STUBS
                )
            )
            if should_replay and self._try_replay_boundary(kind, name):
                return
            rec = self._record_boundaries and len(self._boundary_events) < self._max_boundaries
            raw_in_args: list[int] = []
            in_args: list[str] = []
            caller_lr = 0
            seq = 0
            if rec:
                caller_lr = int(uc.reg_read(A.UC_ARM64_REG_LR))
                raw_in_args = [int(uc.reg_read(_XREGS[i])) for i in range(6)]
                in_args = [hex(v) for v in raw_in_args]
                seq = self._active_seq_ref[0] if self._active_seq_ref else len(self._boundary_events)
            self._last_stub_ret_blob = None
            fn()
            if rec:
                ret_x0 = int(uc.reg_read(A.UC_ARM64_REG_X0))
                caller_fva = caller_lr - self.image_slide if (self.image_slide and caller_lr >= self.image_slide) else caller_lr
                out_writes: list[dict[str, Any]] = []
                extra_fields: dict[str, Any] = {}
                if name == "gettimeofday" and raw_in_args[0] >= 0x10000:
                    try:
                        out_writes.append({"argIndex": 0, "offset": 0, "hex": bytes(uc.mem_read(raw_in_args[0], 16)).hex()})
                    except Exception:
                        pass
                elif name == "clock_gettime" and raw_in_args[1] >= 0x10000:
                    try:
                        out_writes.append({"argIndex": 1, "offset": 0, "hex": bytes(uc.mem_read(raw_in_args[1], 16)).hex()})
                    except Exception:
                        pass
                elif name == "time" and raw_in_args[0] >= 0x10000:
                    try:
                        out_writes.append({"argIndex": 0, "offset": 0, "hex": bytes(uc.mem_read(raw_in_args[0], 8)).hex()})
                    except Exception:
                        pass
                elif name == "RAND_bytes" and raw_in_args[0] >= 0x10000 and 0 < raw_in_args[1] <= 4096:
                    try:
                        out_writes.append({"argIndex": 0, "offset": 0, "hex": bytes(uc.mem_read(raw_in_args[0], raw_in_args[1])).hex()})
                    except Exception:
                        pass
                elif name in {"SHA256", "MD5"} and raw_in_args[2] >= 0x10000:
                    dlen = 32 if name == "SHA256" else 16
                    try:
                        out_writes.append({"argIndex": 2, "offset": 0, "hex": bytes(uc.mem_read(raw_in_args[2], dlen)).hex()})
                    except Exception:
                        pass
                elif name == "JNIEnv::GetByteArrayRegion" and raw_in_args[4] >= 0x10000 and 0 < _s32(raw_in_args[3]) <= 65536:
                    try:
                        out_writes.append({"argIndex": 4, "offset": 0, "hex": bytes(uc.mem_read(raw_in_args[4], _s32(raw_in_args[3]))).hex()})
                    except Exception:
                        pass
                elif name == "JNIEnv::GetStringRegion" and raw_in_args[4] >= 0x10000 and 0 < _s32(raw_in_args[3]) <= 32768:
                    try:
                        out_writes.append({"argIndex": 4, "offset": 0, "hex": bytes(uc.mem_read(raw_in_args[4], _s32(raw_in_args[3]) * 2)).hex()})
                    except Exception:
                        pass
                elif name == "JNIEnv::GetStringUTFRegion" and raw_in_args[4] >= 0x10000 and 0 <= _s32(raw_in_args[3]) <= 65536:
                    try:
                        out_writes.append({"argIndex": 4, "offset": 0, "hex": (self.read_cstr(raw_in_args[4]) + b"\x00").hex()})
                    except Exception:
                        pass
                elif name == "JNIEnv::GetStringUTFChars":
                    if raw_in_args[2] >= 0x10000:
                        try:
                            out_writes.append({"argIndex": 2, "offset": 0, "hex": bytes(uc.mem_read(raw_in_args[2], 1)).hex()})
                        except Exception:
                            pass
                    if ret_x0 >= 0x10000:
                        try:
                            extra_fields["returnCstrHex"] = (self.read_cstr(ret_x0) + b"\x00").hex()
                        except Exception:
                            pass
                elif name == "JNIEnv::GetByteArrayElements":
                    if raw_in_args[2] >= 0x10000:
                        try:
                            out_writes.append({"argIndex": 2, "offset": 0, "hex": bytes(uc.mem_read(raw_in_args[2], 1)).hex()})
                        except Exception:
                            pass
                    if ret_x0 >= 0x10000:
                        jobj = self._jni_objects.get(raw_in_args[1])
                        blen = len(jobj) if isinstance(jobj, (bytes, bytearray)) else self._allocs.get(ret_x0, 0)
                        if 0 < blen <= 65536:
                            try:
                                extra_fields["returnBufHex"] = bytes(uc.mem_read(ret_x0, blen)).hex()
                            except Exception:
                                pass
                elif kind == "jni" and name not in self._NON_REPLAYED_JNI and ret_x0 in self._jni_objects:
                    jobj = self._jni_objects[ret_x0]
                    if isinstance(jobj, str):
                        extra_fields["returnJniObject"] = {"type": "str", "value": jobj}
                    elif isinstance(jobj, (bytes, bytearray)):
                        extra_fields["returnJniObject"] = {"type": "bytes", "hex": bytes(jobj).hex()}
                    elif isinstance(jobj, tuple):
                        extra_fields["returnJniObject"] = {"type": "tuple", "items": [x if isinstance(x, bool) else str(x) for x in jobj]}

                if kind == "external_stub":
                    for arg_i, sz_w in self._external_stub_out_specs.get(name) or ():
                        if 0 <= arg_i < len(raw_in_args) and raw_in_args[arg_i] >= 0x10000 and 0 < sz_w <= 65536:
                            try:
                                out_writes.append({"argIndex": arg_i, "offset": 0, "hex": bytes(uc.mem_read(raw_in_args[arg_i], sz_w)).hex()})
                            except Exception:
                                pass
                    if self._last_stub_ret_blob is not None:
                        bkind, bdata, bwrites = self._last_stub_ret_blob
                        if bkind == "cstr":
                            extra_fields["returnCstrHex"] = bdata.hex()
                        elif bkind == "buf":
                            extra_fields["returnBufHex"] = bdata.hex()
                        if bwrites:
                            out_writes.extend(bwrites)

                ev: dict[str, Any] = {
                    "seq": seq,
                    "kind": kind,
                    "name": name,
                    "callerPc": hex(caller_lr),
                    "callerFileVa": hex(caller_fva),
                    "args": in_args,
                    "returnX0": hex(ret_x0),
                    **extra_fields,
                }
                if out_writes:
                    ev["outMemWrites"] = out_writes
                self._boundary_events.append(ev)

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
            self._zero_mem_chunked(p, total)
            uc.reg_write(A.UC_ARM64_REG_X0, p)

        def s_free() -> None:
            p = int(uc.reg_read(A.UC_ARM64_REG_X0))
            # Scan buffer right before free for ephemeral AES-128 key schedules (e.g. L3 st->mix_aes!)
            cap = self._allocs.get(p)
            if cap and cap >= 64:
                self._snapshot_ephemeral(p, cap, "free")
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

        def _read_darwin_stack_varargs(base_ptr: int, max_args: int = 10) -> list[int]:
            """Read Darwin ARM64 variadic args (passed on stack at 8-byte slots, never in X-regs)."""
            args: list[int] = []
            for idx in range(max_args):
                try:
                    args.append(struct.unpack("<Q", bytes(uc.mem_read(base_ptr + idx * 8, 8)))[0])
                except Exception:
                    break
            return args

        def _is_macho_abi() -> bool:
            return self.img is not None and self.img.fmt == "macho"

        def s_snprintf() -> None:
            dst = int(uc.reg_read(A.UC_ARM64_REG_X0))
            cap = int(uc.reg_read(A.UC_ARM64_REG_X1))
            fmt_ptr = int(uc.reg_read(A.UC_ARM64_REG_X2))
            if _is_macho_abi():
                var_args = _read_darwin_stack_varargs(int(uc.reg_read(A.UC_ARM64_REG_SP)))
            else:
                var_args = [int(uc.reg_read(_XREGS[i])) for i in range(3, 8)]
            _format_from_args(dst, cap, fmt_ptr, var_args)

        def s_snprintf_chk() -> None:
            dst = int(uc.reg_read(A.UC_ARM64_REG_X0))
            cap = int(uc.reg_read(A.UC_ARM64_REG_X1))
            fmt_ptr = int(uc.reg_read(A.UC_ARM64_REG_X4))
            if _is_macho_abi():
                var_args = _read_darwin_stack_varargs(int(uc.reg_read(A.UC_ARM64_REG_SP)))
            else:
                var_args = [int(uc.reg_read(_XREGS[i])) for i in range(5, 8)]
            _format_from_args(dst, cap, fmt_ptr, var_args)

        def s_vsnprintf() -> None:
            dst = int(uc.reg_read(A.UC_ARM64_REG_X0))
            cap = int(uc.reg_read(A.UC_ARM64_REG_X1))
            fmt_ptr = int(uc.reg_read(A.UC_ARM64_REG_X2))
            ap_ptr = int(uc.reg_read(A.UC_ARM64_REG_X3))
            var_args = _read_darwin_stack_varargs(ap_ptr) if _is_macho_abi() else _read_aapcs64_va_list(ap_ptr)
            _format_from_args(dst, cap, fmt_ptr, var_args)

        def s_vsnprintf_chk() -> None:
            dst = int(uc.reg_read(A.UC_ARM64_REG_X0))
            cap = int(uc.reg_read(A.UC_ARM64_REG_X1))
            fmt_ptr = int(uc.reg_read(A.UC_ARM64_REG_X4))
            ap_ptr = int(uc.reg_read(A.UC_ARM64_REG_X5))
            var_args = _read_darwin_stack_varargs(ap_ptr) if _is_macho_abi() else _read_aapcs64_va_list(ap_ptr)
            _format_from_args(dst, cap, fmt_ptr, var_args)

        def s_gettimeofday() -> None:
            tv = int(uc.reg_read(A.UC_ARM64_REG_X0))
            if tv:
                uc.mem_write(tv, struct.pack("<QQ", self.fixed_time_sec, 123456))
            uc.reg_write(A.UC_ARM64_REG_X0, 0)

        def s_mmap() -> None:
            sz = _align_up(max(4096, int(uc.reg_read(A.UC_ARM64_REG_X1))))
            p = self.malloc(sz)
            self._zero_mem_chunked(p, sz)
            self._mmap_regions[p] = sz
            uc.reg_write(A.UC_ARM64_REG_X0, p)

        def s_munmap() -> None:
            p = int(uc.reg_read(A.UC_ARM64_REG_X0))
            sz = self._mmap_regions.pop(p, self._allocs.get(p, 0))
            if sz:
                self._snapshot_ephemeral(p, sz, "munmap")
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
            elif old_p >= 0x10000:
                # Pointer originated from a loaded snapshot bundle heap segment: copy readable prefix
                copy_cap = min(new_sz, _PAGE - (old_p & (_PAGE - 1)))
                try:
                    uc.mem_write(new_p, bytes(uc.mem_read(old_p, copy_cap)))
                except Exception:
                    pass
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

        def s_clock_gettime() -> None:
            ts = int(uc.reg_read(A.UC_ARM64_REG_X1))
            if ts >= 0x10000:
                uc.mem_write(ts, struct.pack("<QQ", self.fixed_time_sec, 123456000))
            uc.reg_write(A.UC_ARM64_REG_X0, 0)

        def s_time() -> None:
            ptr = int(uc.reg_read(A.UC_ARM64_REG_X0))
            if ptr >= 0x10000:
                uc.mem_write(ptr, struct.pack("<Q", self.fixed_time_sec))
            uc.reg_write(A.UC_ARM64_REG_X0, self.fixed_time_sec)

        def s_rand_bytes() -> None:
            dst = int(uc.reg_read(A.UC_ARM64_REG_X0))
            n = int(uc.reg_read(A.UC_ARM64_REG_X1))
            if dst >= 0x10000 and 0 < n <= 65536:
                uc.mem_write(dst, bytes((i * 37 + 11) & 0xFF for i in range(n)))
            uc.reg_write(A.UC_ARM64_REG_X0, 1)

        def s_sha256() -> None:
            src = int(uc.reg_read(A.UC_ARM64_REG_X0))
            n = int(uc.reg_read(A.UC_ARM64_REG_X1))
            md_ptr = int(uc.reg_read(A.UC_ARM64_REG_X2))
            data = bytes(uc.mem_read(src, n)) if (src >= 0x10000 and n > 0) else b""
            digest = hashlib.sha256(data).digest()
            if md_ptr < 0x10000:
                md_ptr = self.malloc(32)
            uc.mem_write(md_ptr, digest)
            uc.reg_write(A.UC_ARM64_REG_X0, md_ptr)

        def s_md5() -> None:
            src = int(uc.reg_read(A.UC_ARM64_REG_X0))
            n = int(uc.reg_read(A.UC_ARM64_REG_X1))
            md_ptr = int(uc.reg_read(A.UC_ARM64_REG_X2))
            data = bytes(uc.mem_read(src, n)) if (src >= 0x10000 and n > 0) else b""
            digest = hashlib.md5(data).digest()
            if md_ptr < 0x10000:
                md_ptr = self.malloc(16)
            uc.mem_write(md_ptr, digest)
            uc.reg_write(A.UC_ARM64_REG_X0, md_ptr)

        def s_crc32() -> None:
            crc = int(uc.reg_read(A.UC_ARM64_REG_X0)) & 0xFFFFFFFF
            src = int(uc.reg_read(A.UC_ARM64_REG_X1))
            n = int(uc.reg_read(A.UC_ARM64_REG_X2))
            if src < 0x10000 or n == 0:
                uc.reg_write(A.UC_ARM64_REG_X0, 0 if src < 0x10000 else crc)
                return
            data = bytes(uc.mem_read(src, n))
            uc.reg_write(A.UC_ARM64_REG_X0, zlib.crc32(data, crc) & 0xFFFFFFFF)

        def s_adler32() -> None:
            ad = int(uc.reg_read(A.UC_ARM64_REG_X0)) & 0xFFFFFFFF
            src = int(uc.reg_read(A.UC_ARM64_REG_X1))
            n = int(uc.reg_read(A.UC_ARM64_REG_X2))
            if src < 0x10000 or n == 0:
                uc.reg_write(A.UC_ARM64_REG_X0, 1 if src < 0x10000 else ad)
                return
            data = bytes(uc.mem_read(src, n))
            uc.reg_write(A.UC_ARM64_REG_X0, zlib.adler32(data, ad) & 0xFFFFFFFF)

        def s_compress2() -> None:
            dst = int(uc.reg_read(A.UC_ARM64_REG_X0))
            dst_len_p = int(uc.reg_read(A.UC_ARM64_REG_X1))
            src = int(uc.reg_read(A.UC_ARM64_REG_X2))
            src_len = int(uc.reg_read(A.UC_ARM64_REG_X3))
            lvl = int(uc.reg_read(A.UC_ARM64_REG_X4))
            cap = struct.unpack("<Q", bytes(uc.mem_read(dst_len_p, 8)))[0] if dst_len_p >= 0x10000 else 0
            raw = bytes(uc.mem_read(src, src_len)) if (src >= 0x10000 and src_len > 0) else b""
            comp = zlib.compress(raw, lvl if 0 <= lvl <= 9 else 6)
            if len(comp) > cap:
                uc.reg_write(A.UC_ARM64_REG_X0, (-5) & 0xFFFFFFFF)  # Z_BUF_ERROR
                return
            uc.mem_write(dst, comp)
            uc.mem_write(dst_len_p, struct.pack("<Q", len(comp)))
            uc.reg_write(A.UC_ARM64_REG_X0, 0)

        def s_uncompress() -> None:
            dst = int(uc.reg_read(A.UC_ARM64_REG_X0))
            dst_len_p = int(uc.reg_read(A.UC_ARM64_REG_X1))
            src = int(uc.reg_read(A.UC_ARM64_REG_X2))
            src_len = int(uc.reg_read(A.UC_ARM64_REG_X3))
            cap = struct.unpack("<Q", bytes(uc.mem_read(dst_len_p, 8)))[0] if dst_len_p >= 0x10000 else 0
            raw = bytes(uc.mem_read(src, src_len)) if (src >= 0x10000 and src_len > 0) else b""
            try:
                out_b = zlib.decompress(raw)
            except Exception:
                uc.reg_write(A.UC_ARM64_REG_X0, (-3) & 0xFFFFFFFF)  # Z_DATA_ERROR
                return
            if len(out_b) > cap:
                uc.reg_write(A.UC_ARM64_REG_X0, (-5) & 0xFFFFFFFF)  # Z_BUF_ERROR
                return
            uc.mem_write(dst, out_b)
            uc.mem_write(dst_len_p, struct.pack("<Q", len(out_b)))
            uc.reg_write(A.UC_ARM64_REG_X0, 0)

        def s_android_log() -> None:
            tag_p = int(uc.reg_read(A.UC_ARM64_REG_X1))
            fmt_p = int(uc.reg_read(A.UC_ARM64_REG_X2))
            self.stub_calls.append({
                "name": "__android_log_print",
                "tag": self.read_cstr(tag_p, 128).decode("utf-8", "replace") if tag_p >= 0x10000 else "",
                "fmt": self.read_cstr(fmt_p, 256).decode("utf-8", "replace") if fmt_p >= 0x10000 else "",
            })
            uc.reg_write(A.UC_ARM64_REG_X0, 0)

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
            ("clock_gettime", s_clock_gettime),
            ("time", s_time),
            ("getpid", lambda: uc.reg_write(A.UC_ARM64_REG_X0, 12345)),
            ("gettid", lambda: uc.reg_write(A.UC_ARM64_REG_X0, 12345)),
            ("usleep", lambda: uc.reg_write(A.UC_ARM64_REG_X0, 0)),
            ("arc4random", lambda: uc.reg_write(A.UC_ARM64_REG_X0, 0x13579BDF)),
            ("RAND_bytes", s_rand_bytes),
            ("SHA256", s_sha256),
            ("CC_SHA256", s_sha256),
            ("MD5", s_md5),
            ("CC_MD5", s_md5),
            ("crc32", s_crc32),
            ("adler32", s_adler32),
            ("compress2", s_compress2),
            ("uncompress", s_uncompress),
            ("__android_log_print", s_android_log),
            ("__android_log_vprint", s_android_log),
            ("__android_log_write", s_android_log),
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
    # ARM64 Direct Syscall Handler: Linux (`svc #0`, X8) & iOS Darwin (`svc #0x80`, X16)
    # ------------------------------------------------------------------
    def _is_darwin_svc(self, uc: Uc) -> bool:
        pc = int(uc.reg_read(A.UC_ARM64_REG_PC))
        for probe in (pc - 4, pc):
            if probe >= 0x1000:
                try:
                    w = struct.unpack("<I", bytes(uc.mem_read(probe, 4)))[0]
                    if w == 0xD4001001:  # svc #0x80
                        return True
                    if w == 0xD4000001:  # svc #0
                        return False
                except Exception:
                    pass
        return self.img is not None and self.img.fmt == "macho"

    def _on_intr(self, uc: Uc, intno: int, user_data: Any) -> None:
        # In Unicorn ARM64, EXCP_SWI (svc #imm) is intno == 2 with PC advanced past the SVC.
        # Non-SVC traps (e.g. EXCP_UDEF=1, EXCP_BKPT=7) leave PC at the faulting instruction;
        # treating them as syscalls would infinite-loop, so stop cleanly instead.
        if intno != 2:
            pc_fault = int(uc.reg_read(A.UC_ARM64_REG_PC))
            self.syscalls.append({
                "nr": -int(intno),
                "name": f"intr_{intno}",
                "abi": "fault",
                "pc": hex(pc_fault),
                "ret": -1,
            })
            uc.emu_stop()
            return
        is_darwin = self._is_darwin_svc(uc)
        nr = int(uc.reg_read(A.UC_ARM64_REG_X16 if is_darwin else A.UC_ARM64_REG_X8))
        if is_darwin and nr >= (1 << 63):
            nr -= (1 << 64)
        x0 = int(uc.reg_read(A.UC_ARM64_REG_X0))
        x1 = int(uc.reg_read(A.UC_ARM64_REG_X1))
        x2 = int(uc.reg_read(A.UC_ARM64_REG_X2))
        x3 = int(uc.reg_read(A.UC_ARM64_REG_X3))
        sc_name = lookup_arm64_syscall_name(abs(nr), darwin=is_darwin) or f"svc_{nr}"
        detail: dict[str, Any] = {
            "nr": nr,
            "name": sc_name,
            "abi": "darwin" if is_darwin else "linux",
            "pc": hex(uc.reg_read(A.UC_ARM64_REG_PC)),
        }
        if self._replay_boundaries is not None and self._try_replay_boundary("syscall", sc_name):
            detail["ret"] = int(uc.reg_read(A.UC_ARM64_REG_X0))
            detail["replayed"] = True
            self.syscalls.append(detail)
            return

        ret = -38  # -ENOSYS (or Darwin errno set via darwin_err)
        darwin_err = False
        out_writes: list[dict[str, Any]] = []

        if is_darwin:
            if nr == 20:  # getpid
                ret = 12345
            elif nr == 24:  # getuid
                ret = 501
            elif nr == 372:  # thread_selfid
                ret = 12345
            elif nr == 26:  # ptrace (e.g. PT_DENY_ATTACH = 31)
                detail["request"] = x0
                ret = 0
            elif nr == 116:  # gettimeofday
                if x0 >= 0x10000:
                    tv_bytes = struct.pack("<QI", self.fixed_time_sec, 123456)
                    uc.mem_write(x0, tv_bytes)
                    if self._record_boundaries:
                        out_writes.append({"argIndex": 0, "offset": 0, "hex": tv_bytes.hex()})
                ret = 0
            elif nr == 202:  # sysctl(name, namelen, oldp, oldlenp, newp, newlen)
                # Handle anti-debug KERN_PROC_PID: CTL_KERN(1), KERN_PROC(14), KERN_PROC_PID(1)
                ret = 0
                if x0 >= 0x10000 and x1 >= 3 and x2 >= 0x10000:
                    try:
                        mib = struct.unpack("<3I", bytes(uc.mem_read(x0, 12)))
                        detail["mib"] = list(mib)
                        if mib == (1, 14, 1):
                            # Darwin arm64 struct kinfo_proc is 648 bytes; kp_proc.p_flag is uint32 at offset 32 (P_TRACED = 0x800)
                            req_len = struct.unpack("<Q", bytes(uc.mem_read(x3, 8)))[0] if x3 >= 0x10000 else 648
                            buf_len = min(max(64, int(req_len)), 648)
                            kp = bytearray(buf_len)
                            if self.tracer_pid and buf_len >= 36:
                                struct.pack_into("<I", kp, 32, 0x800)
                            uc.mem_write(x2, bytes(kp))
                            if x3 >= 0x10000:
                                uc.mem_write(x3, struct.pack("<Q", buf_len))
                            if self._record_boundaries:
                                out_writes.append({"argIndex": 2, "offset": 0, "hex": bytes(kp).hex()})
                    except Exception:
                        ret = 22  # EINVAL
                        darwin_err = True
            elif nr in (5, 398):  # open / open_nocancel
                path = self.read_cstr(x0).decode("utf-8", "replace")
                detail["path"] = path
                ret = 2  # ENOENT
                darwin_err = True
            elif nr in (3, 396):  # read / read_nocancel
                entry = self._fds.get(x0)
                if entry is None:
                    ret = 9  # EBADF
                    darwin_err = True
                else:
                    data, pos = entry
                    chunk = data[pos:pos + x2]
                    if chunk:
                        uc.mem_write(x1, chunk)
                        if self._record_boundaries and len(chunk) <= 4096:
                            out_writes.append({"argIndex": 1, "offset": 0, "hex": chunk.hex()})
                    self._fds[x0] = (data, pos + len(chunk))
                    ret = len(chunk)
            elif nr in (6, 399):  # close / close_nocancel
                self._fds.pop(x0, None)
                ret = 0
            else:
                ret = 78  # Darwin ENOSYS
                darwin_err = True
        elif nr == 56:  # Linux openat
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
                    if self._record_boundaries and len(chunk) <= 4096:
                        out_writes.append({"argIndex": 1, "offset": 0, "hex": chunk.hex()})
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
                ts_bytes = struct.pack("<QQ", self.fixed_time_sec, 123456000)
                uc.mem_write(x1, ts_bytes)
                if self._record_boundaries:
                    out_writes.append({"argIndex": 1, "offset": 0, "hex": ts_bytes.hex()})
            ret = 0
        elif nr == 278:  # getrandom
            if x0 and x1:
                rnd = bytes((i * 37 + 11) & 0xFF for i in range(min(x1, 4096)))
                uc.mem_write(x0, rnd)
                if self._record_boundaries:
                    out_writes.append({"argIndex": 0, "offset": 0, "hex": rnd.hex()})
                ret = len(rnd)
            else:
                ret = 0

        detail["ret"] = ret
        self.syscalls.append(detail)
        if self._record_boundaries and len(self._boundary_events) < self._max_boundaries:
            seq = self._active_seq_ref[0] if self._active_seq_ref else len(self._boundary_events)
            pc_i = int(uc.reg_read(A.UC_ARM64_REG_PC))
            fva = pc_i - self.image_slide if (self.image_slide and pc_i >= self.image_slide) else pc_i
            ev_b: dict[str, Any] = {
                "seq": seq,
                "kind": "syscall",
                "name": sc_name,
                "nr": nr,
                "callerPc": hex(pc_i),
                "callerFileVa": hex(fva),
                "args": [hex(x0), hex(x1), hex(x2)],
                **({"path": detail["path"]} if "path" in detail else {}),
                "returnX0": hex(ret & 0xFFFFFFFFFFFFFFFF),
            }
            if out_writes:
                ev_b["outMemWrites"] = out_writes
            self._boundary_events.append(ev_b)
        if is_darwin:
            nzcv = int(uc.reg_read(A.UC_ARM64_REG_NZCV))
            nzcv = (nzcv | (1 << 29)) if darwin_err else (nzcv & ~(1 << 29))
            uc.reg_write(A.UC_ARM64_REG_NZCV, nzcv)
        uc.reg_write(A.UC_ARM64_REG_X0, ret & 0xFFFFFFFFFFFFFFFF)

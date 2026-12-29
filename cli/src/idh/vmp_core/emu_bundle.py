"""Standardized cross-platform Live-to-Offline Emulation Snapshot Bundle (`emu_bundle/`).

Format:
  <bundle_dir>/
    manifest.json         # schemaVersion, platform, arch, imagePath, imageBase, segments[], meta
    regs.json             # x0..x30, sp, pc, nzcv, tpidr_el0
    segments/
      seg_000_<hex>.bin   # raw mapped memory slices (stack, heap objects, module images, bytecode)
    lazy_pages/
      page_<hex>.bin      # 4KB pages fetched on-the-fly via Lazy Live-Fetch and cached locally
"""
from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable


SCHEMA_VERSION = 1


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _atomic_write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_bytes(data)
    os.replace(tmp, path)


def _atomic_write_json(path: Path, obj: Any) -> None:
    _atomic_write_bytes(path, (json.dumps(obj, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))


@dataclass
class BundleSegment:
    va: int
    size: int
    file: str
    perms: str = "rw-"
    label: str = ""
    sha256: str = ""


@dataclass
class EmuBundle:
    root: Path
    platform: str = "android"
    arch: str = "arm64"
    image_path: str | None = None
    image_base: int = 0x1_0000_0000
    regs: dict[str, int] = field(default_factory=dict)
    segments: list[BundleSegment] = field(default_factory=list)
    meta: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def create(
        cls,
        out_dir: str | Path,
        *,
        platform: str = "android",
        arch: str = "arm64",
        image_path: str | Path | None = None,
        image_base: int = 0x1_0000_0000,
        regs: dict[str, int] | None = None,
        raw_segments: list[dict[str, Any]] | None = None,
        meta: dict[str, Any] | None = None,
    ) -> "EmuBundle":
        root = Path(out_dir).resolve()
        seg_dir = root / "segments"
        lazy_dir = root / "lazy_pages"
        seg_dir.mkdir(parents=True, exist_ok=True)
        lazy_dir.mkdir(parents=True, exist_ok=True)

        norm_regs: dict[str, int] = {}
        for k, v in (regs or {}).items():
            norm_regs[str(k).lower()] = int(v, 0) if isinstance(v, str) else int(v)

        seg_entries: list[BundleSegment] = []
        for idx, item in enumerate(raw_segments or []):
            va = int(item["va"], 0) if isinstance(item["va"], str) else int(item["va"])
            data = item["data"]
            if isinstance(data, str):
                data = bytes.fromhex(data)
            if not isinstance(data, (bytes, bytearray)):
                raise ValueError(f"segment {idx} data must be bytes or hex string")
            blob = bytes(data)
            rel = f"segments/seg_{idx:03d}_{va:016x}.bin"
            _atomic_write_bytes(root / rel, blob)
            seg_entries.append(
                BundleSegment(
                    va=va,
                    size=len(blob),
                    file=rel,
                    perms=str(item.get("perms") or "rw-"),
                    label=str(item.get("label") or ""),
                    sha256=_sha256_bytes(blob),
                )
            )

        manifest = {
            "schemaVersion": SCHEMA_VERSION,
            "createdAt": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "platform": platform,
            "arch": arch,
            "imagePath": str(Path(image_path).resolve()) if image_path else None,
            "imageBase": hex(image_base),
            "segments": [
                {
                    "va": hex(s.va),
                    "size": s.size,
                    "file": s.file,
                    "perms": s.perms,
                    "label": s.label,
                    "sha256": s.sha256,
                }
                for s in seg_entries
            ],
            "meta": dict(meta or {}),
        }
        _atomic_write_json(root / "manifest.json", manifest)
        _atomic_write_json(root / "regs.json", {k: hex(v) for k, v in norm_regs.items()})
        return cls(
            root=root,
            platform=platform,
            arch=arch,
            image_path=manifest["imagePath"],
            image_base=image_base,
            regs=norm_regs,
            segments=seg_entries,
            meta=dict(meta or {}),
        )

    @classmethod
    def load(cls, bundle_dir: str | Path) -> "EmuBundle":
        root = Path(bundle_dir).resolve()
        manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
        regs_raw = json.loads((root / "regs.json").read_text(encoding="utf-8")) if (root / "regs.json").is_file() else {}
        regs = {str(k).lower(): (int(v, 0) if isinstance(v, str) else int(v)) for k, v in regs_raw.items()}
        segs: list[BundleSegment] = []
        for s in manifest.get("segments", []):
            va = int(s["va"], 0) if isinstance(s["va"], str) else int(s["va"])
            segs.append(
                BundleSegment(
                    va=va,
                    size=int(s.get("size", 0)),
                    file=str(s["file"]),
                    perms=str(s.get("perms") or "rw-"),
                    label=str(s.get("label") or ""),
                    sha256=str(s.get("sha256") or ""),
                )
            )
        img_base_raw = manifest.get("imageBase", 0x1_0000_0000)
        img_base = int(img_base_raw, 0) if isinstance(img_base_raw, str) else int(img_base_raw)
        return cls(
            root=root,
            platform=str(manifest.get("platform") or "android"),
            arch=str(manifest.get("arch") or "arm64"),
            image_path=manifest.get("imagePath"),
            image_base=img_base,
            regs=regs,
            segments=segs,
            meta=dict(manifest.get("meta") or {}),
        )

    def read_segment_bytes(self, seg: BundleSegment) -> bytes:
        p = self.root / seg.file
        blob = p.read_bytes()
        if seg.sha256 and _sha256_bytes(blob) != seg.sha256:
            raise ValueError(f"emu_bundle segment corrupted: {seg.file}")
        return blob

    def get_lazy_page(self, page_va: int) -> bytes | None:
        p = self.root / "lazy_pages" / f"page_{page_va & ~0xFFF:016x}.bin"
        if p.is_file():
            return p.read_bytes()
        return None

    def cache_lazy_page(self, page_va: int, data: bytes) -> Path:
        p = self.root / "lazy_pages" / f"page_{page_va & ~0xFFF:016x}.bin"
        _atomic_write_bytes(p, data)
        return p

    def list_lazy_pages(self) -> list[tuple[int, bytes]]:
        lazy_dir = self.root / "lazy_pages"
        if not lazy_dir.is_dir():
            return []
        out: list[tuple[int, bytes]] = []
        for p in sorted(lazy_dir.glob("page_*.bin")):
            try:
                va = int(p.stem.split("_", 1)[1], 16)
                out.append((va, p.read_bytes()))
            except ValueError:
                continue
        return out

    def save_boundaries(self, boundaries: list[dict[str, Any]]) -> Path:
        """Persist recorded external call/syscall boundaries (`xdec`-style ExternalBoundary log)."""
        p = self.root / "boundaries.json"
        _atomic_write_json(p, {"schemaVersion": SCHEMA_VERSION, "count": len(boundaries), "boundaries": boundaries})
        return p

    def load_boundaries(self) -> list[dict[str, Any]]:
        p = self.root / "boundaries.json"
        if not p.is_file():
            return []
        try:
            obj = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(obj, dict) and isinstance(obj.get("boundaries"), list):
                return obj["boundaries"]
            if isinstance(obj, list):
                return obj
        except Exception:
            return []
        return []

    def summary(self) -> dict[str, Any]:
        return {
            "bundleDir": str(self.root),
            "platform": self.platform,
            "arch": self.arch,
            "imagePath": self.image_path,
            "imageBase": hex(self.image_base),
            "registerCount": len(self.regs),
            "segmentCount": len(self.segments),
            "totalSegmentBytes": sum(s.size for s in self.segments),
            "cachedLazyPages": len(self.list_lazy_pages()),
            "recordedBoundaries": len(self.load_boundaries()),
            "meta": self.meta,
        }


def snapshot_bundle_via_reader(
    out_dir: str | Path,
    *,
    platform: str,
    regs: dict[str, int],
    read_mem: Callable[[int, int], bytes | None],
    image_path: str | Path | None = None,
    image_base: int = 0x1_0000_0000,
    stack_bytes: int = 32768,
    pointer_window_bytes: int = 4096,
    extra_ranges: list[tuple[int, int, str]] | None = None,
    meta: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build an EmuBundle by reading stack, register-pointed memory pages, and explicit ranges
    from a live target via a platform-agnostic `read_mem(va, size) -> bytes | None` callback.
    """
    raw_segments: list[dict[str, Any]] = []
    captured_ranges: list[tuple[int, int]] = []
    errors: list[str] = []

    def _overlaps(va: int, sz: int) -> bool:
        for lo, hi in captured_ranges:
            if va >= lo and va + sz <= hi:
                return True
        return False

    def _capture(va: int, sz: int, label: str, perms: str = "rw-") -> None:
        if va < 0x10000 or sz <= 0:
            return
        aligned_va = va & ~0xFFF
        aligned_end = (va + sz + 0xFFF) & ~0xFFF
        span = aligned_end - aligned_va
        if _overlaps(aligned_va, span):
            return
        blob = read_mem(aligned_va, span)
        if not blob:
            errors.append(f"unreadable:{label}@{hex(aligned_va)}+{span}")
            return
        raw_segments.append({"va": aligned_va, "data": blob, "label": label, "perms": perms})
        captured_ranges.append((aligned_va, aligned_va + len(blob)))

    # 1. Capture stack around SP (fall back to sp page-aligned if sp-4096 hits stack guard page)
    sp = regs.get("sp")
    if sp and sp >= 0x10000:
        before = len(raw_segments)
        lo = max(0x10000, (sp - 4096) & ~0xFFF)
        _capture(lo, stack_bytes, "stack", "rw-")
        if len(raw_segments) == before:
            _capture(sp & ~0xFFF, stack_bytes, "stack", "rw-")

    # 2. Capture memory windows around plausible user pointers in x0..x28
    for i in range(29):
        val = regs.get(f"x{i}")
        if val and 0x10000000 <= (val & 0x0000FFFFFFFFFFFF) < 0x0000800000000000:
            clean = val & 0x0000FFFFFFFFFFFF
            _capture(clean, pointer_window_bytes, f"reg_x{i}", "rw-")

    # 3. Capture explicit caller-requested memory ranges (e.g., anonymous heap bytecode / white-box tables)
    for va, sz, label in (extra_ranges or []):
        _capture(va, sz, label, "rw-")

    bundle = EmuBundle.create(
        out_dir,
        platform=platform,
        image_path=image_path,
        image_base=image_base,
        regs=regs,
        raw_segments=raw_segments,
        meta={**(meta or {}), "captureErrors": errors[:32]},
    )
    out = bundle.summary()
    out["captureErrors"] = errors[:32]
    return out

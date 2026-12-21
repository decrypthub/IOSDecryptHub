"""Source/contract regression checks for 2026-12-21 Batch 2 (#6, #7, #4)."""
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent
failures = []
checks = 0


def check(label: str, cond: bool) -> None:
    global checks
    checks += 1
    print(("PASS: " if cond else "FAIL: ") + label)
    if not cond:
        failures.append(label)


def read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


thunk_m = read("src/core/dh_thunk.m")
hooks_m = read("src/core/capabilities/dh_capability_hooks.m")
event_m = read("src/core/dh_event.m")
catalog_m = read("src/core/capabilities/dh_capability_catalog.m")
skill_md = read("cli/src/idh/prompts/skills/dynamic-hook-and-trace.md")

# #6: capture_multi x0..x28, reject x29/x30, split errors, read from full->x
check("#6: capture_multi allows x0..x28 via full->x and forbids x29/x30",
      all(k in thunk_m for k in (
          "dh_thunk_validate_capture_multi_detail(o->capture_multi, 28",
          "reg == 29 || reg == 30",
          "FP/LR) cannot be used as a general register",
          "full ? full->x : gpr",
          "entryRegCount = full ? 29 : 9",
      )))
check("#6: capture_multi splits register/length/window-count/syntax errors",
      all(k in thunk_m for k in (
          "out of range; allowed x0..x%d",
          "exceeds max budget",
          "window count exceeds limit",
          "syntax error",
      )))

# #7: ASLR verification (expected_symbol, expected_vmaddr, image_uuid + raw addr mismatch refusal)
check("#7: hook_inline validates image_uuid, expected_vmaddr, expected_symbol and refuses ASLR mismatch",
      all(k in hooks_m for k in (
          "dh_macho_uuid_string",
          'args[@"expected_symbol"]',
          'args[@"image_uuid"]',
          'args[@"expected_vmaddr"]',
          "image_uuid mismatch",
          "expected_vmaddr mismatch",
          "instead of expected_symbol",
      ))
      and all(k in catalog_m for k in ('@"expected_symbol"', '@"expected_vmaddr"', '@"image_uuid"')))

# #4: payload.memory[] asciiPreview/utf8Preview + returnValue doc examples + shared-cache docs
check("#4: dh_event attaches bounded asciiPreview and utf8Preview to hex payload entries",
      all(k in event_m for k in ("dh_attach_hex_previews", '@"asciiPreview"', '@"utf8Preview"')))
check("#4: catalog and skill document payload.returnValue example and allow_external_image",
      '\\"value\\":\\"0x1\\",\\"type\\":\\"Q\\"' in catalog_m
      and "allow_external_image" in skill_md
      and "payload.returnValue" in skill_md)

print(f"2026-12-21 Batch 2 source checks: checks={checks} failures={len(failures)}")
sys.exit(bool(failures))

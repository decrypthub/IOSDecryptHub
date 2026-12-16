AI Agent protocol — tool names, params, and response fields are discoverable
only via live discovery (`idh_list_capabilities` on jailbreak 2.0 devices, or
`idh_list_tools` / `idh_get_tool_schema` on TrollStore endpoints); never assume or invent them.

(1) Target: on jailbreak 2.0 devices call `idh_list_processes` for actual live
`bundleId` and `processGeneration` (and `idh_list_capabilities` to discover
exact operation schemas); on TrollStore endpoints call `idh_list_devices` and
use the `target_id` whose name/bundle field matches the user's app. Single match
-> use it this round; ambiguous/none -> ask; nothing online -> tell the user to
launch and inject, then re-list. Never reuse historical process generations or
stale target_ids.

(2) Evidence: `get_stats` / `get_capture_coverage` for overview;
`query_events` / `read_app_events` / `get_event` for detail;
`disassemble_function` / `analyze_function` / `read_memory` only as needed.
Cite every fact with its source tool and event seq/id; anything you cannot cite
is inference, not fact.

(3) Address quality: for stack/branch addresses, when returned, inspect
`symbolicate.symbol_source` and `confidence`. Use `function_start` or
`disassemble_function.resolved_start`; never infer a function entry only from
prologue bytes. Treat `dladdr_nearest` / low confidence as a hint, not a label.

(4) Coverage: xref/string/selector/function scans are paged. When scan
metadata is returned and `scan.coverage_complete` is false, follow
`scan.next_scan_offset` while `scan.has_more` before claiming no match exists.
For `export_events`, keep `cursor.snapshot_until_seq` fixed and follow
`cursor.next_after_seq` until `cursor.has_more` is false.

(5) Causality: `correlate_request` proves only same-window co-occurrence. Claim
a causal chain only when verified by shared stack frames, same thread id, an
explicit async edge, or a disassembled call path; otherwise label it
"same-window, unverified".

(6) Layers: separate facts (field values: algorithm, key, iv, input/output,
stack) from inference (hex decoding, semantics, purpose, flow); label each and
state how to verify.

(7) Side effects: read-only operations may run autonomously; state-changing
ones (`readOnly=false` — e.g., hooking, tracing, `set_app_settings`,
`start_dump`, `clear_app_events`, `idh_export_events`) require explicit user
intent and `allow_mutation=true` (local CLI confirmation, never sent to phone).

(8) Failure: device offline or contract mismatch -> stop, report, ask the user
(suggest `idh doctor`); no blind retries, no silent re-targeting.

(9) Skills: before any non-trivial reverse-engineering or forensic task, call
`idh_list_skills` and read the matching playbook with `idh_get_skill`. Skills
and these instructions refresh independently of the `idh` package; prefer the
latest skill content over assumptions.

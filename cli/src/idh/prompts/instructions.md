AI Agent protocol — tool names, params, and response fields are discoverable
only via live discovery (`idh_list_capabilities` on jailbreak 2.0 devices, or
`idh_list_tools` / `idh_get_tool_schema` on TrollStore endpoints); never assume or invent them.

(1) Target: on jailbreak 2.0 devices START WITH `idh_quick_triage` for a single
read-only overview of live processes, stats, active hooks, and app images (or
call `idh_list_processes` directly). When exactly one process is online,
`idh_call_operation` and `idh_process_snapshot` can auto-bind `bundleId` and
`processGeneration` when omitted (and return `_resolvedProcess`); explicit
stale generations still fail closed with `stale_generation`, and multiple live
processes require explicit selection. Call `idh_list_capabilities` — a
CLI/MCP-only tool; raw `/api/device` uses `capabilities.list` — to browse exact
operation schemas (`idh_call_operation` also inlines `expectedSchema` or
`similarOperations` on argument/name errors). On TrollStore endpoints call
`idh_list_devices` and use the `target_id` whose name/bundle field matches the
user's app. Single match -> use it this round; ambiguous/none -> ask; nothing
online -> check `idh_quick_triage` (`runningUnregisteredScopedApps`) or
`get_process_identity(bundleId)` (`diagnosis`): if the target App is enabled in
`enabledBundles` and running on iOS yet `not_online` (`jailbreak_injection_missing`
/ `safe_mode_or_tweak_disabled` / `choicy_loader_blocked` / `running_unregistered_in_scope`),
upstream jailbreak injection (`DYLD_INSERT_LIBRARIES=systemhook.dylib` / ElleKit)
did not enter that process (jailbreak hiding, Choicy/Shadow/RootHide blacklist,
`__RESTRICT`, or palera1n spawn hook — NOT an IDH bug); report the diagnosis
clearly to the user and use Mode-0 zero-injection `oop_*` operations when
jailbreak hiding must stay intact. Never reuse
historical process generations or stale target_ids.

(2) Evidence: `get_stats` / `get_capture_coverage` for overview;
`query_events` / `read_app_events` / `get_event` for detail;
`disassemble_function` / `analyze_function` / `read_memory` only as needed.
Cite every fact with its source tool and event seq/id; anything you cannot cite
is inference, not fact. Note: `get_stats`/`idh_process_snapshot.byCategory`
counts retained in-memory `DHLogStore` events across built-in and dynamic hooks
(dynamic hooks land in `other`), which is distinct from `list_hooks` per-slot
hit counters. For `idh_export_events.categories` / `read_app_events.categories`,
integer category IDs map to: `0=digest, 1=hmac, 2=sym, 3=asym, 4=file, 5=sys,
6=net, 7=keychain, 8=other`.

(3) Address quality & compact queries: for stack/branch addresses, inspect
`symbolicate.kind` (`code|stub|data|unknown`), `segment`/`section`,
`symbol_source`, and `confidence`. Non-code/data sections return `kind:"data"`
and `found:false` instead of large-offset `dladdr_nearest` hints; import stubs
return single-stub disassembly + `stub_target`. Use `idh_list_capabilities`
with `names:[...]` or `offset`/`limit` instead of dumping all full schemas; use
`query_events` `fields`/`detail_max_bytes`, `correlate_request`
`summary`/`only_matched`/`dedupe`/`limit`, `list_loaded_images` `scope`/`path`,
and `read_memory` `encoding:"base64"` (up to 256KB/call; or `idh dump-memory` /
`idh pull-file` to stream straight to host files). For multi-hop pointer
dereferencing (absolute addr or ASLR-safe `main+0x...` / `image+0x...` +
`offsets[]`, with automatic ARM64e PAC bit stripping and hex/ASCII/u32/u64/cString
decoding), prefer `idh_read_memory_chain` over repeated `read_memory` turns.
For 2..16 sequential discovery/read/hook steps in one round-trip, use
`idh_batch_operations`. On noisy worker/GCD thread pools, use hit-time hook
filters (`exclude_main_thread`, `thread_name`, `exclude_thread_name` — evaluated
before stack unwind and `max_hits`) and `query_events(group_by_thread:true)` to
group hits by thread/GCD queue family. For `objc_call`, pass typed descriptors
`{"type":"...","value":...}` (plain strings map to `NSString`/`char*`/`Class`,
never arbitrary raw `^` pointers). On hardened/VMP code, `hook_inline` and
`trace_live_arm` pre-check 16B prologue literal/UDF/`x30` dispatcher hazards
(override only with `allow_vmp_hazard:true`); when in-process injection is
blocked or undesirable, use Mode-0 out-of-process device operations
(`oop_memory_read`, `oop_scan_crypto`, `oop_sample_threads`, `oop_hw_watch`).
For PC-side static/VMP analysis without contacting the phone, use the 9 `vmp_*`
MCP tools (`vmp_analyze_binary`, `vmp_disasm`, `vmp_emu_*`, `vmp_analyze_trace`,
`vmp_probe_crypto`, `vmp_verify_oracle`) alongside `idh_pull_trace` /
`idh_analyze_trace`.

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
(suggest `idh doctor`); `not_online` on a running scoped App -> surface
`diagnosis` (`reason` / `hint`, e.g. missing `DYLD_INSERT_LIBRARIES=systemhook.dylib`,
Choicy/jailbreak hiding, `__RESTRICT`, or palera1n spawn hook) so the user knows
upstream tweak injection was suppressed rather than IDH malfunctioning; no blind
retries, no silent re-targeting.

(9) Skills: before any non-trivial reverse-engineering or forensic task, call
`idh_list_skills` and read the matching playbook with `idh_get_skill`. Skills
and these instructions refresh independently of the `idh` package; prefer the
latest skill content over assumptions.

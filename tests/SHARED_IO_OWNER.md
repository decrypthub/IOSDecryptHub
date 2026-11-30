# Shared read/write/close native owner regression

The 192 physical baseline at Agent77 had exact file I/O and natural fd11 reuse,
but only an `open` event: file `write/read` observations were absent. Its extra
two SOCKET events were actual HTTP header/body, not the FILE sentinel. Preserve
that raw negative; do not invent cross-class evidence or replace it with host green.

`hook_file.m` is now the only read/write/close replacement. It calls the original
once, preserves its result/errno and dispatches by actual SO_TYPE. Network owns
socket/accept/connect/send/recv as before, with observer-only shared I/O entry
points. File close cleanup is unconditional; network close cleanup is independent
of capture flags and uses a generation token so a late close completion cannot
erase a newer registration at the same descriptor. Failed closes do not retire
network state.

## Deterministic installation check

`shared_io_owner_test.m registration RESULT_DIRECTORY` observes the real installer
tables, repeating file/socket registration. It requires one distinct replacement
per shared symbol. Its transparent `rebind_symbols` adapter only records table
entries; registration mode does not install Mach-O hooks or claim runtime coverage.
Baseline f9528b6 reports read/write/close each2, exit1; changed source each1, exit0.

## Actual Mach-O check

Compile production `fishhook.c` with only its public `rebind_symbols` name renamed
to `shared_io_real_rebind_symbols`; the test's recording adapter delegates identical
tables to that real implementation. Compile/link real capture/bindings/dlsym
modules, this test and the object. No orig_* slot is assigned by this test.

`shared_io_owner_test.m macho RESULT_DIRECTORY` executes actual import slots and:

- file/UDP/NSURLSession BASELINE → three Socket leaves OFF → RESTORED;
- file groups OFF, both observations OFF, then reapply;
- exact natural socket→file→socket fd reuse and file-map retirement even OFF;
- write file size/offset18, read offset5, observer-exception write offset4, exact
  return values/errno (observable original-call side effects, not a syscall tracer);
- a deliberately stale socket cache for a real regular fd, proving SO_TYPE routing;
- send/recv, unconnected sendto/recvfrom, sendmsg/recvmsg exact payloads;
- internal-fd suppression, deterministic old-token/new-generation metadata
  interleaving, failed-close state retention, real final-close cleanup;
- invalid fd read/write/close return -1 / EBADF.

The sink/spoof functions and NSURLProtocol transport are fixtures. pread/mmap/
unlink/rename are not exercised by this executable; their Mac import-hook warnings
remain in raw stderr. A connected-UDP sendto assertion in the first additional
test was corrected to an unconnected sender in a new evidence run; keep the failure.

The existing `v23_capture_runtime_test.m` retains its inputs/expected4→0→4 but
calls the shared file-owned wrappers directly; the former forced
network-orig→file chain is removed. It remains a typed test, not import-slot proof.

Actual Mac production-fishhook checks and arm64/arm64e Hook object compiles passed.
No full package or phone was changed. iOS physical source-fix comparison remains
required; do not claim that host results prove the exact 192 runtime root cause.
All private build-host parameters and literal command ledgers stay in local scratch.

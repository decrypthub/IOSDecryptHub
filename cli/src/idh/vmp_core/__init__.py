"""IDH PC-side VMP Static Analysis, Trace Folding, Hybrid Emulation & Oracle Verification Core (`idh.vmp_core`).

Independently maintained inside `IOSDecryptHub` for iOS ARM64/ARM64e Mach-O/ObjC/dyld/PAC reverse engineering.
"""
from .binary_vmp import (
    BinaryIndexCache,
    LoadedImage,
    Section,
    Segment,
    analyze_binary_vmp,
    cluster_interpreter_calls,
    detect_x30_dispatchers,
    index_macho_cfstrings,
    load_binary,
    scan_crypto_and_whitebox,
    scan_indirect_and_syscalls,
    strip_arm64_pac,
)
from .emu_bundle import BundleSegment, EmuBundle, snapshot_bundle_via_reader
from .emu_workbench import (
    Arm64EmuWorkbench,
    scan_buffer_aes128_schedules,
    scan_buffer_aes256_schedules,
)
from .oracle_verifier import (
    generate_test_vectors,
    load_python_candidate,
    make_subprocess_candidate,
    verify_oracle_parity,
)
from .trace_analysis import (
    analyze_vmp_rows,
    diff_trace_rows,
    export_tracedb,
    fold_vm_stream,
    lift_trace_slice,
    load_trace_file,
    load_trace_iter,
    merge_tracedbs,
    normalize_trace_row,
    profile_vm_architecture,
    slice_trace_rows,
)

__all__ = [
    "Arm64EmuWorkbench",
    "BinaryIndexCache",
    "BundleSegment",
    "EmuBundle",
    "LoadedImage",
    "Section",
    "Segment",
    "analyze_binary_vmp",
    "analyze_vmp_rows",
    "cluster_interpreter_calls",
    "detect_x30_dispatchers",
    "diff_trace_rows",
    "export_tracedb",
    "fold_vm_stream",
    "generate_test_vectors",
    "index_macho_cfstrings",
    "lift_trace_slice",
    "load_binary",
    "load_python_candidate",
    "load_trace_file",
    "load_trace_iter",
    "make_subprocess_candidate",
    "merge_tracedbs",
    "normalize_trace_row",
    "profile_vm_architecture",
    "scan_buffer_aes128_schedules",
    "scan_buffer_aes256_schedules",
    "scan_crypto_and_whitebox",
    "scan_indirect_and_syscalls",
    "slice_trace_rows",
    "snapshot_bundle_via_reader",
    "strip_arm64_pac",
    "verify_oracle_parity",
]

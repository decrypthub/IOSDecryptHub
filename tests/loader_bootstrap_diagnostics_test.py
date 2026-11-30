"""Current pathless startup diagnostics: exact TUs, declared host API seams."""
from pathlib import Path
import argparse, subprocess, sys, tempfile

def source_guards(root):
 loader=(root/'src/loader.m').read_text();ipc=(root/'src/session/idh_session_ipc.m').read_text();mach=(root/'src/session/idh_mach_transport.c').read_text();daemon=(root/'daemon/idhjd.m').read_text();checks=[]
 def check(n,g):checks.append(bool(g));print(('PASS ' if g else 'FAIL ')+n,flush=True)
 check('Loader_constructor_queues_attempt_not_sync_RPC','dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY,0),^{dh_loader_attempt(0);});' in loader)
 check('authorized_engine_dlopen_is_main_queue_async','dispatch_async(dispatch_get_main_queue(), ^{' in loader and 'if(!dlopen(engine.fileSystemRepresentation,RTLD_NOW))' in loader)
 check('one_async_entry_without_bundle_or_path',loader.count('os_log_with_type(')==1 and 'loader_entry pid=%d component=loader componentVersion=%{public}s' in loader)
 check('only_loader_bootstrap_atomic_saturating13','if (![request[@"action"] isEqual:@"loader_bootstrap"]) return 0;' in ipc and 'while(value<13)' in ipc and 'atomic_compare_exchange_weak_explicit' in ipc)
 check('current_Mach_diagnostic_label','[endpoint hasPrefix:@"mach:"]?"mach"' in ipc and 'noteLoaderSelection(useMach?"mach":"global",0)' in ipc)
 check('retired_metadata_selector_absent','containerSocketPath(' not in ipc and '.idh3' not in ipc)
 check('Manager_Unix_root_peer_preserved','getpeereid(fd,&uid,&gid)!=0 || uid!=0' in ipc)
 check('ordinary_App_Mach_no_legacy_fallback','fd=IDHMachClientOpen(IDH_MACH_SERVICE,MIN(timeoutMs,2000U),&daemon)' in ipc and 'if(fd<0)return nil; // no path-based fallback' in ipc)
 check('deadline_and_frame_allocation_gates','requestDeadline=savedDeadline' in ipc and 'length > budget' in ipc and 'if(!waitReady(' in ipc)
 check('typed_policy_reply_fields','[ok isKindOfClass:NSNumber.class]?[ok boolValue]:-1' in ipc and '[scope isKindOfClass:NSNumber.class]?[scope boolValue]:-1' in ipc)
 check('Mach_requires_kernel_audit_and_one_shot_nonce','MACH_RCV_TRAILER_ELEMENTS(MACH_RCV_TRAILER_AUDIT)' in mach and 'idh_nonce_equal' in mach and 'idh_auth_daemon_witness' in mach)
 check('Mach_uses_current_task_bootstrap_not_reserved_ports','task_get_bootstrap_port(mach_task_self(),&bp)' in mach and 'task_set_special_port' not in mach and 'mach_ports_register' not in mach)
 check('daemon_Mach_identity_not_socketpair_creator','handleVerifiedLocal(fd,service,stateQueue,executable,peer.pid,audit)' in daemon and 'dataWithBytes:peer.audit' in daemon)
 print('SUMMARY source_guards pass=%d fail=%d'%(sum(checks),len(checks)-sum(checks)),flush=True);return 0 if all(checks) else 1

def main():
 p=argparse.ArgumentParser();p.add_argument('--root',type=Path,default=Path(__file__).resolve().parent.parent);p.add_argument('--guards-only',action='store_true');a=p.parse_args();root=a.root.resolve();status=source_guards(root)
 if a.guards_only:return status
 if sys.platform!='darwin':print('SKIP runtime: macOS Foundation required');return status or 77
 tests=Path(__file__).resolve().parent
 with tempfile.TemporaryDirectory(prefix='idh-current-loader-') as work:
  for name,source,define,cases in [('bootstrap',tests/'loader_bootstrap_diagnostics_test.m',f'-DIDH_CLIENT_SOURCE="{root / "src/session/idh_session_ipc.m"}"',['transport','silence']),('entry',tests/'loader_entry_diagnostics_test.m',f'-DIDH_LOADER_SOURCE="{root / "src/loader.m"}"',[None]),('engine-queue',tests/'loader_engine_queue_test.m',f'-DIDH_LOADER_SOURCE="{root / "src/loader.m"}"',[None])]:
   binary=Path(work)/name;cmd=['xcrun','--sdk','macosx','clang','-fobjc-arc','-fblocks','-Wall','-Wextra','-Werror','-DDH_VERSION_STR="host-test"','-framework','Foundation',define,str(source),'-o',str(binary)]
   print('COMMAND',repr(cmd),flush=True);q=subprocess.run(cmd)
   if q.returncode:status=q.returncode;continue
   for case in cases:
    cmd=[str(binary)]+([case] if case else []);print('COMMAND',repr(cmd),flush=True);q=subprocess.run(cmd,timeout=10)
    if q.returncode:status=q.returncode
 return status
if __name__=='__main__':raise SystemExit(main())

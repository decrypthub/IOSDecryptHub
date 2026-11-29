"""Bounded startup observability, exact semantic projection, and host-only seams."""
from pathlib import Path
import argparse, hashlib, re, subprocess, sys, tempfile

def compact(text):
    return re.sub(r'\s+', '', text)

def digest(text):
    return hashlib.sha256(compact(text).encode()).hexdigest()

def source_guards(root):
    loader=(root/'src/loader.m').read_text()
    ipc=(root/'src/session/idh_session_ipc.m').read_text()
    checks=[]
    def check(label,good):
        checks.append(bool(good));print(('PASS ' if good else 'FAIL ')+label,flush=True)
    check('one_async_DEFAULT_entry_no_bundle_path_payload',
        loader.count('os_log_with_type(')==1 and 'OS_LOG_TYPE_DEFAULT' in loader and
        'loader_entry pid=%d component=loader componentVersion=%{public}s' in loader and
        'dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY,0)' in loader)
    check('loader_bootstrap_only_atomic_saturating_13',
        'if (![request[@"action"] isEqual:@"loader_bootstrap"]) return 0;' in ipc and
        'while(value<13)' in ipc and 'atomic_compare_exchange_weak_explicit' in ipc)
    check('one_terminal_DEFAULT_async_log_no_actual_path_or_payload',
        ipc.count('os_log_with_type(')==1 and 'OS_LOG_TYPE_DEFAULT' in ipc and
        'endpoint=%{public}s container=%{public}s container_errno=%d stage=%{public}s errno=%d' in ipc and
        'pid,attempt,endpointName,selection,selectionError,stageName,error,(int)timedOut,replyOK,scopeEnabled' in ipc)
    check('diagnostic_errno_and_nested_context_preserved',
        ipc.count('errno=savedError;')==2 and ipc.count('loaderSelectionDiagnostic=savedSelection;')==3)
    check('only_typed_booleans_and_unknown_nonboolean_fields',
        '[ok isKindOfClass:NSNumber.class]?[ok boolValue]:-1' in ipc and
        '[scope isKindOfClass:NSNumber.class]?[scope boolValue]:-1' in ipc)
    check('read_EPROTO_is_observable_parse_without_changing_failure_info',
        'if(stage && !strcmp(stage,"read") && error==EPROTO)stageName="parse";' in ipc)
    for reason in ['directory_lstat','directory_type','directory_uid','directory_mode',
                   'endpoint_lstat','endpoint_type','endpoint_uid','valid','home_not_container']:
        check('bounded_container_reason_'+reason,'noteLoaderSelection("'+reason+'"' in ipc)
    # Remove only these explicit observational insertions. Hash includes all original
    # comments/tokens after whitespace normalization: auth, wire, deadlines and returns.
    projected=loader.replace('#import <os/log.h>\n','').replace('#include <unistd.h>\n','')
    projected=re.sub(r'static void dh_loader_init\(void\) \{.*?\n\}',
                     'static void dh_loader_init(void) { dh_loader_attempt(0); }',projected,flags=re.S)
    check('loader_semantic_projection_matches_780808a',
          digest(projected)=='5b27be23a9221ea0bfc6adafdddc5b636af58a404192a3abb715b99acbd161c7')
    projected=ipc
    for include in ['#include <stdatomic.h>\n','#include <string.h>\n','#import <os/log.h>\n']:
        projected=projected.replace(include,'')
    projected=re.sub(r'typedef struct \{ const char \*selection; int error; \} LoaderSelectionDiagnostic;.*?(?=static NSString \*containerSocketPath)', '',projected,flags=re.S)
    projected=projected.replace('int result=lstat(directory.fileSystemRepresentation, &info);\n    if (result != 0 ||',
                               'if (lstat(directory.fileSystemRepresentation, &info) != 0 ||')
    projected=projected.replace('result=lstat(endpoint.fileSystemRepresentation, &info);\n    if (result != 0 ||',
                               'if (lstat(endpoint.fileSystemRepresentation, &info) != 0 ||')
    for prefix in ['directory','endpoint']:
        pattern=r'    \{\n        if\(result!=0\)noteLoaderSelection\("'+prefix+r'_lstat",errno\);.*?        return nil;\n    \}'
        projected=re.sub(pattern,'        return nil;',projected,count=1,flags=re.S)
    projected=re.sub(r'^    noteLoaderSelection\("(?:valid|home_not_container)",0\);\n','',projected,flags=re.M)
    projected=re.sub(r'// Only the bounded startup RPC is observable;.*?(?=NSDictionary \*IDHSessionRequestFailureInfo)', '',projected,flags=re.S)
    for line in ['    unsigned diagnosticAttempt=loaderDiagnosticAttempt(request);\n',
                 '    LoaderSelectionDiagnostic savedSelection=loaderSelectionDiagnostic;\n',
                 '    loaderSelectionDiagnostic=(LoaderSelectionDiagnostic){diagnosticAttempt?"not_checked":NULL,0};\n',
                 '    NSString *selectedEndpoint=nil;\n','        selectedEndpoint=IDHSessionClientSocketPath();\n']:
        projected=projected.replace(line,'')
    projected=re.sub(r'^        logLoaderBootstrap\([^\n]+\);\n','',projected,flags=re.M)
    projected=re.sub(r'^        loaderSelectionDiagnostic=savedSelection;\n','',projected,flags=re.M)
    projected=projected.replace('selectedEndpoint.fileSystemRepresentation','IDHSessionClientSocketPath().fileSystemRepresentation')
    check('IPC_semantic_projection_matches_780808a_auth_wire_budget_fallback',
          digest(projected)=='a8a4220f07454dac072d467cbcd1c3ae1646894845cce8810fb97418297c4d92')
    print('SUMMARY source_guards pass=%d fail=%d'%(sum(checks),len(checks)-sum(checks)),flush=True)
    return 0 if all(checks) else 1

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--root',type=Path,default=Path(__file__).resolve().parent.parent)
    parser.add_argument('--guards-only',action='store_true')
    args=parser.parse_args();root=args.root.resolve()
    status=source_guards(root)
    if args.guards_only:return status
    if sys.platform!='darwin':
        print('SKIP host runtime: requires macOS Foundation; source guard status=%d'%status)
        return status or 77
    tests=Path(__file__).resolve().parent
    with tempfile.TemporaryDirectory(prefix='idh-loader-observation-') as work:
        for name,source,define,scenarios in [
            ('bootstrap',tests/'loader_bootstrap_diagnostics_test.m',
             '-DIDH_DIAGNOSTIC_SOURCE="%s"'%(root/'src/session/idh_session_ipc.m'),['selection','transport','silence']),
            ('entry',tests/'loader_entry_diagnostics_test.m',
             '-DIDH_LOADER_SOURCE="%s"'%(root/'src/loader.m'),[None])]:
            binary=Path(work)/name
            command=['xcrun','--sdk','macosx','clang','-fobjc-arc','-fblocks','-Wall','-Wextra','-Werror',
                     '-DDH_VERSION_STR="host-test"','-framework','Foundation',define,str(source),'-o',str(binary)]
            print('COMMAND',repr(command),flush=True)
            compiled=subprocess.run(command)
            if compiled.returncode:status=compiled.returncode;continue
            for scenario in scenarios:
                command=[str(binary)]+([scenario] if scenario else [])
                print('COMMAND',repr(command),flush=True)
                code=subprocess.run(command).returncode
                if code:status=code
    return status

if __name__=='__main__':raise SystemExit(main())

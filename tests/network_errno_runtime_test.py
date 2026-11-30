#!/usr/bin/env python3
"""Actual production wrapper errno contract; zero network/permission operations."""
from pathlib import Path
import argparse,hashlib,json,subprocess,sys,tempfile

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--artifacts',type=Path);args=p.parse_args()
    if sys.platform!='darwin':
        print('SKIP requires macOS Foundation/Xcode; not a runtime PASS');return 77
    n=Path(__file__).resolve().parents[1]
    out=args.artifacts.resolve() if args.artifacts else Path(tempfile.mkdtemp(prefix='idh-network-errno-'))
    if args.artifacts:out.mkdir(parents=True,exist_ok=False)
    rows=[]
    def run(label,command):
        command=list(map(str,command));result=subprocess.run(command,capture_output=True,timeout=180)
        row={'label':label,'command':command,'stdin':None,'stdout':result.stdout.decode('utf8','replace'),'stderr':result.stderr.decode('utf8','replace'),'exitStatus':result.returncode}
        rows.append(row);(out/(label+'.stdout.txt')).write_bytes(result.stdout);(out/(label+'.stderr.txt')).write_bytes(result.stderr)
        (out/'COMMANDS.json').write_text(json.dumps(rows,indent=2)+'\n','utf8');print(json.dumps(row),flush=True);return result.returncode
    source=n/'src/hooks/behavior/hook_network.m'
    (out/'SOURCE.json').write_text(json.dumps({'source':str(source),'sha256':hashlib.sha256(source.read_bytes()).hexdigest(),'boundary':'stub originals and hostile log sink; not wifiDenied cause or LAN acceptance'},indent=2)+'\n','utf8')
    status=run('compile',['xcrun','--sdk','macosx','clang','-std=gnu11','-fobjc-arc','-fblocks','-Wno-incomplete-implementation','-Wno-deprecated-declarations','-I'+str(n/'src/core'),'-I'+str(n/'src/hooks/behavior'),'-I'+str(n/'tests'),'-framework','Foundation','-framework','Security',n/'src/core/dh_capture.c',n/'src/core/dh_capture_bindings.c',n/'tests/network_errno_runtime_test.m','-o',out/'network_errno_probe'])
    if status==0:status=run('zero-network-wrapper-contract',[out/'network_errno_probe'])
    print('ARTIFACTS '+str(out));return status
if __name__=='__main__':raise SystemExit(main())

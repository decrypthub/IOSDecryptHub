"""Real Darwin kernel helper tests, explicit UID metadata seam; never App acceptance."""
from pathlib import Path
import argparse,json,subprocess,sys,tempfile

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--artifacts',type=Path);args=parser.parse_args()
    if sys.platform!='darwin':
        print('SKIP requires macOS Foundation/Xcode; not root/App sandbox PASS');return 77
    root=Path(__file__).resolve().parents[1]
    out=args.artifacts.resolve()if args.artifacts else Path(tempfile.mkdtemp(prefix='idh-bind-host-result-'))
    if args.artifacts:out.mkdir(parents=True,exist_ok=False)
    commands=[]
    for label,command in [('compile',['xcrun','--sdk','macosx','clang','-std=gnu11','-fobjc-arc','-fblocks','-Wall','-Wextra','-Werror','-I'+str(root/'daemon'),'-framework','Foundation',str(root/'tests/container_bind_host_test.m'),'-o',str(out/'probe')]),('runtime',[str(out/'probe')])]:
        p=subprocess.run(command,capture_output=True,timeout=45)
        row=dict(label=label,command=command,stdout=p.stdout.decode('utf8','replace'),stderr=p.stderr.decode('utf8','replace'),exitStatus=p.returncode)
        commands.append(row);(out/(label+'.stdout.txt')).write_bytes(p.stdout);(out/(label+'.stderr.txt')).write_bytes(p.stderr)
        (out/'COMMANDS.json').write_text(json.dumps(commands,indent=2)+'\n','utf8');print(row['stdout'],row['stderr'],flush=True)
        if p.returncode:return p.returncode
    print('HOST_TYPED_METADATA_SEAM_ONLY actualKernelCases16; NOT root permission/App sandbox acceptance');return 0

if __name__=='__main__':raise SystemExit(main())

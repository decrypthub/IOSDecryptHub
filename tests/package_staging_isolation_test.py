"""Execute the exact production staging allocation, only inside a fresh temp root."""
from pathlib import Path
import argparse,os,shlex,subprocess,tempfile,sys
parser=argparse.ArgumentParser()
parser.add_argument('--root',type=Path,default=Path(__file__).resolve().parent.parent)
args=parser.parse_args()
source=(args.root/'build_deb.sh').read_text('utf8')
start=source.index('    local PKG_STAGE')
end=source.index('    mkdir -p "$STAGE/DEBIAN"',start)
block=source[start:end]
bash=r'C:\Program Files\Git\bin\bash.exe' if os.name=='nt' else '/bin/bash'
with tempfile.TemporaryDirectory(prefix='idh-staging-') as temporary:
    root=Path(temporary).resolve()
    shared=root/'dhstage-rootless';shared.mkdir()
    sentinel=shared/'other-build-sentinel';sentinel.write_bytes(b'OWNED_OTHER_BUILD\n')
    program='set -eu\nVARIANT=rootless\nTMPDIR='+shlex.quote(root.as_posix())+'\nallocate() {\n'+block+'\nprintf "allocated=%s\\n" "$PKG_STAGE"\n}\nallocate\n'
    # The only recursive removal in the old exact block resolves under this test's
    # freshly owned root. It never touches a real /tmp/dhstage-* directory.
    result=subprocess.run([bash,'-c',program],capture_output=True,text=True)
    print(result.stdout,end='');print(result.stderr,end='',file=sys.stderr)
    preserved=sentinel.is_file() and sentinel.read_bytes()==b'OWNED_OTHER_BUILD\n'
    print(('PASS' if preserved else 'FAIL')+' production_allocation_preserves_other_build_sentinel')
    raise SystemExit(0 if preserved and result.returncode==0 else 1)

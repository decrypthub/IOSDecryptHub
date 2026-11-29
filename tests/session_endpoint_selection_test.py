"""Compile the real IPC translation unit; only HOME/lstat are declared seams."""
from pathlib import Path
import argparse,subprocess,sys,tempfile
parser=argparse.ArgumentParser()
parser.add_argument('--root',type=Path,default=Path(__file__).resolve().parent.parent)
args=parser.parse_args()
if sys.platform!='darwin':
    print('SKIP: exact production IPC endpoint test needs macOS Foundation')
    raise SystemExit(77)
with tempfile.TemporaryDirectory(prefix='idh-endpoint-') as work:
    binary=Path(work)/'probe'
    source=args.root.resolve()/'src/session/idh_session_ipc.m'
    command=['xcrun','--sdk','macosx','clang','-fobjc-arc','-fblocks','-Wall','-Wextra','-Werror',
             '-framework','Foundation',f'-DIDH_ENDPOINT_SOURCE="{source}"',str(Path(__file__).with_suffix('.m')),'-o',str(binary)]
    print('COMMAND',repr(command),flush=True)
    compiled=subprocess.run(command)
    if compiled.returncode:raise SystemExit(compiled.returncode)
    raise SystemExit(subprocess.run([str(binary)]).returncode)

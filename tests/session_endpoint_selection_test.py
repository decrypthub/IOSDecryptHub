"""Execute current client translation unit with explicit host syscall seams."""
from pathlib import Path
import argparse, subprocess, sys, tempfile
p=argparse.ArgumentParser();p.add_argument('--root',type=Path,default=Path(__file__).resolve().parent.parent);a=p.parse_args();root=a.root.resolve()
if sys.platform!='darwin':
 print('SKIP: real Objective-C client host harness requires macOS Foundation');raise SystemExit(77)
with tempfile.TemporaryDirectory(prefix='idh-pathless-client-') as work:
 binary=Path(work)/'client'
 cmd=['xcrun','--sdk','macosx','clang','-fobjc-arc','-fblocks','-Wall','-Wextra','-Werror','-framework','Foundation',f'-DIDH_CLIENT_SOURCE="{root / "src/session/idh_session_ipc.m"}"',str(Path(__file__).with_suffix('.m')),'-o',str(binary)]
 print('COMMAND',repr(cmd),flush=True);q=subprocess.run(cmd)
 if q.returncode:raise SystemExit(q.returncode)
 raise SystemExit(subprocess.run([str(binary)],timeout=10).returncode)

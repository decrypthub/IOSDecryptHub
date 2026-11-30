"""Run actual Mach transport implementation with explicitly synthetic OS API seams."""
from pathlib import Path
import argparse,subprocess,sys,tempfile
p=argparse.ArgumentParser();p.add_argument('--root',type=Path,default=Path(__file__).resolve().parent.parent);a=p.parse_args();root=a.root.resolve()
if sys.platform!='darwin':print('SKIP: Mach ABI header contract requires macOS SDK');raise SystemExit(77)
with tempfile.TemporaryDirectory(prefix='idh-mach-contract-') as work:
 out=Path(work)/'test';cmd=['xcrun','--sdk','macosx','clang','-std=c11','-Wall','-Wextra','-Werror','-Wno-deprecated-declarations',f'-DIDH_MACH_SOURCE="{root/"src/session/idh_mach_transport.c"}"',str(Path(__file__).with_suffix('.c')),'-o',str(out)]
 print('COMMAND',repr(cmd),flush=True);q=subprocess.run(cmd)
 if q.returncode:raise SystemExit(q.returncode)
 raise SystemExit(subprocess.run([str(out)],timeout=10).returncode)

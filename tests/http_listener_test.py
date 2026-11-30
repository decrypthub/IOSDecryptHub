"""Compile the actual daemon listener; no socket implementation substituted."""
from pathlib import Path
import argparse,subprocess,sys,tempfile
p=argparse.ArgumentParser();p.add_argument('--root',type=Path,default=Path(__file__).resolve().parent.parent);a=p.parse_args();root=a.root.resolve()
if sys.platform!='darwin':print('SKIP: HTTP listener runtime fixture requires macOS Foundation');raise SystemExit(77)
ip=subprocess.run(['ipconfig','getifaddr','en0'],capture_output=True,text=True).stdout.strip()
if not ip or ip.startswith('127.'):print('SKIP: no non-loopback IPv4 interface for LAN bind fixture');raise SystemExit(77)
with tempfile.TemporaryDirectory(prefix='idh-http-listener-')as work:
 binary=Path(work)/'test'
 cmd=['xcrun','clang','-fobjc-arc','-fblocks','-Wall','-Wextra','-Werror','-framework','Foundation',str(root/'tests/http_listener_test.m'),'-o',str(binary)]
 subprocess.run(cmd,check=True)
 raise SystemExit(subprocess.run([str(binary),ip],timeout=40).returncode)

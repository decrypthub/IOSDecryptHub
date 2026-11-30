"""Run the exact postinst scope/directory block in a private filesystem fixture."""
from pathlib import Path
import argparse,hashlib,os,shlex,stat,subprocess,sys,tempfile
parser=argparse.ArgumentParser();parser.add_argument('--root',type=Path,default=Path(__file__).resolve().parent.parent);args=parser.parse_args()
source=(args.root/'build_deb.sh').read_text('utf8')
begin=source.index('CONFIG_DIR="${PREFIX}/usr/lib/IOSDecryptHub/config"',source.index('cat > "$STAGE/DEBIAN/postinst"'))
end=source.index('ENGINE_DIR="${PREFIX}/usr/lib/IOSDecryptHub"',begin)
block=source[begin:end]
bash=r'C:\Program Files\Git\bin\bash.exe' if os.name=='nt' else '/bin/sh'
def snapshot(paths):
 out={}
 for path in paths:
  if not path.exists() and not path.is_symlink():out[path.name]=None;continue
  st=path.lstat();out[path.name]={'sha256':hashlib.sha256(path.read_bytes()).hexdigest(),'mode':stat.S_IMODE(st.st_mode),'mtimeNs':st.st_mtime_ns,'symlink':os.readlink(path) if path.is_symlink() else None}
 return out
passed=failed=0
for scenario in ('config_newer','prefs_newer','config_only','old_prefs_only','malformed_existing'):
 with tempfile.TemporaryDirectory(prefix='idh-postinst-') as work:
  root=Path(work).resolve();prefix=root/'bootstrap';config=prefix/'usr/lib/IOSDecryptHub/config';config.mkdir(parents=True)
  prefs_dir=root/'var/mobile/Library/Preferences';prefs_dir.mkdir(parents=True)
  current=prefs_dir/'com.iosdecrypthub.loader.plist';mirror=config/'enabledBundles.plist';old=prefs_dir/'com.iosdecrypthub.enabledBundles.plist';default=prefix/'usr/lib/IOSDecryptHub/enabledBundles.default.plist'
  default.write_bytes(b'PACKAGE_DEFAULT_NOT_USER_POLICY\n');old.write_bytes(b'USER_ORIGINAL_OLD_PREFS_KEEP\n')
  if scenario not in ('config_only','old_prefs_only'):current.write_bytes(b'CURRENT_AUTHORIZED_SCOPE_AND_OTHER_KEYS\n')
  if scenario!='old_prefs_only':mirror.write_bytes(b'DIVERGENT_HISTORIC_MIRROR_DO_NOT_IMPORT\n')
  if scenario=='malformed_existing':current.write_bytes(b'not-a-valid-plist preserve exact bytes\x00\n')
  if current.exists():os.utime(current,ns=(1000000000000000000,1000000000000000000))
  if mirror.exists():os.utime(mirror,ns=(1100000000000000000,1100000000000000000))
  if scenario=='prefs_newer':os.utime(current,ns=(1200000000000000000,1200000000000000000))
  paths=(current,mirror,old,default);before=snapshot(paths)
  rendered=block.replace('\\$','$').replace('${PREFIX}',prefix.as_posix()).replace('/var/mobile',(root/'var/mobile').as_posix())
  assert '/var/mobile' not in rendered.replace((root/'var/mobile').as_posix(),'')
  result=subprocess.run([bash,'-c','set -eu\n'+rendered],capture_output=True,text=True)
  after=snapshot(paths);ok=result.returncode==0 and before==after
  print(('PASS' if ok else 'FAIL')+' postinst_preserves_scope_bytes_mode_mtime_and_absence '+scenario)
  if not ok:
   print('BEFORE',repr(before));print('AFTER',repr(after));print('STDERR',result.stderr)
  if ok:passed+=1
  else:failed+=1
print(f'SUMMARY package_scope_preservation pass={passed} fail={failed} boundary=private_rebased_exact_postinst_block')
raise SystemExit(1 if failed else 0)

"""Execute the exact Manager diagnostic tap/delegate methods with real Foundation I/O.

UIKit presentation is an explicit seam, not an iOS SharingUI crash simulation.
The independently captured IPS remains the physical negative. No phone/service.
"""
from pathlib import Path
import argparse,hashlib,json,os,subprocess,sys,tempfile

parser=argparse.ArgumentParser();parser.add_argument('--artifacts',type=Path);args=parser.parse_args()
if sys.platform!='darwin':
 print('SKIP: Manager diagnostic fixture needs macOS Foundation, not PASS');raise SystemExit(0)
if os.geteuid()==0:
 print('FAIL: run non-root for real permission denial');raise SystemExit(2)
root=Path(__file__).resolve().parent.parent
out=(args.artifacts or Path(tempfile.mkdtemp(prefix='idh-manager-diagnostic-'))).resolve();out.mkdir(parents=True,exist_ok=True)
if not str(out).startswith('/private/tmp/idh-manager-diagnostic-') and not str(out).startswith('/tmp/idh-manager-diagnostic-'):
 print('REFUSED: artifacts must be inside a fresh /tmp/idh-manager-diagnostic-* directory');raise SystemExit(65)
source=(root/'app/DHStatusViewController.m').read_text(encoding='utf-8')
def method(marker):
 start=source.index(marker);brace=source.index('{',start);depth=0;quoted=escaped=False
 for index in range(brace,len(source)):
  char=source[index]
  if quoted:
   if escaped:escaped=False
   elif char=='\\':escaped=True
   elif char=='"':quoted=False
   continue
  if char=='"':quoted=True
  elif char=='{':depth+=1
  elif char=='}':
   depth-=1
   if not depth:return source[start:index+1]
 raise AssertionError(marker)
markers=['- (void)showDiagnosticExportError:', '- (void)exportDiagnostics', '- (void)finishDiagnosticExportForPicker:',
         '- (void)documentPicker:', '- (void)documentPickerWasCancelled:', '- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:']
selected=[method(marker) for marker in markers if marker in source]
(out/'manager_diagnostic_production.inc.m').write_text('\n\n'.join(selected)+'\n',encoding='utf-8')
binary=out/'fixture'
command=['xcrun','clang','-fobjc-arc','-fblocks','-Wall','-Wextra','-Wno-incomplete-implementation','-I'+str(out),'-framework','Foundation',str(root/'tests/manager_diagnostic_export_fixture.m'),'-o',str(binary)]
rows=[]
for label,cmd in [('compile',command),('run',[str(binary),str(out/'state')])]:
 p=subprocess.run(cmd,text=True,capture_output=True,timeout=60);row={'label':label,'command':cmd,'exit':p.returncode,'stdout':p.stdout,'stderr':p.stderr};rows.append(row)
 (out/'COMMANDS.json').write_text(json.dumps(rows,indent=2,ensure_ascii=False),encoding='utf-8')
 if label=='run' and p.stdout:
  report=json.loads(p.stdout);(out/'RESULT.json').write_text(json.dumps(report,indent=2,ensure_ascii=False),encoding='utf-8')
  print(json.dumps({'exit':p.returncode,'checks':len(report['checks']),'failed':[x for x in report['checks'] if not x['pass']],'euid':report['euid'],'legacyShares':report['legacyShares'],'pickers':report['pickers']}))
 else:print(json.dumps(row,ensure_ascii=False))
 if p.returncode:break
(out/'HASHES.json').write_text(json.dumps({str(p.relative_to(out)):{'sha256':hashlib.sha256(p.read_bytes()).hexdigest(),'bytes':p.stat().st_size} for p in out.rglob('*') if p.is_file() and p.name!='HASHES.json'},indent=2),encoding='utf-8')
raise SystemExit(rows[-1]['exit'])

"""Run the current pathless host regression, preserving every command/output/status.
No device/signing/policy changes. Use a separate source copy on a controlled Mac.
"""
from pathlib import Path
import argparse,json,subprocess,sys,tempfile,time
p=argparse.ArgumentParser();p.add_argument('--root',type=Path,default=Path(__file__).resolve().parent.parent);p.add_argument('--report-dir',type=Path);a=p.parse_args();root=a.root.resolve()
if sys.platform!='darwin':print('SKIP: native pathless host suite needs macOS SDK/Foundation');raise SystemExit(77)
reports=a.report_dir or Path(tempfile.mkdtemp(prefix='idh-pathless-host-ledger-'));reports.mkdir(parents=True,exist_ok=True)
tests=[('endpoint',[sys.executable,'-B','tests/session_endpoint_selection_test.py']),('diagnostics',[sys.executable,'-B','tests/loader_bootstrap_diagnostics_test.py']),('Mach-structure',[sys.executable,'-B','tests/mach_transport_contract_test.py']),('palera1n-fallback',[sys.executable,'-B','tests/palera1n_ipc_fallback_test.py']),('startup-frame',['make','test-startup-policy','test-session-contract']),('service',[sys.executable,'-B','tests/device_service_test.py']),('Dump',[sys.executable,'-B','tests/dump_source_fence_test.py']),('resources',[sys.executable,'-B','tests/dump_source_fence_test.py','--resources']),('heartbeat',[sys.executable,'-B','tests/agent_heartbeat_transport_test.py']),('saturation',[sys.executable,'-B','tests/agent_heartbeat_transport_test.py','--saturation']),('scope',[sys.executable,'-B','tests/scope_single_truth_test.py']),('offline',[sys.executable,'-B','tests/offline_app_recovery_test.py'])]
ledger=[]
for name,cmd in tests:
 print('RUN',name,repr(cmd),flush=True);start=time.monotonic();q=subprocess.run(cmd,cwd=root,capture_output=True,text=True,timeout=100);row={'name':name,'command':cmd,'cwd':str(root),'stdout':q.stdout,'stderr':q.stderr,'exitStatus':q.returncode,'seconds':time.monotonic()-start};ledger.append(row);(reports/(name+'.json')).write_text(json.dumps(row,ensure_ascii=False,indent=2),'utf8');print('RESULT',name,q.returncode,flush=True)
(reports/'SUMMARY.json').write_text(json.dumps({'hostOnly':True,'allExit0':all(x['exitStatus']==0 for x in ledger),'commands':ledger},ensure_ascii=False,indent=2),'utf8');print('LEDGER',reports,flush=True);raise SystemExit(0 if all(x['exitStatus']==0 for x in ledger) else 1)

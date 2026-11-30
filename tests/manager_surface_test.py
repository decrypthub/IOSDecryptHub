"""Execute the production local Manager client/model; UIKit rendering is not a host test."""
from pathlib import Path
import json, subprocess, sys
root=Path(sys.argv[1]) if len(sys.argv)>1 else Path(__file__).resolve().parent.parent
main=(root/'app/DHRootViewController.m').read_text(encoding='utf-8')
status=(root/'app/DHStatusViewController.m').read_text(encoding='utf-8')
assert 'DHCaptureSettingsViewController' not in main and 'DHSessionViewController' not in main
assert 'DHWriteEnabledBundles' not in main and 'DHProbeInjectedApps' not in main
assert 'DHDeviceRequest(@"set_injection_scope"' in main
assert 'apiStatus' in status and 'mcpStatus' not in status
client=(root/'app/DHDeviceClient.m').read_text(encoding='utf-8')
assert 'DHManagerState.h' not in client and 'UIKit' not in client and 'MCP' not in client
if sys.platform!='darwin':
 print('PASS source responsibilities; SKIP production Foundation client runtime: macOS unavailable')
 raise SystemExit(0)
(root/'build').mkdir(exist_ok=True)
args=['xcrun','clang','-fobjc-arc','-fblocks','-Wall','-Wextra','-Werror','-framework','Foundation','-framework','CoreFoundation',str(root/'app/DHDeviceClient.m'),str(root/'tests/manager_surface_test.m'),'-o',str(root/'build/manager_surface_test')]
subprocess.run(args,check=True)
subprocess.run([str(root/'build/manager_surface_test')],check=True)

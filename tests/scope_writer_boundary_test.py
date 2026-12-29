"""Source ownership gate; runtime plist preservation has its own separate test."""
from pathlib import Path
import argparse
parser=argparse.ArgumentParser();parser.add_argument('--root',type=Path,default=Path(__file__).resolve().parent.parent);args=parser.parse_args();root=args.root
read=lambda p:(root/p).read_text('utf8')
build=read('build_deb.sh');scope=read('daemon/idh_device_apps.m');manager=read('app/DHConfigStore.m');updater=read('daemon/main.m');wrapper=read('daemon/updated.sh');shared=read('src/dh_shared.h')
postinst=build[build.index('cat > "$STAGE/DEBIAN/postinst"'):build.index('\nPOSTINST\n')]
checks=[
 ('postinst_never_syncs_or_deletes_any_scope_copy',not any(x in postinst for x in ('LOADER_PREFS','LEGACY_PATH','CONFIG_PATH','enabledBundles.plist','com.iosdecrypthub.enabledBundles'))),
 ('no_unused_default_scope_template_build_input','enabledBundles.default.plist' not in build),
 ('domain_scope_has_no_jb_read_or_write_mirror',not any(x in scope for x in ('idh_config_candidates','idh_config_path','configMirror','mirrored'))),
 ('current_manager_scope_uses_local_domain',bool(__import__('re').search(r'DHDeviceRequest\(@"set_injection_scope",\s*arguments\)', read('app/DHRootViewController.m')))),
 ('manager_has_no_direct_scope_api_or_shared_prefs_writer',not any(x in manager for x in ('DHReadEnabledBundles','DHWriteEnabledBundles','dh_loader_prefs_path','updaterRequest','DH_LOADER_PREFS'))),
 ('updater_has_no_scope_mutator_or_shared_prefs_writer',not any(x in updater for x in ('DH_REQ_SET_ENABLED','dh_do_set_enabled','updaterRequest','DH_LOADER_PREFS','com.iosdecrypthub.loader.plist'))),
 ('updater_shell_has_no_scope_sync','sync_enabled' not in wrapper and 'enabledBundles.plist' not in wrapper),
 ('updater_keeps_existing_independent_request_channels','sync_request' in wrapper and 'REQ_REAL=' in wrapper and 'DH_REQUEST_PATH' in updater and 'DH_REQUEST_PATH' in manager),
 ('updater_keeps_check_package_manager_restart_stop',all(x in updater for x in ('DH_REQ_CHECK','DHPackageManagerRequired(action)','DH_REQ_RESTART','DH_REQ_STOP'))),
 ('dead_set_enabled_selector_is_removed','DH_REQ_SET_ENABLED' not in shared and 'set-enabled' not in shared),
]
for name,ok in checks:print(('PASS' if ok else 'FAIL')+' '+name)
print('SUMMARY scope_writer_boundary pass=%d fail=%d'%(sum(ok for _,ok in checks),sum(not ok for _,ok in checks)))
raise SystemExit(0 if all(ok for _,ok in checks) else 1)

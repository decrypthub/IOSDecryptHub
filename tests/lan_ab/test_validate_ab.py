#!/usr/bin/env python3
"""SYNTHETIC receipts only. No device or real network result is manufactured."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import unittest

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('validate_ab', HERE / 'validate_ab.py')
v = importlib.util.module_from_spec(spec); spec.loader.exec_module(v)
LOADER = '10000000-0000-0000-0000-000000000001'
AGENT = '20000000-0000-0000-0000-000000000002'
MAIN = '30000000-0000-0000-0000-000000000003'
BASE = '/SYNTHETIC/CryptoTestHost.app/CryptoTestHost'
H = '1' * 64


def fixture():
    manifest = {'schema': 1, 'allInstalledIDHComponentsEnumerated': True,
        'inventoryReceiptSHA256': H, 'componentUUIDs': {'loader': [LOADER], 'agent': [AGENT]},
        'components': [{'role': 'loader', 'uuid': LOADER, 'path': '/SYNTHETIC/IOSDecryptHubLoader.dylib', 'sha256': H, 'state': 'installed'},
                       {'role': 'agent', 'uuid': AGENT, 'path': '/SYNTHETIC/decrypt_helper.dylib', 'sha256': H, 'state': 'installed'}]}
    mh = v.sha(json.dumps(manifest).encode())
    installation = {key: 'SYNTHETIC_' + key for key in v.INSTALL_KEYS}
    for key in v.INSTALL_KEYS:
        if key.endswith('SHA256'): installation[key] = H
    installation.update(bundleID='com.taisuii.cryptotesthost', mainLCUUID=MAIN, executablePath=BASE,
                        realExecutablePath=BASE, dataContainerPath='/SYNTHETIC/container')
    phases = {}
    runs = {}
    for phase, pid in (('A', 1001), ('B', 1002)):
        config = {'schema': 1, 'phase': phase, 'token': 'SYNTHETIC_NO_DEVICE', 'durationSeconds': 15,
            'manifestSHA256': mh, 'componentUUIDs': copy.deepcopy(manifest['componentUUIDs']),
            'lanURL': 'http://192.168.200.1:12345/READ_ONLY_SYNTHETIC'}
        identity = {'bundleID': 'com.taisuii.cryptotesthost', 'executablePath': BASE, 'home': '/SYNTHETIC/container',
                    'pid': pid, 'uid': 501, 'euid': 501, 'processStart': str(pid) + '.000000', 'diagnosticBuild': True}
        images = [{'path': BASE, 'uuid': MAIN, 'address': '0x100000000'}, {'path': '/SYNTHETIC/IOSDecryptHubLoader.dylib', 'uuid': LOADER, 'address': '0x180000000'}]
        if phase == 'B': images.append({'path': '/SYNTHETIC/decrypt_helper.dylib', 'uuid': AGENT, 'address': '0x200000000'})
        snapshots, checks = [], []
        for stage in v.STAGES:
            snapshot = {'complete': True, 'items': copy.deepcopy(images), 'method': 'SYNTHETIC'}
            found = v.components(snapshot, manifest['componentUUIDs'])
            snapshots.append({'stage': stage, 'snapshot': snapshot})
            checks.append({'stage': stage, 'components': {'complete': True, 'loaderHits': found['loader'], 'agentHits': found['agent']}})
        callback = {'monoNs': 2_000_000_000, 'status': 'unsatisfied', 'reason': 'wifiDenied', 'interfaces': []}
        monitor = {'callbacks': [callback], 'dropped': 0, 'late': 0, 'cancelled': True, 'startMonoNs': 999_000_000}
        run = {'schema': 1, 'kind': 'IDH_LAN_AB_HOST', 'controlModel': 'STATIC_LOADER_DAEMON_SCOPE', 'config': config, 'identity': identity,
            'identityAfter': copy.deepcopy(identity), 'foregroundBefore': True, 'foregroundAfter': True,
            'foregroundEvents': [], 'qualified': True, 'exportOK': True, 'startMonoNs': 1_000_000_000,
            'endMonoNs': 16_000_000_000, 'cancellationTimeout': False,
            'monitors': {'general': copy.deepcopy(monitor), 'wifi': copy.deepcopy(monitor)},
            'snapshots': snapshots, 'componentChecks': checks, 'explicitURLTasksStarted': 1, 'explicitSocketCallsStarted': 0,
            'request': {'state': 'COMPLETED', 'url': config['lanURL'], 'method': 'GET', 'redirectRejected': False,
                        'bodyLimitExceeded': False, 'startMonoNs': 16_000_000_001, 'endMonoNs': 16_200_000_001,
                        'errorDomain': 'NSURLErrorDomain', 'errorCode': -1009, 'httpStatus': None}}
        runs[phase] = run
        phases[phase] = {'receiptSHA256': H, 'launch': {'backend': 'SPRINGBOARD_ICON', 'coldStartObserved': True,
            'previousPIDExited': True, 'pid': pid, 'processStart': identity['processStart'], 'receiptSHA256': H},
            'control': {'mechanism': 'static_loader_daemon_scope_verified', 'supportedAndVerified': True,
                        'noGlobalInjectionChange': True, 'hostSelfLoadDisabled': True, 'receiptSHA256': H,
                        'loaderOnlyNoAgentFromColdStart': phase == 'A', 'agentPresentFromColdStart': phase == 'B'}}
    ledger = {'schema': 1, 'scope': 'NEW_HOST_INSTALLATION_ONLY', 'installations': {stage: copy.deepcopy(installation) for stage in ('beforeA', 'beforeB', 'afterB')},
        'phases': phases, 'noInstallResignReRegisterOrPermissionChangeBetweenAB': True, 'otherAppsAndScopesUnchanged': True,
        'originalBackup': {'appArchiveSHA256': H, 'signedBinarySHA256': H, 'dataManifestSHA256': H, 'restoreOnDisposableCopyVerified': True},
        'rollback': {'verified': True, 'restoredSignedBinarySHA256': H, 'originalDataPreserved': True, 'receiptSHA256': H}}
    return runs['A'], runs['B'], ledger, manifest, mh, {'A': H, 'B': H}


class ABTests(unittest.TestCase):
    def assert_rejected(self, mutate, substring=None):
        args = list(fixture()); mutate(*args)
        result = v.qualify_pair(*args)
        self.assertEqual(result['status'], 'REJECTED', result)
        if substring: self.assertIn(substring, '\n'.join(result['errors']))

    def test_valid_synthetic_denials_are_measurements_not_fix(self):
        r = v.qualify_pair(*fixture())
        self.assertEqual(r['errors'], [])
        self.assertEqual(r['status'], 'ACCEPTED_CONDITIONAL_ON_EXTERNAL_LEDGER')
        self.assertEqual(r['pathPattern'], 'BOTH_PERSISTENT_WIFI_DENIED')
        self.assertEqual(r['policyRootCause'], 'UNDETERMINED')
        self.assertEqual(r['independentReplications'], 1)

    def test_only_B_denied_is_correlation(self):
        args = list(fixture())
        for m in args[0]['monitors'].values():
            m['callbacks'][0].update(status='satisfied', reason='notAvailable')
        self.assertEqual(v.qualify_pair(*args)['pathPattern'], 'ONLY_B_PERSISTENT_WIFI_DENIED_CORRELATION')

    def test_loader_absent_rejects_A_even_if_native_claims_qualified(self):
        def mutate(a, b, l, m, mh, hashes):
            a['snapshots'][0]['snapshot']['items'] = a['snapshots'][0]['snapshot']['items'][:1]
        self.assert_rejected(mutate, 'OFF REJECTED')

    def test_loader_basename_rejects_A_even_if_UUID_unknown(self):
        def mutate(a, b, l, m, mh, hashes):
            a['snapshots'][1]['snapshot']['items'].append({'path': '/x/IOSDecryptHubLoader.dylib', 'uuid': MAIN})
        self.assert_rejected(mutate, 'OFF REJECTED')

    def test_agent_late_injection_rejects_A(self):
        def mutate(a, b, l, m, mh, hashes):
            a['snapshots'][2]['snapshot']['items'].append({'path': '/renamed/Agent.dylib', 'uuid': AGENT})
        self.assert_rejected(mutate, 'OFF REJECTED')

    def test_B_without_Agent_rejected(self):
        def mutate(a, b, l, m, mh, hashes):
            b['snapshots'][0]['snapshot']['items'] = b['snapshots'][0]['snapshot']['items'][:1]
        self.assert_rejected(mutate, 'ON REJECTED')

    def test_scope_off_not_clean_OFF(self):
        self.assert_rejected(lambda a,b,l,*_: l['phases']['A']['control'].update(mechanism='scope_off'), 'Loader-only/Agent-ON')

    def test_pause_not_clean_OFF(self):
        self.assert_rejected(lambda a,b,l,*_: l['phases']['A']['control'].update(mechanism='set_pause'), 'Loader-only/Agent-ON')

    def test_objc_call_helper_not_clean_OFF(self):
        self.assert_rejected(lambda a,b,l,*_: l['phases']['A']['control'].update(mechanism='objc_call'), 'Loader-only/Agent-ON')

    def test_unhook_not_clean_OFF(self):
        self.assert_rejected(lambda a,b,l,*_: l['phases']['A']['control'].update(mechanism='unhook'), 'Loader-only/Agent-ON')

    def test_global_disable_changes_other_Apps(self):
        self.assert_rejected(lambda a,b,l,*_: l['phases']['A']['control'].update(noGlobalInjectionChange=False))

    def test_automatic_host_selfload_not_disabled(self):
        self.assert_rejected(lambda a,b,l,*_: l['phases']['A']['control'].update(hostSelfLoadDisabled=False))

    def test_late_attach_is_not_cold_ON(self):
        self.assert_rejected(lambda a,b,l,*_: l['phases']['B']['control'].update(agentPresentFromColdStart=False), 'late attach')

    def test_execve_fallback_rejected(self):
        self.assert_rejected(lambda a,b,l,*_: l['phases']['B']['launch'].update(backend='MOBILE_EXECVE'), 'cold launch')

    def test_already_running_not_cold(self):
        self.assert_rejected(lambda a,b,l,*_: l['phases']['A']['launch'].update(previousPIDExited=False))

    def test_same_process_not_two_cold_runs(self):
        self.assert_rejected(lambda a,b,*_: b['identity'].update(pid=a['identity']['pid']), 'separate cold')

    def test_resigning_identifier_change_rejected(self):
        self.assert_rejected(lambda a,b,l,*_: l['installations']['beforeB'].update(codeDirectoryIdentifier='other'))

    def test_TeamID_change_rejected(self):
        self.assert_rejected(lambda a,b,l,*_: l['installations']['beforeB'].update(teamIdentifier='other'))

    def test_entitlements_change_rejected(self):
        self.assert_rejected(lambda a,b,l,*_: l['installations']['afterB'].update(entitlementsSHA256='2'*64))

    def test_permission_toggle_rejected(self):
        self.assert_rejected(lambda a,b,l,*_: l.update(noInstallResignReRegisterOrPermissionChangeBetweenAB=False))

    def test_network_settings_changed_rejected(self):
        self.assert_rejected(lambda a,b,l,*_: l['installations']['beforeB'].update(networkSettingsSHA256='2'*64))

    def test_other_scope_changed_rejected(self):
        self.assert_rejected(lambda a,b,l,*_: l.update(otherAppsAndScopesUnchanged=False))

    def test_shell_root_process_not_App_identity(self):
        self.assert_rejected(lambda a,b,*_: a['identity'].update(uid=0), 'App identity')

    def test_foreground_transition_rejected(self):
        self.assert_rejected(lambda a,*_: a['foregroundEvents'].append({'notification':'background'}))

    def test_no_initial_callback_not_satisfied(self):
        self.assert_rejected(lambda a,*_: a['monitors']['wifi'].update(callbacks=[]), 'missing callbacks')

    def test_first_callback_only_timing_not_full_window(self):
        self.assert_rejected(lambda a,*_: a.update(endMonoNs=2_000_000_000), '15s')

    def test_callback_overflow_rejected(self):
        self.assert_rejected(lambda a,*_: a['monitors']['general'].update(dropped=1))

    def test_cancellation_timeout_rejected(self):
        self.assert_rejected(lambda a,*_: a.update(cancellationTimeout=True))

    def test_request_before_monitors_rejected(self):
        self.assert_rejected(lambda a,*_: a['request'].update(startMonoNs=1_000_000_000), 'follow passive')

    def test_root_proxy_or_no_request_rejected(self):
        self.assert_rejected(lambda a,*_: a['request'].update(state='ROOT_PROXY_PASSED'), 'independent in-App')

    def test_redirect_not_followed_as_pass(self):
        self.assert_rejected(lambda a,*_: a['request'].update(redirectRejected=True))

    def test_unknown_request_error_not_hidden(self):
        self.assert_rejected(lambda a,*_: a['request'].pop('errorDomain'))

    def test_receipt_modified_rejected(self):
        self.assert_rejected(lambda a,b,l,*_: l['phases']['A'].update(receiptSHA256='2'*64), 'SHA')

    def test_wrong_manifest_rejected(self):
        self.assert_rejected(lambda a,*_: a['config'].update(manifestSHA256='2'*64), 'manifest mismatch')

    def test_incomplete_dyld_rejected(self):
        self.assert_rejected(lambda a,*_: a['snapshots'][0]['snapshot'].update(complete=False), 'incomplete raw')

    def test_unknown_main_UUID_rejected(self):
        self.assert_rejected(lambda a,*_: a['snapshots'][0]['snapshot']['items'][0].update(uuid=AGENT), 'main executable')

    def test_export_failed_rejected(self):
        self.assert_rejected(lambda a,*_: a.update(exportOK=False))

    def test_old_installation_claim_rejected(self):
        self.assert_rejected(lambda a,b,l,*_: l.update(scope='ORIGINAL_INSTALLATION_CAUSAL_PROOF'), 'cannot reconstruct')

    def test_rollback_missing_rejected(self):
        self.assert_rejected(lambda a,b,l,*_: l['rollback'].update(verified=False), 'rollback')

    def test_original_data_not_preserved_rejected(self):
        self.assert_rejected(lambda a,b,l,*_: l['rollback'].update(originalDataPreserved=False))

    def test_backup_not_test_restored_rejected(self):
        self.assert_rejected(lambda a,b,l,*_: l['originalBackup'].update(restoreOnDisposableCopyVerified=False))

    def test_input_changed_rejected(self):
        self.assert_rejected(lambda a,b,*_: b['config'].update(lanURL='http://192.168.200.2/x'), 'identical token/input')

    def test_non_LAN_credential_redirect_targets_rejected(self):
        for url in ['http://example.com/', 'http://127.0.0.1/', 'http://169.254.1.1/', 'http://224.0.0.1/', 'http://root:pw@192.168.1.1/', 'http://192.168.1.1/#fragment', 'file:///tmp/a', 'http://[::1]/', 'http://192.168.1.1:99999/']:
            with self.subTest(url=url): self.assertFalse(v.valid_lan_url(url))

    def test_config_empty_role_and_uuid_rejected(self):
        c = fixture()[0]['config']; c['componentUUIDs']['loader'] = []
        self.assertTrue(v.config_errors(c))
        c['componentUUIDs']['loader'] = ['invalid']; self.assertTrue(v.config_errors(c))

    def test_malformed_nested_receipt_is_rejected_without_crash(self):
        for obj in ([], None, 1, 'bad'):
            with self.subTest(obj=obj):
                args=list(fixture()); args[0]['monitors']=obj
                self.assertEqual(v.qualify_pair(*args)['status'], 'REJECTED')

    def test_malformed_top_level_is_rejected_without_crash(self):
        args=list(fixture()); args[2]=[]
        self.assertEqual(v.qualify_pair(*args)['status'], 'REJECTED')

    def test_realistic_multiple_path_callbacks_kept_not_just_first(self):
        args=list(fixture())
        args[0]['monitors']['wifi']['callbacks'].append({'monoNs': 10_000_000_000, 'status':'satisfied','reason':'notAvailable'})
        self.assertEqual(v.qualify_pair(*args)['pathPattern'], 'ONLY_B_PERSISTENT_WIFI_DENIED_CORRELATION')


if __name__ == '__main__': unittest.main(verbosity=2)

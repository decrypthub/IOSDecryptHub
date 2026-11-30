#!/usr/bin/env python3
"""Execute typed CF-entry host seam; never patches CF code or claims iOS/Dobby."""
from pathlib import Path
import argparse, base64, hashlib, json, os, shutil, subprocess, sys, tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--artifacts', type=Path, help='Fresh output directory; never overwritten')
    parser.add_argument('--baseline-observer', type=Path, help='Exact prior dh_network_stream_observer.inc for three states')
    args = parser.parse_args()
    if sys.platform != 'darwin':
        print('SKIP: real Foundation host seam requires macOS; not PASS or iOS acceptance')
        return 0
    root = Path(__file__).resolve().parents[1]
    if args.artifacts:
        out = args.artifacts.resolve()
        out.mkdir(parents=True, exist_ok=False)
    else:
        out = Path(tempfile.mkdtemp(prefix='idh-cf-entry-host-')).resolve()
    needed = set(root.glob('src/core/*.h')) | set(root.glob('src/core/*.inc'))
    for name in ('src/core/dh_capture.c', 'src/core/dh_capture_bindings.c', 'src/core/fishhook.c',
                 'src/hooks/behavior/hook_network.m', 'src/hooks/behavior/hook_network.h',
                 'src/hooks/behavior/dh_network_stream_observer.inc', 'src/hooks/behavior/dh_network_stream_state.h',
                 'tests/network_capture_runtime_test.m', 'tests/network_cf_entry_adapter_test.m',
                 'tests/network_no_inline_fixture.inc'):
        needed.add(root / name)
    for source in needed:
        dest = out / 'modified' / source.relative_to(root)
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, dest)
    observer = Path('src/hooks/behavior/dh_network_stream_observer.inc')
    states = [('modified', 0)]
    original = args.baseline_observer.read_bytes() if args.baseline_observer else None
    rows = []
    def run(label, command, cwd, expected=0):
        p = subprocess.run(list(map(str, command)), cwd=cwd, capture_output=True, timeout=120)
        (out / (label + '.stdout.txt')).write_bytes(p.stdout)
        (out / (label + '.stderr.txt')).write_bytes(p.stderr)
        row = dict(label=label, command=list(map(str, command)), cwd=str(cwd), input=None,
                   stdout=p.stdout.decode('utf8', 'replace'), stderr=p.stderr.decode('utf8', 'replace'),
                   exitStatus=p.returncode, expectedStatus=expected)
        rows.append(row)
        (out / 'COMMANDS.json').write_text(json.dumps(rows, indent=2) + '\n', 'utf8')
        print(label, 'exit=' + str(p.returncode), row['stdout'], row['stderr'], flush=True)
        if p.returncode != expected:
            raise RuntimeError(label + ': unexpected exit status')
        return row
    if original is not None:
        shutil.copytree(out / 'modified', out / 'baseline')
        shutil.copytree(out / 'modified', out / 'rollback')
        (out / 'baseline' / observer).write_bytes(original)
        (out / 'ORIGINAL.inc').write_bytes(original)
        original_hash = hashlib.sha256(original).hexdigest()
        restore = "#!/bin/sh\nset -eu\n[ \"$#\" -eq 1 ] || exit 64\npython3 - \"$1\" <<'RESTORE'\n"
        restore += 'import base64,hashlib,os,sys\nfrom pathlib import Path\n'
        restore += 'p=Path(sys.argv[1]);b=base64.b64decode(' + repr(base64.b64encode(original).decode()) + ')\n'
        restore += 'assert p.is_file() and hashlib.sha256(b).hexdigest()==' + repr(original_hash) + '\n'
        restore += "t=p.with_name(p.name+'.restore.tmp');t.write_bytes(b);os.replace(t,p)\n"
        restore += 'assert hashlib.sha256(p.read_bytes()).hexdigest()==' + repr(original_hash) + '\n'
        restore += "print('RESTORED_SHA256 '+hashlib.sha256(p.read_bytes()).hexdigest())\nRESTORE\n"
        script = out / 'stream_restore_probe.sh'
        script.write_text(restore, 'utf8')
        script.chmod(0o755)
        run('restore', [script, out / 'rollback' / observer], out)
        assert (out / 'rollback' / observer).read_bytes() == original
        states = [('baseline', 1), ('modified', 0), ('rollback', 1)]
    flags = ['xcrun', '--sdk', 'macosx', 'clang', '-DDH_NETWORK_REAL_REBIND=1', '-std=gnu11',
             '-fobjc-arc', '-fblocks', '-Wno-incomplete-implementation', '-Wno-deprecated-declarations',
             '-Isrc/core', '-Isrc/hooks/behavior', '-framework', 'Foundation', '-framework', 'Security',
             'src/core/dh_capture.c', 'src/core/dh_capture_bindings.c', 'src/core/fishhook.c']
    for state, expected in states:
        cwd = out / state
        (cwd / 'build').mkdir()
        run(state + '-compile', flags + ['tests/network_cf_entry_adapter_test.m', '-o', 'build/entry'], cwd)
        run(state, ['build/entry'], cwd, expected)
    run('failure-seam', ['build/entry', 'failure'], out / 'modified')
    run('wrappers-compile', flags + ['tests/network_capture_runtime_test.m', '-o', 'build/wrappers'], out / 'modified')
    run('wrappers', ['build/wrappers'], out / 'modified')
    hashes = {state: hashlib.sha256((out / state / observer).read_bytes()).hexdigest() for state, _ in states}
    summary = dict(kind='HOST_TYPED_ENTRY_SEAM_NOT_DOBBY_OR_IOS', ok=True, hashes=hashes,
                   states={state: expected for state, expected in states},
                   sameTestSHA256=hashlib.sha256((root / 'tests/network_cf_entry_adapter_test.m').read_bytes()).hexdigest(),
                   baselineProvided=original is not None, artifacts=str(out))
    (out / 'RESULT.json').write_text(json.dumps(summary, indent=2) + '\n', 'utf8')
    print(json.dumps(summary, sort_keys=True))
    return 0

if __name__ == '__main__':
    raise SystemExit(main())

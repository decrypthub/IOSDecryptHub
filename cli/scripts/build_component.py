import argparse
import hashlib
import json
import os
import pathlib
import re
import subprocess
import zipfile

root = pathlib.Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser(description='Build an independently installable DecryptHub MCP gateway component.')
parser.add_argument('--output', default=str(root / 'dist'))
args = parser.parse_args()
plugin = 'idh' if (root / 'src' / 'idh').is_dir() else 'adh'
metadata = (root / 'pyproject.toml').read_text(encoding='utf-8')
version = re.search(r'^version\s*=\s*"([^"]+)"', metadata, re.M).group(1)
if not re.fullmatch(r'\d+\.\d+\.\d+(?:-[\w.-]+)?', version):
    raise SystemExit('Unsupported component version')
repository = 'decrypthub/IOSDecryptHub' if plugin == 'idh' else 'decrypthub/AndroidDecryptHub'
commit = None
git_dirty = None
# An exported source directory must never borrow a surrounding/unrelated .git.
# Allow either a standalone repo root or the canonical in-repo `<repo>/cli` checkout.
# Git metadata is optional; the exact packaged file manifest is always authoritative.
git_root_candidates = []
if (root / '.git').exists():
    git_root_candidates.append(root.resolve())
elif root.name == 'cli' and (root.parent / '.git').exists() and (root.parent / 'contracts' / 'idh-device-v1.json').is_file():
    git_root_candidates.append(root.parent.resolve())
if git_root_candidates:
    try:
        top = subprocess.check_output(['git', 'rev-parse', '--show-toplevel'], cwd=root, text=True,
                                      stderr=subprocess.DEVNULL).strip()
        if pathlib.Path(top).resolve() not in git_root_candidates:
            raise ValueError('Git root does not match component source')
        observed = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=root, text=True,
                                           stderr=subprocess.DEVNULL).strip()
        if not re.fullmatch(r'[0-9a-f]{40,64}', observed):
            raise ValueError('Invalid Git commit')
        commit = observed
        git_dirty = bool(subprocess.check_output(['git', 'status', '--porcelain'], cwd=root, text=True,
                                                 stderr=subprocess.DEVNULL).strip())
    except (OSError, ValueError, subprocess.CalledProcessError):
        commit = None
        git_dirty = None
launcher = ('import pathlib, runpy, sys\n'
            'sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent / "src"))\n'
            + ('if "--no-auto-update" not in sys.argv: sys.argv.insert(1, "--no-auto-update")\n' if plugin == 'idh' else '') +
            f'runpy.run_module("{plugin}", run_name="__main__")\n').encode()
files = []
contents = {'launch.py': launcher}
for name in ['src', 'LICENSE', 'README.md', 'pyproject.toml']:
    source = root / name
    candidates = sorted(source.rglob('*')) if source.is_dir() else [source]
    for item in candidates:
        if item.is_symlink():
            raise SystemExit(f'Refusing linked source: {item}')
        if not item.is_file() or '__pycache__' in item.parts or item.suffix in ['.pyc', '.pyo']:
            continue
        contents[item.relative_to(root).as_posix()] = item.read_bytes()
for name, data in sorted(contents.items()):
    files.append({'path': name, 'size': len(data), 'sha256': hashlib.sha256(data).hexdigest()})
content_digest = hashlib.sha256(json.dumps(files, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
manifest = {'manifestVersion': 1, 'id': plugin, 'version': version, 'apiVersion': 1,
            'runtime': 'python', 'python': '>=3.10', 'entrypoint': 'launch.py',
            'platform': 'any', 'arch': 'any', 'source': {
                'repository': repository if commit else None, 'declaredRepository': repository,
                'commit': commit, 'gitDirty': git_dirty,
                'provenance': 'git-and-content-manifest' if commit else 'content-manifest',
                'contentSha256': content_digest}, 'files': files}
output = pathlib.Path(args.output).resolve()
output.mkdir(parents=True, exist_ok=True)
archive = output / f'{plugin}-{version}-any.zip'
with zipfile.ZipFile(archive, 'w', compression=zipfile.ZIP_DEFLATED, compresslevel=9) as bundle:
    bundle.writestr('component.json', json.dumps(manifest, indent=2) + '\n')
    for name, data in sorted(contents.items()):
        info = zipfile.ZipInfo(name, (2026, 1, 1, 0, 0, 0))
        info.external_attr = 0o100644 << 16
        bundle.writestr(info, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
digest = hashlib.sha256(archive.read_bytes()).hexdigest()
(archive.with_suffix('.zip.sha256')).write_text(f'{digest}  {archive.name}\n', encoding='utf-8')
print(json.dumps({'id': plugin, 'version': version, 'path': str(archive), 'sha256': digest, 'commit': commit,
                  'contentSha256': content_digest, 'provenance': manifest['source']['provenance']}))

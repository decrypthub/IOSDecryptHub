import hashlib,json,pathlib,subprocess,sys,tempfile,unittest,zipfile,shutil
class ComponentBuildTest(unittest.TestCase):
 def test_package_and_standard_library_launcher(self):
  root=pathlib.Path(__file__).resolve().parents[1]
  with tempfile.TemporaryDirectory(prefix='decrypthub-component-test-') as directory:
   subprocess.run([sys.executable,str(root/'scripts/build_component.py'),'--output',directory],check=True,capture_output=True)
   archive=next(pathlib.Path(directory).glob('*.zip'))
   with zipfile.ZipFile(archive) as bundle:
    manifest=json.loads(bundle.read('component.json'))
    self.assertEqual(manifest['runtime'],'python');self.assertEqual(manifest['platform'],'any')
    self.assertEqual(manifest['source']['repository'],'decrypthub/IOSDecryptHub')
    self.assertRegex(manifest['source']['commit'] or '',r'^[0-9a-f]{40}$')
    self.assertEqual(set(bundle.namelist()),{'component.json'}|{f['path'] for f in manifest['files']})
    self.assertEqual(manifest['source']['contentSha256'],hashlib.sha256(json.dumps(manifest['files'],sort_keys=True,separators=(',', ':')).encode()).hexdigest())
    for file in manifest['files']:
     data=bundle.read(file['path']);self.assertEqual(len(data),file['size']);self.assertEqual(hashlib.sha256(data).hexdigest(),file['sha256'])
    bundle.extractall(pathlib.Path(directory)/'installed')
   result=subprocess.run([sys.executable,str(pathlib.Path(directory)/'installed/launch.py'),'--version'],check=True,capture_output=True,text=True)
   self.assertIn(manifest['version'],result.stdout)
 def test_exported_source_never_borrows_parent_git_and_manifest_changes_with_bytes(self):
  root=pathlib.Path(__file__).resolve().parents[1]
  with tempfile.TemporaryDirectory(prefix='idh-external-source-') as directory:
   parent=pathlib.Path(directory)
   subprocess.run(['git','init',str(parent)],check=True,capture_output=True)
   source=parent/'export';source.mkdir();(source/'scripts').mkdir()
   for name in ['src','LICENSE','README.md','pyproject.toml']:
    item=root/name
    if item.is_dir():shutil.copytree(item,source/name,ignore=shutil.ignore_patterns('__pycache__','*.pyc'))
    else:shutil.copyfile(item,source/name)
   shutil.copyfile(root/'scripts/build_component.py',source/'scripts/build_component.py')
   def build():
    result=subprocess.run([sys.executable,str(source/'scripts/build_component.py'),'--output',str(parent/'out')],check=True,capture_output=True,text=True)
    with zipfile.ZipFile(json.loads(result.stdout)['path']) as bundle:return json.loads(bundle.read('component.json'))
   first=build();self.assertIsNone(first['source']['commit']);self.assertIsNone(first['source']['repository'])
   self.assertEqual(first['source']['provenance'],'content-manifest')
   with (source/'README.md').open('ab') as f:f.write(b'\nexact-byte-change\n')
   second=build();self.assertNotEqual(first['source']['contentSha256'],second['source']['contentSha256'])
if __name__=='__main__':unittest.main()

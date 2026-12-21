"""Offline installer regressions. Standard library only; no Docker daemon needed."""
import hashlib
import importlib.util
import json
import os
import zipfile
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

ROOT = Path(__file__).resolve().parents[2]
FAKE_DOCKER = r'''
import json,os,sys
from pathlib import Path
args=sys.argv[1:]
state=Path(os.environ['TEST_DOCKER_STATE'])
with Path(os.environ['TEST_DOCKER_LOG']).open('a') as f:f.write(json.dumps(args)+'\n')
if args[0]=='info':
 if '--format' in args:print('["name=apparmor"]' if 'SecurityOptions' in args[-1] else 'linux/x86_64')
elif args[0]=='version':print('1.56')
elif args[:2]==['image','inspect']:
 if not state.exists():sys.exit(1)
 print('sha256:'+'1'*64)
elif args[:2]==['image','load']:state.touch()
elif args[:2]==['network','create']:pass
elif args[:2]==['network','rm']:pass
elif args[:2]==['container','stop']:pass
elif args[:2]==['image','tag']:pass
elif args[0]=='run':pass
elif args[0]=='buildx':print('Buildx available for explicit/source builds')
elif args[0]=='compose':
 if 'version' in args:print('Docker Compose version v5')
 elif '--help' in args:print('--wait')
 elif 'config' in args:
  print('\n'.join(os.environ['ODYSAFE_IMAGE_'+name] for name in ['APP','INTERACTIVE','FIXTURE','GATEWAY','PROXY']))
 elif 'port' in args:print('127.0.0.1:8443')
 elif 'build' in args:state.touch()
 elif 'up' in args:pass
 else:sys.exit(92)
else:sys.exit(93)
'''


class OfflineInstaller(unittest.TestCase):
    def setUp(self):
        self.temporary=TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root=Path(self.temporary.name)
        self.release=self.root/'release'
        (self.release/'application/docker/fixture').mkdir(parents=True)
        shutil.copyfile(ROOT/'application/docker/fixture/validate-capture.py', self.release/'application/docker/fixture/validate-capture.py')
        for name in ('start.dh','start-latest.dh','application/common.sh','application/compose.json','application/release-images.env'):
            shutil.copyfile(ROOT/name,self.release/name)
        (self.root/'bin').mkdir()
        docker=self.root/'bin/docker'
        docker.write_text('#!'+sys.executable+'\n'+FAKE_DOCKER)
        docker.chmod(0o755)
        self.env=dict(os.environ,PATH=str(self.root/'bin')+':'+os.environ['PATH'],
                      ODYSAFE_INSTALL_CONFIG=str(self.root/'settings/installation.env'),
                      TEST_DOCKER_STATE=str(self.root/'installed'),TEST_DOCKER_LOG=str(self.root/'docker.log'))

    def run_installer(self,*args):
        return subprocess.run(['sh',str(self.release/'start.dh'),*args],env=self.env,cwd=self.root,
                              text=True,capture_output=True)

    def commands(self):
        return [json.loads(line) for line in (self.root/'docker.log').read_text().splitlines()]

    def bundle(self, valid=True):
        data=b'Fake Docker image archive for installer tests'
        (self.release/'images.tar').write_bytes(data)
        digest=hashlib.sha256(data).hexdigest() if valid else '0'*64
        (self.release/'images.tar.sha256').write_text(digest+'  images.tar\n')
        (self.release/'images.ids').write_text(''.join('sha256:'+'1'*64+'  odysafe-source-'+name+':1.0.0\n' for name in ('app','interactive','fixture','gateway','proxy')))

    def test_fresh_offline_install_imports_verified_bundle_without_build_or_pull(self):
        self.bundle()
        result=self.run_installer()
        self.assertEqual(result.returncode,0,result.stdout+result.stderr)
        calls=self.commands()
        self.assertEqual(sum(call[:2]==['image','load'] for call in calls),1)
        self.assertTrue(any(('up' in call and '--help' not in call) for call in calls))
        self.assertFalse(any('pull' in call or 'build' in call or 'buildx' in call for call in calls))
        self.assertIn('--no-build',next(call for call in calls if ('up' in call and '--help' not in call)))
        self.assertEqual((self.root/'settings/installation.env').stat().st_mode & 0o777,0o600)

    def test_restart_reuses_installed_images_without_reimport(self):
        (self.root/'installed').touch()
        self.bundle()
        result=self.run_installer()
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertFalse(any(call[:2]==['image','load'] for call in self.commands()))

    def test_checksum_mismatch_never_loads_or_starts(self):
        self.bundle(valid=False)
        result=self.run_installer()
        self.assertNotEqual(result.returncode,0)
        self.assertFalse(any(call[:2]==['image','load'] or ('up' in call and '--help' not in call) for call in self.commands()))

    def test_missing_bundle_never_downloads_or_builds_in_offline_mode(self):
        result=self.run_installer('--offline')
        self.assertNotEqual(result.returncode,0)
        self.assertIn('complete ODYSAFE offline ZIP',result.stderr)
        self.assertFalse(any('pull' in call or 'build' in call or 'buildx' in call for call in self.commands()))

    def test_prepare_only_does_not_start_services(self):
        self.bundle()
        result=self.run_installer('--prepare-only')
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertFalse(any(('up' in call and '--help' not in call) for call in self.commands()))

    def test_image_id_mismatch_is_rejected(self):
        (self.root/'installed').touch()
        (self.release/'images.ids').write_text('sha256:'+'2'*64+'  odysafe-source-app:1.0.0\n')
        result=self.run_installer()
        self.assertNotEqual(result.returncode,0)
        self.assertFalse(any(('up' in call and '--help' not in call) for call in self.commands()))

    def test_import_and_build_cannot_be_combined(self):
        result=self.run_installer('--load-images','images.tar','--build')
        self.assertEqual(result.returncode,2)
        self.assertFalse((self.root/'docker.log').exists())

    def mock_release_download(self, *, valid_checksum=True, available=True):
        filenames = ('images.tar', 'images.tar.sha256', 'images.ids')
        self.bundle()
        asset = 'odysafe-url-1.0.0-linux-amd64.zip'
        with zipfile.ZipFile(self.root / asset, 'w') as archive:
            for name in filenames:
                file = self.release / name
                archive.write(file, f'odysafe-url/{name}')
                file.unlink()
        checksum = hashlib.sha256((self.root / asset).read_bytes()).hexdigest() if valid_checksum else '0' * 64
        (self.root / f'{asset}.sha256').write_text(f'{checksum}  {asset}\n')
        curl = self.root / 'bin' / 'curl'
        curl.write_text('#!' + sys.executable + '\n' + r"""
import os, shutil, sys
from pathlib import Path
args = sys.argv[1:]
index = args.index('--output')
url = args[index - 1]
with Path(os.environ['TEST_CURL_LOG']).open('a') as log:
    log.write(url + '\n')
if os.environ['TEST_RELEASE_AVAILABLE'] != 'true':
    sys.exit(22)
shutil.copyfile(Path(os.environ['TEST_RELEASE_ASSETS']) / url.rsplit('/', 1)[-1],
                args[index + 1])
""")
        curl.chmod(0o755)
        self.env.update(TEST_RELEASE_ASSETS=str(self.root), TEST_CURL_LOG=str(self.root / 'curl.log'),
                        TEST_RELEASE_AVAILABLE=str(available).lower())
        return asset

    def test_normal_start_downloads_the_fixed_release_and_never_builds(self):
        asset = self.mock_release_download()
        result = self.run_installer()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        base = 'https://github.com/Odysafe/ODYSAFE-url/releases/download/v1.0.0'
        self.assertEqual((self.root / 'curl.log').read_text().splitlines(),
                         [f'{base}/{asset}', f'{base}/{asset}.sha256'])
        calls = self.commands()
        self.assertEqual(sum(call[:2] == ['image', 'load'] for call in calls), 1)
        self.assertFalse(any('build' in call or 'buildx' in call or 'pull' in call for call in calls))
        self.assertEqual(list(self.release.glob('.odysafe-download.*')), [])

    def test_bad_release_checksum_never_loads_or_starts(self):
        self.mock_release_download(valid_checksum=False)
        result = self.run_installer()
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(any(call[:2] == ['image', 'load'] or ('up' in call and '--help' not in call)
                             for call in self.commands()))

    def test_offline_start_without_images_never_downloads(self):
        self.mock_release_download()
        result = self.run_installer('--offline')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('complete ODYSAFE offline ZIP', result.stderr)
        self.assertFalse((self.root / 'curl.log').exists())

    def test_unavailable_release_never_builds_or_starts(self):
        self.mock_release_download(available=False)
        result = self.run_installer()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('validated release could not be downloaded', result.stderr)
        self.assertFalse(any('build' in call or 'buildx' in call or ('up' in call and '--help' not in call)
                             for call in self.commands()))

    def test_normal_start_uses_installed_images_without_network_commands(self):
        (self.root/'installed').touch()
        self.env['ODYSAFE_IMAGE_APP'] = 'odysafe-source-app:latest'
        result = self.run_installer()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        calls = self.commands()
        up = next(call for call in calls if 'up' in call and '--help' not in call)
        self.assertIn('--no-build', up)
        self.assertIn(['image', 'inspect', '--format', '{{.Id}}', 'odysafe-source-app:1.0.0'], calls)
        self.assertEqual(up[up.index('--pull') + 1], 'never')
        self.assertFalse(any('build' in call or 'buildx' in call or 'pull' in call for call in calls))

    def test_latest_rebuilds_even_when_images_exist(self):
        (self.root/'installed').touch()
        result = subprocess.run(['sh', str(self.release/'start-latest.dh'), '--build-only'],
                                env=self.env, cwd=self.root, text=True, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        build = next(call for call in self.commands() if 'build' in call)
        self.assertIn('--pull', build)
        self.assertIn('--no-cache', build)
        self.assertIn('ODYSAFE_LATEST=1', build)
        self.assertFalse(any('up' in call and '--help' not in call for call in self.commands()))

    def test_offline_bundle_with_missing_archive_does_not_fall_back_to_build(self):
        self.bundle()
        (self.release/'images.tar').unlink()
        result=self.run_installer()
        self.assertNotEqual(result.returncode,0)
        self.assertFalse(any('build' in call or 'buildx' in call for call in self.commands()))

    def test_successful_import_can_remove_only_the_extracted_image_archive(self):
        self.bundle()
        result=self.run_installer('--offline','--prepare-only','--remove-image-archive')
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertFalse((self.release/'images.tar').exists())
        self.assertFalse((self.release/'images.tar.sha256').exists())
        self.assertTrue((self.release/'images.ids').exists())
        self.assertTrue((self.root/'installed').exists())

    def test_corrupt_image_archive_is_preserved_for_inspection(self):
        self.bundle(valid=False)
        result=self.run_installer('--offline','--remove-image-archive')
        self.assertNotEqual(result.returncode,0)
        self.assertTrue((self.release/'images.tar').exists())

    def test_installed_bundle_can_remove_duplicate_archive_without_reimport(self):
        self.bundle()
        (self.root/'installed').touch()
        result=self.run_installer('--offline','--prepare-only','--remove-image-archive')
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertFalse((self.release/'images.tar').exists())
        self.assertFalse(any(call[:2]==['image','load'] for call in self.commands()))


class BundleSourcePolicy(unittest.TestCase):
    def test_bundle_source_inventory_excludes_development_state(self):
        spec=importlib.util.spec_from_file_location('package_offline',ROOT/'tools/package-offline.py')
        module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
        files=module.source_files()
        self.assertIn(ROOT/'start.dh', files)
        self.assertIn(ROOT/'start-latest.dh', files)
        for path in files:
            relative=path.relative_to(ROOT)
            self.assertFalse(set(relative.parts)&module.BLOCKED)
        self.assertEqual(len(module.image_references()),5)

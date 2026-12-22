import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
import zipfile

from package_desktop_lab import build_package


class PackageTest(unittest.TestCase):
    def test_allowlisted_bundle_excludes_private_inputs(self):
        with TemporaryDirectory() as folder:
            root=Path(folder)
            binary=root/"worker"
            binary.write_bytes(b"\x7fELF\x02\x01" + bytes(12) + b"\x3e\x00" + bytes(80))
            sha=hashlib.sha256(binary.read_bytes()).hexdigest()
            target=root/"linux.zip"
            build_package("linux-amd64",binary,sha,target)
            with zipfile.ZipFile(target) as archive:
                self.assertEqual(set(archive.namelist()),
                    {"client", "split_pair_shell.py", "desktop_client.py", "pairing_https.py",
                     "nbsr-client", "README.txt", "manifest.json"})
                self.assertEqual(archive.read("client"),binary.read_bytes())
                manifest=json.loads(archive.read("manifest.json"))
                self.assertEqual(manifest["files"]["client"],sha)
                self.assertFalse(manifest["pilot_authorized"])
                self.assertEqual((archive.getinfo("nbsr-client").external_attr >> 16) & 0o777,0o700)

    def test_admin_bundle_uses_existing_shell_and_no_private_config(self):
        with TemporaryDirectory() as folder:
            root=Path(folder)
            binary=root/"worker"
            binary.write_bytes(b"\x7fELF\x02\x01" + bytes(12) + b"\x3e\x00" + bytes(80))
            sha=hashlib.sha256(binary.read_bytes()).hexdigest()
            target=root/"admin.zip"
            build_package("linux-amd64",binary,sha,target,role="admin")
            with zipfile.ZipFile(target) as archive:
                self.assertEqual(set(archive.namelist()),
                    {"worker","nbsr/operator_cli.py","scripts/lab/split_pair_shell.py",
                     "scripts/lab/pairing_https.py","scripts/lab/operator_access.py","nbsrctl","README.txt","manifest.json"})
                self.assertIn(b'operator_cli.py" shell --lab-profile', archive.read("nbsrctl"))
                manifest=json.loads(archive.read("manifest.json"))
                self.assertEqual(manifest["mode"],"isolated-admin-lab")
                self.assertFalse(manifest["pilot_authorized"])

    def test_existing_package_is_never_replaced(self):
        with TemporaryDirectory() as folder:
            root=Path(folder)
            binary=root/"worker"
            binary.write_bytes(b"\x7fELF\x02\x01" + bytes(12) + b"\x3e\x00" + bytes(80))
            target=root/"existing.zip"
            target.write_bytes(b"existing")
            sha=hashlib.sha256(binary.read_bytes()).hexdigest()
            with self.assertRaises(FileExistsError):
                build_package("linux-amd64",binary,sha,target)
            self.assertEqual(target.read_bytes(),b"existing")

    def test_bad_hash_or_platform_never_creates_package(self):
        with TemporaryDirectory() as folder:
            root=Path(folder)
            binary=root/"worker"
            binary.write_bytes(b"\x7fELF\x02\x01" + bytes(12) + b"\x3e\x00" + bytes(80))
            sha=hashlib.sha256(binary.read_bytes()).hexdigest()
            for platform,digest in (("linux-amd64","0"*64),("windows-amd64",sha)):
                target=root/"bad.zip"
                with self.assertRaises(ValueError):
                    build_package(platform,binary,digest,target)
                self.assertFalse(target.exists())


if __name__=="__main__":
    unittest.main()

class MultiPackageTest(unittest.TestCase):
    def test_multi_packages_have_explicit_role_scope_and_no_credentials(self):
        with TemporaryDirectory() as folder:
            root=Path(folder)
            binary=root/'worker'
            binary.write_bytes(b'\x7fELF\x02\x01'+bytes(12)+b'\x3e\x00'+bytes(80))
            sha=hashlib.sha256(binary.read_bytes()).hexdigest()
            for role in ('admin','client'):
                target=root/(role+'.zip')
                build_package('linux-amd64',binary,sha,target,role=role,multi_client=True)
                with zipfile.ZipFile(target) as z:
                    manifest=json.loads(z.read('manifest.json'))
                    self.assertEqual(manifest['mode'],f'isolated-multi-{role}-lab')
                    self.assertFalse(manifest['pilot_authorized'])
                    self.assertIn('multi-client-lab',z.read('README.txt').decode())
                    files=set(z.namelist())
                    self.assertFalse(files & {'admin.json','client.json','lab-tls.key','lab-tls.pem','operator-rbac.json'})
                    if role=='admin':
                        self.assertIn('scripts/lab/multi_pair_shell.py',files)
                    else:
                        self.assertIn('multi_pair_shell.py',files)
                        self.assertNotIn('operator_access.py',files)

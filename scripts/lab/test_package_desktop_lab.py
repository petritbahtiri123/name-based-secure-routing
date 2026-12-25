import os
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import unittest
import zipfile

import package_desktop_lab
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
                     "nbsr-client", "README.txt", "LICENSE", "manifest.json"})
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
                     "scripts/lab/pairing_https.py","scripts/lab/operator_access.py","nbsrctl","README.txt","LICENSE","manifest.json"})
                self.assertIn(b'operator_cli.py" shell --lab-profile', archive.read("nbsrctl"))
                manifest=json.loads(archive.read("manifest.json"))
                self.assertEqual(manifest["mode"],"isolated-admin-lab")
                self.assertFalse(manifest["pilot_authorized"])

    def test_each_supported_variant_contains_exact_project_license_and_digest(self):
        expected = (Path(__file__).resolve().parents[2] / "LICENSE").read_bytes()
        self.assertTrue(expected)
        linux = b"\x7fELF\x02\x01" + bytes(12) + b"\x3e\x00" + bytes(80)
        windows = b"MZ" + bytes(58) + (64).to_bytes(4, "little") + b"PE\x00\x00\x64\x86"
        variants = [("linux-amd64", "client", linux), ("linux-amd64", "admin", linux),
                    ("windows-amd64", "client", windows)]
        with TemporaryDirectory() as folder:
            root = Path(folder)
            binary = root / "worker"
            for platform, role, data in variants:
                binary.write_bytes(data)
                sha = hashlib.sha256(data).hexdigest()
                for multi_client in (False, True):
                    with self.subTest(platform=platform, role=role, multi_client=multi_client):
                        target = root / f"{platform}-{role}-{multi_client}.zip"
                        build_package(platform, binary, sha, target, role=role, multi_client=multi_client)
                        with zipfile.ZipFile(target) as archive:
                            self.assertIn("LICENSE", archive.namelist())
                            self.assertEqual(archive.read("LICENSE"), expected)
                            manifest = json.loads(archive.read("manifest.json"))
                            self.assertEqual(manifest["files"]["LICENSE"], hashlib.sha256(expected).hexdigest())
                            self.assertEqual((archive.getinfo("LICENSE").external_attr >> 16) & 0o777, 0o600)

    def test_missing_project_license_never_publishes_package(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / "scripts" / "lab"
            source.mkdir(parents=True)
            for name in package_desktop_lab.SOURCES:
                (source / name).write_bytes(b"synthetic source")
            binary = root / "worker"
            binary.write_bytes(b"\x7fELF\x02\x01" + bytes(12) + b"\x3e\x00" + bytes(80))
            sha = hashlib.sha256(binary.read_bytes()).hexdigest()
            target = root / "missing-license.zip"
            with patch.object(package_desktop_lab, "SOURCE", source):
                with self.assertRaises(FileNotFoundError):
                    build_package("linux-amd64", binary, sha, target)
            self.assertFalse(target.exists())
            (root / "LICENSE").write_bytes(b" \n")
            with patch.object(package_desktop_lab, "SOURCE", source):
                with self.assertRaisesRegex(ValueError, "empty project license"):
                    build_package("linux-amd64", binary, sha, target)
            self.assertFalse(target.exists())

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

class CommissionedSourcePackageTest(unittest.TestCase):
    def test_distinct_source_bundle_and_external_pins(self):
        from package_desktop_lab import (COMMISSIONED_WORKER, COMMISSIONED_PROFILE,
                                         verify_commissioned_source_package)
        with TemporaryDirectory() as folder:
            root=Path(folder)
            binary=root/'source-worker'
            binary.write_bytes(b'\x7fELF\x02\x01'+bytes(12)+b'\x3e\x00'+bytes(80))
            digest=hashlib.sha256(binary.read_bytes()).hexdigest()
            commit='1'*40
            snapshot='2'*64
            target=root/'source.zip'
            build_package('linux-amd64',binary,digest,target,role='commissioned-source',
                          base_commit=commit,source_snapshot_sha256=snapshot)
            archive_digest=hashlib.sha256(target.read_bytes()).hexdigest()
            self.assertEqual(verify_commissioned_source_package(target,archive_digest,digest,commit,snapshot),binary.read_bytes())
            with zipfile.ZipFile(target) as z:
                self.assertEqual(set(z.namelist()),{COMMISSIONED_WORKER,'README.txt','LICENSE','manifest.json'})
                manifest=json.loads(z.read('manifest.json'))
                self.assertEqual(manifest['profile'],COMMISSIONED_PROFILE)
                self.assertEqual(z.read('LICENSE'),(Path(__file__).resolve().parents[2]/'LICENSE').read_bytes())
                self.assertEqual(manifest['files']['LICENSE'],hashlib.sha256(z.read('LICENSE')).hexdigest())
                self.assertEqual(manifest['role'],'commissioned-source')
                self.assertFalse(manifest['pilot_authorized'])
                self.assertTrue(manifest['candidate_dirty'])
                self.assertFalse(manifest['live_enrollment'])
                self.assertFalse(manifest['restart_supported'])
                files={item.filename:(item,z.read(item)) for item in z.infolist()}
            for args in [('0'*64,digest,commit,snapshot),(archive_digest,'0'*64,commit,snapshot),
                         (archive_digest,digest,'3'*40,snapshot),(archive_digest,digest,commit,'3'*64)]:
                with self.assertRaises(ValueError):
                    verify_commissioned_source_package(target,*args)
            # Even if the archive digest is freshly pinned, an altered role/profile
            # or unlisted credential must not satisfy the expected manifest.
            for kind in ('legacy-profile','duplicate','private-file','symlink','missing-license','altered-license','blank-license'):
                bad=root/(kind+'.zip')
                with zipfile.ZipFile(bad,'x') as z:
                    for name,(info,raw) in files.items():
                        if kind=='missing-license' and name=='LICENSE':
                            continue
                        if name=='LICENSE' and kind in ('altered-license','blank-license'):
                            raw=b'altered' if kind=='altered-license' else b' '
                        if kind=='legacy-profile' and name=='manifest.json':
                            altered=json.loads(raw)
                            altered['profile']='legacy'
                            raw=(json.dumps(altered,indent=2,sort_keys=True)+'\n').encode()
                        if kind=='symlink' and name==COMMISSIONED_WORKER:
                            info.external_attr=0o120700<<16
                        z.writestr(info,raw)
                    if kind=='private-file':
                        z.writestr('keys/route.key',b'private')
                    if kind=='duplicate':
                        import warnings
                        with warnings.catch_warnings():
                            warnings.simplefilter('ignore',UserWarning)
                            z.writestr('manifest.json',b'{}')
                with self.assertRaises(ValueError):
                    verify_commissioned_source_package(bad,hashlib.sha256(bad.read_bytes()).hexdigest(),digest,commit,snapshot)
            legacy=root/'legacy.zip'
            build_package('linux-amd64',binary,digest,legacy,role='admin',multi_client=True)
            with self.assertRaises(ValueError):
                verify_commissioned_source_package(legacy,hashlib.sha256(legacy.read_bytes()).hexdigest(),digest,commit,snapshot)

    def test_source_requires_exact_mode_and_provenance(self):
        with TemporaryDirectory() as folder:
            root=Path(folder)
            binary=root/'source-worker'
            binary.write_bytes(b'\x7fELF\x02\x01'+bytes(12)+b'\x3e\x00'+bytes(80))
            sha=hashlib.sha256(binary.read_bytes()).hexdigest()
            for extra in ({},{'base_commit':'1'*40,'source_snapshot_sha256':'2'*64,'multi_client':True},
                          {'base_commit':'invalid','source_snapshot_sha256':'2'*64}):
                path=root/'bad.zip'
                with self.assertRaises(ValueError):
                    build_package('linux-amd64',binary,sha,path,role='commissioned-source',**extra)
                self.assertFalse(path.exists())


class CommissionedGatewayPackageTest(unittest.TestCase):
    def test_gateway_role_and_pins_are_not_interchangeable(self):
        from package_desktop_lab import (COMMISSIONED_GATEWAY_WORKER, COMMISSIONED_PROFILE,
                                         verify_commissioned_gateway_package,
                                         verify_commissioned_source_package)
        with TemporaryDirectory() as folder:
            root=Path(folder)
            binary=root/'gateway-worker'
            binary.write_bytes(b'\x7fELF\x02\x01'+bytes(12)+b'\x3e\x00'+bytes(80))
            digest=hashlib.sha256(binary.read_bytes()).hexdigest()
            commit='1'*40
            snapshot='2'*64
            target=root/'gateway.zip'
            build_package('linux-amd64',binary,digest,target,role='commissioned-gateway',
                          base_commit=commit,source_snapshot_sha256=snapshot)
            archive_digest=hashlib.sha256(target.read_bytes()).hexdigest()
            self.assertEqual(verify_commissioned_gateway_package(target,archive_digest,digest,commit,snapshot),binary.read_bytes())
            with zipfile.ZipFile(target) as z:
                manifest=json.loads(z.read('manifest.json'))
                self.assertEqual(set(z.namelist()),{COMMISSIONED_GATEWAY_WORKER,'README.txt','LICENSE','manifest.json'})
                self.assertEqual(manifest['profile'],COMMISSIONED_PROFILE)
                self.assertEqual(manifest['role'],'commissioned-gateway')
                self.assertEqual(manifest['mode'],'isolated-commissioned-gateway-lab')
                self.assertFalse(manifest['pilot_authorized'])
                self.assertFalse(manifest['live_enrollment'])
                self.assertFalse(manifest['restart_supported'])
                files={item.filename:(item,z.read(item)) for item in z.infolist()}
            with self.assertRaises(ValueError):
                verify_commissioned_source_package(target,archive_digest,digest,commit,snapshot)
            source=root/'source.zip'
            build_package('linux-amd64',binary,digest,source,role='commissioned-source',
                          base_commit=commit,source_snapshot_sha256=snapshot)
            with self.assertRaises(ValueError):
                verify_commissioned_gateway_package(source,hashlib.sha256(source.read_bytes()).hexdigest(),digest,commit,snapshot)
            for args in [('0'*64,digest,commit,snapshot),(archive_digest,'0'*64,commit,snapshot),
                         (archive_digest,digest,'3'*40,snapshot),(archive_digest,digest,commit,'3'*64)]:
                with self.assertRaises(ValueError):
                    verify_commissioned_gateway_package(target,*args)
            for kind in ('wrong-role','wrong-worker','extra-key','symlink'):
                bad=root/(kind+'.zip')
                with zipfile.ZipFile(bad,'x') as z:
                    for name,(info,raw) in files.items():
                        if kind=='wrong-role' and name=='manifest.json':
                            altered=json.loads(raw)
                            altered['role']='commissioned-source'
                            raw=(json.dumps(altered,indent=2,sort_keys=True)+'\n').encode()
                        if kind=='wrong-worker' and name==COMMISSIONED_GATEWAY_WORKER:
                            raw=raw+b'x'
                        if kind=='symlink' and name==COMMISSIONED_GATEWAY_WORKER:
                            info.external_attr=0o120700<<16
                        z.writestr(info,raw)
                    if kind=='extra-key':
                        z.writestr('keys/tls.key',b'synthetic')
                with self.assertRaises(ValueError):
                    verify_commissioned_gateway_package(bad,hashlib.sha256(bad.read_bytes()).hexdigest(),digest,commit,snapshot)

    def test_gateway_requires_exact_linux_candidate_mode(self):
        with TemporaryDirectory() as folder:
            root=Path(folder)
            binary=root/'gateway-worker'
            binary.write_bytes(b'\x7fELF\x02\x01'+bytes(12)+b'\x3e\x00'+bytes(80))
            sha=hashlib.sha256(binary.read_bytes()).hexdigest()
            for platform,extra in (
                ('linux-amd64',{}),
                ('linux-amd64',{'base_commit':'1'*40,'source_snapshot_sha256':'2'*64,'multi_client':True}),
                ('windows-amd64',{'base_commit':'1'*40,'source_snapshot_sha256':'2'*64}),
            ):
                target=root/'bad.zip'
                with self.assertRaises(ValueError):
                    build_package(platform,binary,sha,target,role='commissioned-gateway',**extra)
                self.assertFalse(target.exists())


class CommissionedPairPackageTest(unittest.TestCase):
    def test_pair_role_exact_pin(self):
        from package_desktop_lab import verify_commissioned_pair_package, verify_commissioned_source_package
        with TemporaryDirectory() as folder:
            root=Path(folder)
            binary=root/'pair-worker'
            binary.write_bytes(b'\x7fELF\x02\x01'+bytes(12)+b'\x3e\x00'+bytes(80))
            digest=hashlib.sha256(binary.read_bytes()).hexdigest()
            target=root/'pair.zip'
            build_package('linux-amd64',binary,digest,target,role='commissioned-pair',
                          base_commit='1'*40,source_snapshot_sha256='2'*64)
            pin=hashlib.sha256(target.read_bytes()).hexdigest()
            self.assertEqual(verify_commissioned_pair_package(target,pin,digest,'1'*40,'2'*64),binary.read_bytes())
            with self.assertRaises(ValueError):
                verify_commissioned_source_package(target,pin,digest,'1'*40,'2'*64)
            with self.assertRaises(ValueError):
                verify_commissioned_pair_package(target,'0'*64,digest,'1'*40,'2'*64)

    @unittest.skipUnless(os.name == 'posix', 'Linux private dirfd installation')
    def test_pair_install_verifies_all_roles_before_create(self):
        from package_desktop_lab import prepare_commissioned_pair_install
        with TemporaryDirectory() as folder:
            root=Path(folder)
            specs={}
            for role in ('source','gateway','pair'):
                b=root/role
                b.write_bytes(b'\x7fELF\x02\x01'+bytes(12)+b'\x3e\x00'+role.encode())
                sha=hashlib.sha256(b.read_bytes()).hexdigest()
                a=root/(role+'.zip')
                build_package('linux-amd64',b,sha,a,role='commissioned-'+role,
                              base_commit='1'*40,source_snapshot_sha256='2'*64)
                specs[role]=(a,hashlib.sha256(a.read_bytes()).hexdigest(),sha,'1'*40,'2'*64)
            wrong=dict(specs)
            wrong['pair']=specs['source']
            with self.assertRaises(ValueError):
                prepare_commissioned_pair_install(root,wrong)
            self.assertFalse((root/'installed-source').exists())
            paths=prepare_commissioned_pair_install(root,specs)
            for role,path in paths.items():
                self.assertEqual(path.stat().st_mode & 0o777,0o700)
                self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(),specs[role][2])
                self.assertEqual((path.parent/'LICENSE').read_bytes(),(Path(__file__).resolve().parents[2]/'LICENSE').read_bytes())
                self.assertEqual((path.parent/'LICENSE').stat().st_mode & 0o777,0o600)
            with self.assertRaises((ValueError,OSError)):
                prepare_commissioned_pair_install(root,specs)


class CommissionedLivePackageTest(unittest.TestCase):
    def test_live_package_roles_are_explicit(self):
        from package_desktop_lab import (verify_commissioned_live_source_package,
            verify_commissioned_live_pair_package, verify_commissioned_source_package,
            verify_commissioned_pair_package)
        with TemporaryDirectory() as folder:
            root=Path(folder)
            for role,verify,old in (
                ('source',verify_commissioned_live_source_package,verify_commissioned_source_package),
                ('pair',verify_commissioned_live_pair_package,verify_commissioned_pair_package),
            ):
                worker=root/(role+'-worker')
                worker.write_bytes(b'\x7fELF\x02\x01'+bytes(12)+b'\x3e\x00'+role.encode())
                sha=hashlib.sha256(worker.read_bytes()).hexdigest()
                package=root/(role+'.zip')
                build_package('linux-amd64',worker,sha,package,role='commissioned-live-'+role,
                              base_commit='1'*40,source_snapshot_sha256='2'*64)
                pin=hashlib.sha256(package.read_bytes()).hexdigest()
                self.assertEqual(verify(package,pin,sha,'1'*40,'2'*64),worker.read_bytes())
                with self.assertRaises(ValueError):
                    old(package,pin,sha,'1'*40,'2'*64)
                with zipfile.ZipFile(package) as z:
                    manifest=json.loads(z.read('manifest.json'))
                    self.assertTrue(manifest['live_enrollment'])
                    self.assertFalse(manifest['restart_supported'])
                    self.assertFalse(manifest['pilot_authorized'])

    @unittest.skipUnless(os.name == 'posix', 'Linux private dirfd installation')
    def test_live_and_static_installations_are_not_overwritten(self):
        from package_desktop_lab import prepare_commissioned_pair_install
        with TemporaryDirectory() as folder:
            root = Path(folder)
            versions = {}
            for live in (False, True):
                specs = {}
                for role in ('source', 'gateway', 'pair'):
                    version = 'live' if live else 'static'
                    worker = root / (version + '-' + role)
                    worker.write_bytes(b'\x7fELF\x02\x01' + bytes(12) + b'\x3e\x00' + worker.name.encode())
                    digest = hashlib.sha256(worker.read_bytes()).hexdigest()
                    archive = worker.with_suffix('.zip')
                    package_role = 'commissioned-' + ('live-' if live and role != 'gateway' else '') + role
                    build_package('linux-amd64', worker, digest, archive, role=package_role,
                                  base_commit='1'*40, source_snapshot_sha256='2'*64)
                    specs[role] = (archive, hashlib.sha256(archive.read_bytes()).hexdigest(),
                                   digest, '1'*40, '2'*64)
                versions[live] = specs
            for live in (False, True):
                with self.subTest(live=live):
                    installed = root / ('installed-live' if live else 'installed-static')
                    installed.mkdir(mode=0o700)
                    paths = prepare_commissioned_pair_install(installed, versions[live], live=live)
                    before = {role: (path.stat().st_ino, path.stat().st_mode, path.read_bytes())
                              for role, path in paths.items()}
                    with self.assertRaisesRegex(ValueError, 'installation already exists'):
                        prepare_commissioned_pair_install(installed, versions[not live], live=not live)
                    self.assertEqual(before, {role: (path.stat().st_ino, path.stat().st_mode, path.read_bytes())
                                              for role, path in paths.items()})


class CommissionedHeldPackageTest(unittest.TestCase):
    def make(self, root):
        specs = {}
        for role in ("source", "gateway", "pair", "independent"):
            worker = root / (role + "-worker")
            worker.write_bytes(b"\x7fELF\x02\x01" + bytes(12) + b"\x3e\x00" + role.encode())
            digest = hashlib.sha256(worker.read_bytes()).hexdigest()
            package = root / (role + ".zip")
            package_role = "commissioned-" + ("held-" if role in ("source", "pair") else "") + role
            build_package("linux-amd64", worker, digest, package, role=package_role,
                          base_commit="1"*40, source_snapshot_sha256="2"*64)
            specs[role] = (package, hashlib.sha256(package.read_bytes()).hexdigest(), digest, "1"*40, "2"*64)
        return specs

    def test_explicit_held_roles_and_provenance(self):
        from package_desktop_lab import (_verify_commissioned_package, verify_commissioned_live_source_package)
        with TemporaryDirectory() as folder:
            specs = self.make(Path(folder))
            for role in ("source", "pair", "independent"):
                package_role = "commissioned-" + ("held-" if role != "independent" else "") + role
                self.assertTrue(_verify_commissioned_package(*specs[role], package_role))
                with zipfile.ZipFile(specs[role][0]) as z:
                    m = json.loads(z.read("manifest.json"))
                    self.assertFalse(m["restart_supported"])
                    self.assertFalse(m["pilot_authorized"])
                    self.assertTrue(m["external_retention_holder"])
                    self.assertEqual(m["profile"], "retention-independent-lab-v1" if role == "independent" else "authority-retention-v3-commissioned32")
                    self.assertEqual(m["recovery_quarantine"], role == "source")
            with self.assertRaises(ValueError):
                verify_commissioned_live_source_package(*specs["source"])

    @unittest.skipUnless(os.name == "posix", "Linux create-only extraction")
    def test_held_four_role_install_requires_all_pins(self):
        from package_desktop_lab import prepare_commissioned_pair_install
        with TemporaryDirectory() as folder:
            root = Path(folder)
            specs = self.make(root)
            private = root/"private"
            private.mkdir(mode=0o700)
            for wrong in ({k:v for k,v in specs.items() if k!="independent"},
                          dict(specs, independent=specs["pair"])):
                with self.assertRaises(ValueError):
                    prepare_commissioned_pair_install(private, wrong, live=True, held=True)
                self.assertFalse(list(private.iterdir()))
            paths = prepare_commissioned_pair_install(private, specs, live=True, held=True)
            self.assertEqual(set(paths), set(specs))
            for role, path in paths.items():
                self.assertEqual(path.stat().st_mode & 0o777, 0o700)
                self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), specs[role][2])
            with self.assertRaises(ValueError):
                prepare_commissioned_pair_install(private, specs, live=True, held=True)



class HeldClientPackageTest(unittest.TestCase):
    def test_held_client_archive_explicit_no_application_claim(self):
        from package_desktop_lab import verify_held_client_package, prepare_held_client_install
        with TemporaryDirectory() as folder:
            root=Path(folder).resolve(strict=True)  # freshly owned fixture, not a caller-supplied install path
            for platform in ("linux-amd64","windows-amd64"):
                worker=root/(platform+"-worker")
                if platform=="linux-amd64":
                    worker.write_bytes(b"\x7fELF\x02\x01"+bytes(12)+b"\x3e\x00"+bytes(20))
                else:
                    pe=bytearray(80);pe[:2]=b"MZ";pe[60:64]=(64).to_bytes(4,"little");pe[64:70]=b"PE\x00\x00\x64\x86";worker.write_bytes(pe)
                sha=hashlib.sha256(worker.read_bytes()).hexdigest()
                archive=root/(platform+".zip")
                build_package(platform,worker,sha,archive,role="held-client",base_commit="1"*40,source_snapshot_sha256="2"*64)
                pin=hashlib.sha256(archive.read_bytes()).hexdigest()
                files=verify_held_client_package(archive,pin,sha,"1"*40,"2"*64,platform)
                exe="nbsr-commissioned-client-lab.exe" if platform=="windows-amd64" else "nbsr-commissioned-client-lab"
                self.assertEqual(set(files),{exe,"desktop_client.py","held_desktop_control.py","pairing_https.py","README.txt","LICENSE","manifest.json"})
                m=json.loads(files["manifest.json"])
                self.assertTrue(m["control_only"])
                self.assertFalse(m["application_verified"])
                self.assertFalse(m["pilot_authorized"])
                self.assertFalse(m["restart_supported"])
                self.assertEqual(files["LICENSE"],(Path(__file__).resolve().parents[2]/"LICENSE").read_bytes())
                if (os.name=="nt")==(platform=="windows-amd64"):
                    installed=root/(platform+"-install")
                    prepare_held_client_install(installed,(archive,pin,sha,"1"*40,"2"*64,platform))
                    self.assertEqual(hashlib.sha256((installed/exe).read_bytes()).hexdigest(),sha)
                    self.assertEqual((installed/'LICENSE').read_bytes(),files['LICENSE'])
                    with self.assertRaises((OSError,ValueError)):
                        prepare_held_client_install(installed,(archive,pin,sha,"1"*40,"2"*64,platform))

"""Offline regressions for source identity and dependency update boundaries."""
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('dependencies', Path(__file__).with_name('snap-dependencies.py'))
dep = importlib.util.module_from_spec(spec)
spec.loader.exec_module(dep)


class DependenciesTests(unittest.TestCase):
    def test_versions_reject_unicode_digits(self):
        self.assertEqual(dep.version('12.3.4'), (12, 3, 4))
        for value in ('١.2.3', '1.２.3', '1.2.३'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                dep.version(value)

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        (self.root / 'snap').mkdir()
        (self.root / 'pyproject.toml').write_text('[project]\nname = "grummage"\nversion = "2.0.0"\n')
        (self.root / 'snap/snapcraft.yaml').write_text("name: grummage\nversion: '2.0.0'\nparts:\n  grummage:\n    source: .\n")
        self.lock = {'version': '0.122.1', 'assets': {
            arch: {'name': f'grype_0.122.1_linux_{upstream}.tar.gz', 'sha256': 'a' * 64}
            for arch, upstream in dep.ARCHES.items()}}
        self.lock_path = self.root / dep.LOCK
        self.lock_path.write_text(json.dumps(self.lock))

    def release(self, lock):
        return {'tag_name': 'v' + lock['version'], 'draft': False, 'prerelease': False,
                'assets': [{'name': a['name'], 'digest': 'sha256:' + a['sha256']}
                           for a in lock['assets'].values()]}

    def manifest(self, lock):
        return ''.join(a['sha256'] + '  ' + a['name'] + '\n' for a in lock['assets'].values()).encode()

    def test_source_version_and_local_source_required(self):
        self.assertEqual(dep.check_source(self.root), '2.0.0')
        path = self.root / 'snap/snapcraft.yaml'
        original = path.read_text()
        for bad in [original.replace('2.0.0', '2.1.0'), original.replace('source: .', 'source: https://example.com/source'),
                    original + '    source-tag: v2.0.0\n', original + "version: '2.0.0'\n"]:
            with self.subTest(recipe=bad):
                path.write_text(bad)
                with self.assertRaises(ValueError):
                    dep.check_source(self.root)

    def test_release_assets_must_match_complete_checksum_manifest(self):
        release = self.release(self.lock)
        manifest = self.manifest(self.lock)
        self.assertEqual(dep.resolve(release, manifest), self.lock)
        for bad in [manifest + manifest.splitlines()[0] + b'\n', manifest.replace(b'linux_arm64', b'wrong_arch'),
                    manifest.replace(b'a' * 64, b'b' * 64)]:
            with self.subTest(manifest=bad), self.assertRaises(ValueError):
                dep.resolve(release, bad)
        for field in ['draft', 'prerelease']:
            with self.subTest(field=field), self.assertRaises(ValueError):
                dep.resolve(dict(release, **{field: True}), manifest)

    def test_update_failure_leaves_existing_lock_byte_identical(self):
        original = self.lock_path.read_bytes()
        for release, manifest in [
            (self.release(self.lock), self.manifest(self.lock).replace(b'a' * 64, b'b' * 64)),
            (dict(self.release(self.lock), tag_name='../../bad'), self.manifest(self.lock)),
        ]:
            with patch.object(dep, 'fetch', side_effect=[json.dumps(release).encode(), manifest]):
                with self.assertRaises(ValueError):
                    dep.update(self.root)
            self.assertEqual(self.lock_path.read_bytes(), original)

    def test_same_release_mutation_and_downgrade_are_rejected(self):
        original = self.lock_path.read_bytes()
        for replacement in ['0.122.1', '0.121.0']:
            new = json.loads(json.dumps(self.lock).replace('0.122.1', replacement).replace('a' * 64, 'b' * 64))
            with patch.object(dep, 'fetch', side_effect=[json.dumps(self.release(new)).encode(), self.manifest(new)]):
                with self.assertRaises(ValueError):
                    dep.update(self.root)
            self.assertEqual(self.lock_path.read_bytes(), original)

    @patch.object(dep.os, 'fchmod', None, create=True)
    def test_new_release_updates_all_architectures_and_noop_preserves_bytes(self):
        new = json.loads(json.dumps(self.lock).replace('0.122.1', '0.123.0'))
        with patch.object(dep, 'fetch', side_effect=[json.dumps(self.release(new)).encode(), self.manifest(new)]):
            dep.update(self.root)
        self.assertEqual(json.loads(self.lock_path.read_text()), new)
        original = self.lock_path.read_bytes()
        with patch.object(dep, 'fetch', side_effect=[json.dumps(self.release(new)).encode(), self.manifest(new)]):
            dep.update(self.root)
        self.assertEqual(self.lock_path.read_bytes(), original)

    def archive(self, symlink=False):
        data = io.BytesIO()
        with tarfile.open(fileobj=data, mode='w:gz') as bundle:
            info = tarfile.TarInfo('grype')
            if symlink:
                info.type, info.linkname = tarfile.SYMTYPE, '/unexpected'
                bundle.addfile(info)
            else:
                info.size = 6
                bundle.addfile(info, io.BytesIO(b'binary'))
        return data.getvalue()

    def test_failed_lock_write_removes_temporary_and_preserves_lock(self):
        original = self.lock_path.read_bytes()
        before = set(self.lock_path.parent.iterdir())
        new = json.loads(json.dumps(self.lock).replace('0.122.1', '0.123.0'))
        def interrupted_dump(value, output, **kwargs):
            output.write('{partial')
            raise OSError('owned simulated disk failure')
        with patch.object(dep, 'fetch', side_effect=[json.dumps(self.release(new)).encode(), self.manifest(new)]), patch.object(dep.json, 'dump', side_effect=interrupted_dump):
            with self.assertRaises(OSError):
                dep.update(self.root)
        self.assertEqual(self.lock_path.read_bytes(), original)
        self.assertEqual(set(self.lock_path.parent.iterdir()), before)

    def test_install_replaces_symlink_without_touching_target(self):
        target = self.root / 'unrelated'
        target.write_bytes(b'preserve')
        target.chmod(0o600)
        destination = self.root / 'bin/grype'
        destination.parent.mkdir()
        destination.symlink_to(target)
        data = self.archive()
        self.lock['assets']['amd64']['sha256'] = hashlib.sha256(data).hexdigest()
        self.lock_path.write_text(json.dumps(self.lock))
        with patch.object(dep.urllib.request, 'urlopen', return_value=io.BytesIO(data)):
            dep.install(self.root, 'amd64', destination)
        self.assertFalse(destination.is_symlink())
        self.assertEqual(destination.read_bytes(), b'binary')
        self.assertEqual(destination.stat().st_mode & 0o777, 0o755)
        self.assertEqual(target.read_bytes(), b'preserve')
        self.assertEqual(target.stat().st_mode & 0o777, 0o600)
        self.assertEqual(list(destination.parent.iterdir()), [destination])

    @patch.object(dep.os, 'fchmod', None, create=True)
    def test_install_checks_digest_and_member_before_overwriting_destination(self):
        destination = self.root / 'bin/grype'
        destination.parent.mkdir()
        destination.write_bytes(b'existing')
        for data, correct in [(self.archive(), False), (self.archive(symlink=True), True)]:
            self.lock['assets']['amd64']['sha256'] = hashlib.sha256(data).hexdigest() if correct else 'f' * 64
            self.lock_path.write_text(json.dumps(self.lock))
            with patch.object(dep.urllib.request, 'urlopen', return_value=io.BytesIO(data)):
                with self.assertRaises(ValueError):
                    dep.install(self.root, 'amd64', destination)
            self.assertEqual(destination.read_bytes(), b'existing')
        data = self.archive()
        self.lock['assets']['amd64']['sha256'] = hashlib.sha256(data).hexdigest()
        self.lock_path.write_text(json.dumps(self.lock))
        with patch.object(dep.urllib.request, 'urlopen', return_value=io.BytesIO(data)):
            dep.install(self.root, 'amd64', destination)
        self.assertEqual(destination.read_bytes(), b'binary')
        self.assertEqual(destination.stat().st_mode & 0o777, 0o755)


if __name__ == '__main__':
    unittest.main()

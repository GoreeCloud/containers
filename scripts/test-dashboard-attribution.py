#!/usr/bin/env python3
"""Test notice verification on disposable directory and ZIP fixtures."""
import importlib.util
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest
import warnings
import zipfile

spec = importlib.util.spec_from_file_location('attribution', pathlib.Path(__file__).with_name('check-dashboard-attribution.py'))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
SOURCE = pathlib.Path(__file__).resolve().parent.parent / 'desktop/dashboard'


class AttributionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = pathlib.Path(self.temp.name) / 'source'
        shutil.copytree(SOURCE / m.FONT, self.root / m.FONT)
        shutil.copytree(SOURCE / 'android/app/src/main' / m.MAVEN, self.root / 'android/app/src/main' / m.MAVEN)
        self.out = pathlib.Path(self.temp.name) / 'output'
        shutil.copytree(self.root / m.FONT, self.out / m.FONT)
        self.apk = pathlib.Path(self.temp.name) / 'fixture.apk'
        self.members = {'assets/flutter_assets/' + m.FONT + p.name: p.read_bytes() for p in (self.root / m.FONT).iterdir() if p.is_file()}
        self.members.update({m.MAVEN + p.name: p.read_bytes() for p in (self.root / 'android/app/src/main' / m.MAVEN).iterdir() if p.is_file()})

    def zip_fixture(self, omit=None, alter=None, duplicate=None):
        with zipfile.ZipFile(self.apk, 'w') as z:
            for name, content in self.members.items():
                if name != omit:
                    z.writestr(name, content + b'changed' if name == alter else content)
            if duplicate:
                with warnings.catch_warnings():
                    warnings.simplefilter('ignore', UserWarning)
                    z.writestr(duplicate, self.members[duplicate])

    def test_valid(self):
        self.zip_fixture()
        m.check_directory(self.root, self.out)
        m.check_apk(self.root, self.apk)

    def test_missing_directory_notice(self):
        (self.out / m.FONT / 'FLUTTER-TEMPLATE-NOTICE.txt').unlink()
        with self.assertRaises(FileNotFoundError):
            m.check_directory(self.root, self.out)

    def test_modified_directory_license(self):
        (self.out / m.FONT / 'FLUTTER-SDK-LICENSE.txt').write_bytes(b'changed')
        with self.assertRaises(AssertionError):
            m.check_directory(self.root, self.out)

    def test_modified_source_license_even_if_packaged_matches(self):
        for directory in (self.root, self.out):
            (directory / m.FONT / 'FLUTTER-TEMPLATE-IMAGES-LICENSE.txt').write_bytes(b'changed')
        with self.assertRaises(AssertionError):
            m.check_directory(self.root, self.out)

    def test_missing_apk_notice(self):
        self.zip_fixture(omit='assets/flutter_assets/' + m.FONT + 'FLUTTER-TEMPLATE-NOTICE.txt')
        with self.assertRaises(AssertionError):
            m.check_apk(self.root, self.apk)

    def test_modified_apk_maven_license(self):
        self.zip_fixture(alter=m.MAVEN + 'APACHE-2.0.txt')
        with self.assertRaises(AssertionError):
            m.check_apk(self.root, self.apk)

    def test_duplicate_apk_license(self):
        self.zip_fixture(duplicate='assets/flutter_assets/' + m.FONT + 'FLUTTER-SDK-LICENSE.txt')
        with self.assertRaises(AssertionError):
            m.check_apk(self.root, self.apk)

    def test_optimized_cli_refused(self):
        result = subprocess.run([sys.executable, '-I', '-O', str(pathlib.Path(m.__file__)), '--directory', str(self.root), str(self.out)], capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b'do not disable attribution checks', result.stderr)


if __name__ == '__main__':
    unittest.main()

#!/usr/bin/env python3
"""Isolated signature verification regressions; ephemeral test signer only."""
import importlib.util
import io
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("release_manifest", Path(__file__).with_name("release-manifest.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
COMMIT = "a" * 40
PRINCIPAL = "qualification-test-only"


def tar_bytes(files):
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w:gz") as tar:
        for name, raw in files.items():
            entry = tarfile.TarInfo(name)
            entry.size = len(raw)
            tar.addfile(entry, io.BytesIO(raw))
    return stream.getvalue()


def sums(files):
    return "".join(m.digest(raw) + "  " + n + "\n" for n, raw in files.items()).encode()


class ManifestTests(unittest.TestCase):
    profile = m.DEFAULT_PROFILE
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="gc-manifest-test-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.dist = self.root / "distribution"
        self.trust_dir = self.root / "trust"
        self.dist.mkdir(mode=0o700)
        self.trust_dir.mkdir(mode=0o700)
        self.goroot = Path(subprocess.check_output(["go", "env", "GOROOT"], text=True).strip())
        version = m.PROFILES[self.profile]
        self.archive_name = m.archive_name(self.profile)
        inner = {"BUILD-INFO": ("sourceCommit=" + COMMIT + "\nversion=" + version + "\ntarget=linux/amd64\n"
                 "toolchain=go1.27.4\nreleaseAuthorized=false\nprovenanceVerified=false\n"
                 "profile=" + self.profile + "\n").encode(), "LICENSE": b"synthetic fixture\n",
                 "gcontainers": b"\x7fELFsynthetic not executable"}
        inner["SHA256SUMS"] = sums(inner)
        outer = {"GO-LICENSE": (self.goroot / "LICENSE").read_bytes(),
                 "GO-PATENTS": (self.goroot / "PATENTS").read_bytes(),
                 self.archive_name.replace("-with-notices.tar.gz", ".tar.gz"): tar_bytes(inner)}
        outer["DISTRIBUTION-SHA256SUMS"] = sums(outer)
        self.archive = self.root / self.archive_name
        self.archive.write_bytes(tar_bytes(outer))
        self.pin = m.digest(self.archive.read_bytes())
        m.prepare(self.dist, self.archive, COMMIT, self.pin, self.goroot, self.profile)
        # Test-only temporary key, never an owner or deployment credential.
        self.key = self.trust_dir / "fixture-key"
        subprocess.run(["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(self.key)], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.trust = self.trust_dir / "allowed"
        self.trust.write_text(PRINCIPAL + " " + self.key.with_suffix(".pub").read_text())
        self.trust_pin = m.digest(self.trust.read_bytes())
        self.sign()

    def sign(self, namespace=m.NAMESPACE):
        sig = self.dist / (m.MANIFEST + ".sig")
        if sig.exists():
            sig.unlink()
        subprocess.run(["/usr/bin/ssh-keygen", "-Y", "sign", "-f", str(self.key), "-n", namespace,
                        str(self.dist / m.MANIFEST)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def verify(self, **kw):
        args = dict(directory=self.dist, trust=self.trust, trust_pin=self.trust_pin,
                    principal=PRINCIPAL, commit=COMMIT, pin=self.pin, profile=self.profile)
        args.update(kw)
        return m.verify(**args)

    def test_valid(self):
        self.assertEqual(set(self.verify()), set(m.profile_files(self.profile)))

    def test_wrong_principal_and_pins(self):
        for kw in ({"principal": "wrong"}, {"commit": "b"*40}, {"pin": "b"*64}, {"trust_pin": "b"*64}):
            with self.subTest(kw=kw), self.assertRaises(ValueError):
                self.verify(**kw)

    def test_modified_archive_and_notice(self):
        for name in (self.archive_name, "Go-vendor-crypto-LICENSE"):
            f = self.dist / name
            original = f.read_bytes()
            f.write_bytes(original + b"modified")
            with self.assertRaises(ValueError):
                self.verify()
            f.write_bytes(original)

    def test_signed_noncanonical_or_stable_claim(self):
        f = self.dist / m.MANIFEST
        original = f.read_bytes()
        for raw in (b" " + original, original.replace(b'"releaseAuthorized":false', b'"releaseAuthorized":true')):
            f.write_bytes(raw)
            self.sign()
            with self.assertRaises(ValueError):
                self.verify()
        f.write_bytes(original)

    def test_wrong_namespace(self):
        self.sign("other-product-release-v1")
        with self.assertRaises(ValueError):
            self.verify()

    def test_symlink_and_extra_file(self):
        f = self.dist / "DEPENDENCIES.json"
        raw = f.read_bytes()
        f.unlink()
        outside = self.root / "outside"
        outside.write_bytes(raw)
        f.symlink_to(outside)
        with self.assertRaises(ValueError):
            self.verify()
        f.unlink()
        f.write_bytes(raw)
        (self.dist / "unexpected").write_bytes(b"extra")
        with self.assertRaises(ValueError):
            self.verify()

    def test_embedded_wrong_commit(self):
        dest = self.root / "new"
        dest.mkdir(mode=0o700)
        with self.assertRaises(ValueError):
            m.prepare(dest, self.archive, "b"*40, self.pin, self.goroot, self.profile)
        self.assertEqual(list(dest.iterdir()), [])


    def test_other_profile_refused(self):
        other = next(p for p in m.PROFILES if p != self.profile)
        with self.assertRaises(ValueError):
            self.verify(profile=other)
        dest = self.root / "other"
        dest.mkdir(mode=0o700)
        with self.assertRaises(ValueError):
            m.prepare(dest, self.archive, COMMIT, self.pin, self.goroot, other)
        self.assertEqual(list(dest.iterdir()), [])


class NativeManifestTests(ManifestTests):
    profile = "bounded-native-qualification"


if __name__ == "__main__":
    os.umask(0o077)
    unittest.main(verbosity=2)

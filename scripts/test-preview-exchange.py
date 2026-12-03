#!/usr/bin/env python3
"""Inert offline package generation tests; no package execution."""
import contextlib
import importlib.util
import io
import os
import pathlib
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
SCRIPT = pathlib.Path(__file__).resolve().with_name("install-preview.py")
spec = importlib.util.spec_from_file_location("preview", SCRIPT)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class ExchangeTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="gc-exchange-test-")
        self.addCleanup(self.tmp.cleanup)
        self.root = pathlib.Path(self.tmp.name)
        self.parent = self.root / "installation"
        self.parent.mkdir(mode=0o700)
        self.a, self.b = "1" * 40, "2" * 40
        self.aa, self.ah, self.ap = self.archive(self.a)
        self.ba, self.bh, self.bp = self.archive(self.b)
        self.first, self.second = (self.a, self.ap), (self.b, self.bp)
        self.active, self.reserve = self.parent / m.NAME, self.parent / m.RESERVE
        self.sibling = self.parent / "synthetic-data"
        self.sibling.write_bytes(b"unchanged\x00")
        self.call(m.install, str(self.parent), self.aa, self.ah, self.a)

    def archive(self, commit):
        files = {"BUILD-INFO": ("sourceCommit=" + commit + "\nversion=0.1.0-dev\ntarget=linux/amd64\ntoolchain=go1.27.4\nreleaseAuthorized=false\nprovenanceVerified=false\n").encode(),
                 "LICENSE": b"synthetic fixture, not distribution", "gcontainers": b"\x7fELF" + commit.encode()}
        files["SHA256SUMS"] = "".join(m.digest(files[n]) + "  " + n + "\n" for n in ("BUILD-INFO", "LICENSE", "gcontainers")).encode()
        path = self.root / (commit + ".tar.gz")
        with tarfile.open(path, "w:gz", format=tarfile.USTAR_FORMAT) as t:
            for n in m.FILES:
                info = tarfile.TarInfo(n)
                info.size = len(files[n])
                t.addfile(info, io.BytesIO(files[n]))
        path.chmod(0o600)
        return str(path), m.digest(path.read_bytes()), m.validate(files, commit)

    def call(self, fn, *args):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            fn(*args)
        return out.getvalue()

    def stage(self):
        return self.call(m.install, str(self.parent), self.ba, self.bh, self.b, self.first)

    def state(self, expected):
        self.assertIn("generationState=" + expected, self.call(m.inspect, str(self.parent), self.first, self.second))
        self.assertEqual(self.sibling.read_bytes(), b"unchanged\x00")
        self.assertEqual(m.digest(pathlib.Path(self.aa).read_bytes()), self.ah)
        self.assertEqual(m.digest(pathlib.Path(self.ba).read_bytes()), self.bh)

    def test_exchange_rollback_and_replay(self):
        self.stage()
        self.state("first-active")
        a, b = self.active.stat().st_ino, self.reserve.stat().st_ino
        self.call(m.exchange, str(self.parent), self.first, self.second)
        self.state("second-active")
        self.assertEqual((self.active.stat().st_ino, self.reserve.stat().st_ino), (b, a))
        with self.assertRaises(RuntimeError):
            self.call(m.exchange, str(self.parent), self.first, self.second)
        self.call(m.exchange, str(self.parent), self.second, self.first)
        self.state("first-active")
        self.assertEqual((self.active.stat().st_ino, self.reserve.stat().st_ino), (a, b))

    def test_wrong_pin_and_duplicate_reserve(self):
        with self.assertRaises(RuntimeError):
            self.call(m.install, str(self.parent), self.ba, "0" * 64, self.b, self.first)
        with self.assertRaises(RuntimeError):
            self.call(m.install, str(self.parent), self.ba, self.bh, self.b, (self.a, "0" * 64))
        self.assertFalse(self.reserve.exists())
        self.stage()
        with self.assertRaises(RuntimeError):
            self.stage()
        with self.assertRaises(RuntimeError):
            self.call(m.remove, str(self.parent), *self.first)
        with self.assertRaises(RuntimeError):
            self.call(m.exchange, str(self.parent), self.first, (self.b, "0" * 64))
        self.state("first-active")

    def test_tampered_reserve_and_incomplete_evidence(self):
        self.stage()
        f = self.reserve / "LICENSE"
        raw = f.read_bytes()
        f.write_bytes(b"modified")
        with self.assertRaises(RuntimeError):
            self.call(m.exchange, str(self.parent), self.first, self.second)
        with self.assertRaises(RuntimeError):
            self.call(m.inspect, str(self.parent), self.first, self.second)
        f.write_bytes(raw)
        incomplete = self.parent / ".gc-install-incomplete"
        incomplete.mkdir(mode=0o700)
        with self.assertRaises(RuntimeError):
            self.call(m.exchange, str(self.parent), self.first, self.second)
        with self.assertRaises(RuntimeError):
            self.call(m.inspect, str(self.parent), self.first, self.second)
        self.assertTrue(incomplete.is_dir())
        incomplete.rmdir()
        self.state("first-active")

    def test_lock_and_unsupported_exchange(self):
        self.stage()
        fd = m.private_parent(str(self.parent))
        try:
            with self.assertRaises(OSError):
                self.call(m.exchange, str(self.parent), self.first, self.second)
        finally:
            os.close(fd)
        with patch.object(m, "rename_generation", side_effect=OSError("unsupported exchange")):
            with self.assertRaises(OSError):
                self.call(m.exchange, str(self.parent), self.first, self.second)
        self.state("first-active")

    def test_process_exit_after_exchange(self):
        self.stage()
        # Child is confined to the synthetic fixture. No production files or processes.
        child = """import importlib.util,os,sys
s=importlib.util.spec_from_file_location('preview',sys.argv[1]);m=importlib.util.module_from_spec(s);s.loader.exec_module(m)
real=m.rename_generation
def interrupted(*a):
 real(*a);os._exit(73)
m.rename_generation=interrupted
m.exchange(sys.argv[2],tuple(sys.argv[3:5]),tuple(sys.argv[5:7]))
"""
        r = subprocess.run([sys.executable, "-I", "-B", "-c", child, str(SCRIPT), str(self.parent), *self.first, *self.second], timeout=10)
        self.assertEqual(r.returncode, 73)
        self.state("second-active")
        with self.assertRaises(RuntimeError):
            self.call(m.exchange, str(self.parent), self.first, self.second)
        self.call(m.exchange, str(self.parent), self.second, self.first)
        self.state("first-active")


if __name__ == "__main__":
    os.umask(0o077)
    unittest.main(verbosity=2)

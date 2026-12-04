#!/usr/bin/env python3
"""Inert refusal tests for the security-trial preparer."""
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location(
    "trial", Path(__file__).with_name("prepare-go-security-trial.py"))
s = importlib.util.module_from_spec(spec)
spec.loader.exec_module(s)


class TrialTests(unittest.TestCase):
    def test_pin(self):
        raw = b"fixture"
        self.assertEqual(s.checked(raw, s.m.digest(raw)), raw)
        with self.assertRaises(ValueError):
            s.checked(raw, "0" * 64)

    def test_legacy_refuses_trial(self):
        with tempfile.TemporaryDirectory() as t:
            (Path(t) / s.MARKER).write_text("{}")
            with self.assertRaises(ValueError):
                s.legacy_check(t)

    def test_legacy_refuses_changed_source(self):
        with tempfile.TemporaryDirectory() as t:
            root = Path(t) / "src/vendor/golang.org/x"
            p = root / "text/example.go"
            p.parent.mkdir(parents=True)
            raw = b"known original"
            p.write_bytes(raw)
            with patch.object(s, "PATCHES", {"text/example.go": (s.m.digest(raw), "0" * 64)}):
                s.legacy_check(t)
                p.write_bytes(b"changed")
                with self.assertRaises(ValueError):
                    s.legacy_check(t)

    def test_nonempty_refused_before_inputs(self):
        with tempfile.TemporaryDirectory() as t:
            (Path(t) / "keep").write_text("existing")
            with self.assertRaises(ValueError):
                s.prepare(t, "nonexistent", "nonexistent", "nonexistent")
            self.assertEqual((Path(t) / "keep").read_text(), "existing")

    def test_wrong_archive_refused(self):
        with tempfile.TemporaryDirectory() as t:
            root = Path(t)
            out = root / "out"
            out.mkdir(mode=0o700)
            bad = root / "bad"
            bad.write_bytes(b"untrusted archive")
            with self.assertRaises(ValueError):
                s.prepare(str(out), str(bad), str(bad), str(bad))
            self.assertEqual(list(out.iterdir()), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)

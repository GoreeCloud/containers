#!/usr/bin/env python3
"""Inert source/notice pin regression tests."""
import importlib.util
import hashlib
from pathlib import Path
import tempfile
import unittest

spec=importlib.util.spec_from_file_location(
    "scope",Path(__file__).with_name("check-source-license-scope.py"))
s=importlib.util.module_from_spec(spec)
spec.loader.exec_module(s)

class Scope(unittest.TestCase):
    def test_pinned_bytes_and_change(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t).resolve()
            f=root/"NOTICE"
            f.write_bytes(b"upstream notice")
            pin=hashlib.sha256(f.read_bytes()).hexdigest()
            s.checked_file(root,"NOTICE",pin)
            f.write_bytes(b"changed")
            with self.assertRaises(ValueError):
                s.checked_file(root,"NOTICE",pin)

    def test_unsafe_path_and_symlink(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t).resolve()
            f=root/"notice"
            f.write_bytes(b"notice")
            pin=hashlib.sha256(f.read_bytes()).hexdigest()
            (root/"link").symlink_to(f)
            for name in ("../notice",str(f),"link","missing"):
                with self.subTest(name=name),self.assertRaises((ValueError,OSError)):
                    s.checked_file(root,name,pin)

if __name__=="__main__":
    unittest.main(verbosity=2)

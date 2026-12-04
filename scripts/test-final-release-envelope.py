#!/usr/bin/env python3
"""Inert envelope tests. No owner key, official signature or release publication."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec=importlib.util.spec_from_file_location("envelope",Path(__file__).with_name("final-release-envelope.py"))
e=importlib.util.module_from_spec(spec)
spec.loader.exec_module(e)
m=e.m

class Tests(unittest.TestCase):
    def test_exact_bound_fields(self):
        data={"gcontainers":b"inert","TRIAL-MANIFEST.json":b"fixture"}
        raw=e.envelope(data,"a"*40,"b"*40,"https://github.com/GoreeCloud/containers/issues/13#issuecomment-1")
        obj=json.loads(raw)
        self.assertEqual(obj["sourceBuildCommit"],e.BUILD)
        self.assertEqual(obj["reviewTree"],"b"*40)
        self.assertEqual(obj["files"]["gcontainers"]["sha256"],m.digest(b"inert"))
        self.assertTrue(obj["publicationRequiresProtectedMainAndAcceptance"])
        self.assertFalse(obj["productionMigrationAuthorized"])
        self.assertEqual(obj["identityIntegration"],"deferred")
        self.assertEqual(raw,m.canonical(obj))
        self.assertNotEqual(raw,e.envelope(data,"a"*40,"c"*40,obj["ownerRightsRecord"]))
        self.assertNotEqual(raw,e.envelope({**data,"gcontainers":b"changed"},"a"*40,"b"*40,obj["ownerRightsRecord"]))

    def test_bad_rights_or_revision(self):
        for commit,ref in (("a"*39,"https://github.com/GoreeCloud/containers/issues/13#issuecomment-1"),
                           ("a"*40,"https://example.invalid"),
                           ("a"*40,"https://github.com/GoreeCloud/containers/issues/14#issuecomment-1")):
            with self.assertRaises(ValueError):e.envelope({},commit,"b"*40,ref)

    def test_wrong_trust_refused(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t).resolve()
            dist=root/"distribution";dist.mkdir(mode=0o700)
            trust=root/"trust";trust.mkdir(mode=0o700)
            allowed=trust/"allowed";allowed.write_bytes(b"qualification-test-only ssh-ed25519 AAAA\n")
            with self.assertRaises(ValueError):e.trust_bytes(str(allowed),dist)

    def test_unsigned_or_extra_files_refused(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t).resolve()
            (root/"unexpected").write_bytes(b"inert")
            with self.assertRaises(ValueError):e.payloads(root)
            with self.assertRaises(ValueError):e.payloads(root,(e.ENVELOPE,e.ENVELOPE+".sig"))

    def test_signature_verifier_fail_closed(self):
        # Only a mocked refusal; no test fixture is represented as an owner signature.
        with patch.object(e.subprocess,"run") as run:
            run.return_value.returncode=1
            with self.assertRaises(ValueError):e.verify_signature(b"fixture",b"invalid",b"public fixture")
            self.assertIn(e.NAMESPACE,run.call_args.args[0])

if __name__=="__main__":unittest.main(verbosity=2)

#!/usr/bin/env python3
"""Disposable fixture signatures only; no owner signing credential."""
import importlib.util
from pathlib import Path
import subprocess
import tempfile
import unittest

spec=importlib.util.spec_from_file_location("verify",Path(__file__).with_name("verify-owner-custody.py"))
v=importlib.util.module_from_spec(spec);spec.loader.exec_module(v)
m=v.m;c=v.c
class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix="gc-custody-test-")
        self.addCleanup(self.tmp.cleanup)
        r=Path(self.tmp.name)
        self.out=r/"public";self.out.mkdir(mode=0o700)
        key=r/"fixture-key"
        subprocess.run([c.SSH,"-q","-t","ed25519","-N","","-f",str(key)],check=True,env=c.ENV)
        pub,self.fp=c.public_key(key.with_suffix(".pub").read_bytes())
        allowed=c.PRINCIPAL.encode()+b" "+pub+b"\n"
        self.pin=m.digest(allowed)
        challenge=b"GoreeCloud Containers owner custody challenge v1\n"+b"a"*64+b"\n"
        (self.out/"allowed-signers").write_bytes(allowed)
        (self.out/"challenge.txt").write_bytes(challenge)
        for n in ("original","restored"):
            p=r/n;p.write_bytes(challenge)
            subprocess.run([c.SSH,"-Y","sign","-f",str(key),"-n",c.NAMESPACE,str(p)],env=c.ENV,check=True,
                           stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            (self.out/(n+".sig")).write_bytes((r/(n+".sig")).read_bytes())
        key.unlink()
        self.obj={"schema":1,"principal":c.PRINCIPAL,"namespace":c.NAMESPACE,
                  "publicFingerprint":self.fp,"allowedSignersSHA256":self.pin,
                  "challengeSHA256":m.digest(challenge),
                  "signatures":{n:m.digest((self.out/(n+".sig")).read_bytes()) for n in ("original","restored")},
                  "ownerAttestsIndependentEncryptedRestore":True,"originalAndRestoredChallengeVerified":True,
                  "releaseAuthorized":False}
        self.receipt=self.out/"custody-receipt.json"
        self.receipt.write_bytes(m.canonical(self.obj))
    def check(self):return v.verify(self.out,self.fp,self.pin)
    def test_valid_and_wrong_pin(self):
        self.assertEqual(self.check(),self.obj)
        for fp,pin in (("SHA256:"+"a"*43,self.pin),(self.fp,"b"*64)):
            with self.assertRaises(ValueError):v.verify(self.out,fp,pin)
    def test_release_claim_and_missing_attestation(self):
        for k,val in (("releaseAuthorized",True),("ownerAttestsIndependentEncryptedRestore",False)):
            self.receipt.write_bytes(m.canonical(dict(self.obj,**{k:val})))
            with self.assertRaises(ValueError):self.check()
    def test_modified_signature_and_extra_file(self):
        p=self.out/"restored.sig"
        p.write_bytes(b"not a signature")
        self.obj["signatures"]["restored"]=m.digest(p.read_bytes())
        self.receipt.write_bytes(m.canonical(self.obj))
        with self.assertRaises(ValueError):self.check()
        (self.out/"unexpected").write_bytes(b"extra")
        with self.assertRaises(ValueError):self.check()
if __name__=="__main__":unittest.main(verbosity=2)

#!/usr/bin/env python3
"""Pure header/public key tests. No real signing credentials."""
import base64
import importlib.util
from pathlib import Path
import struct
import unittest
spec=importlib.util.spec_from_file_location("custody",Path(__file__).with_name("owner-release-custody.py"))
c=importlib.util.module_from_spec(spec);spec.loader.exec_module(c)
def field(v):return struct.pack(">I",len(v))+v
def header(cipher=b"aes256-ctr",kdf=b"bcrypt",rounds=100):
    b=b"openssh-key-v1\x00"+field(cipher)+field(kdf)+field(field(b"x"*16)+struct.pack(">I",rounds))
    return b"-----BEGIN OPENSSH PRIVATE KEY-----\n"+base64.b64encode(b)+b"\n-----END OPENSSH PRIVATE KEY-----\n"
class Tests(unittest.TestCase):
    def test_header(self):
        c.encrypted_header(header())
        for raw in (header(rounds=16),header(cipher=b"none",kdf=b"none"),header(kdf=b"none"),b"wrong"):
            with self.assertRaises(ValueError):c.encrypted_header(raw)
    def test_public(self):
        pub=b"ssh-ed25519 "+base64.b64encode(field(b"ssh-ed25519")+field(b"x"*32))
        key,fp=c.public_key(pub+b" comment")
        self.assertEqual(key,pub);self.assertTrue(fp.startswith("SHA256:"))
        for bad in (b"ssh-rsa x",b"ssh-ed25519 "+base64.b64encode(field(b"ssh-ed25519")+field(b"x"))):
            with self.assertRaises(ValueError):c.public_key(bad)
if __name__=="__main__":unittest.main(verbosity=2)

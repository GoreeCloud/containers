#!/usr/bin/env python3
"""Inert signed fixture tests; no installed executable is launched."""
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest

spec=importlib.util.spec_from_file_location("patched_install",Path(__file__).with_name("install-patched-qualification.py"))
q=importlib.util.module_from_spec(spec)
spec.loader.exec_module(q)
m=q.m
p=q.s.p

class Tests(unittest.TestCase):
    def setUp(self):
        self.addCleanup(os.umask,os.umask(0o077))
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.parent=self.root/"gc-native-install.Abcd1234"
        self.parent.mkdir(mode=0o700)
        (self.parent/"unrelated").write_text("preserve")
        trust=self.root/"trust"
        trust.mkdir(mode=0o700)
        key=trust/"fixture-key"
        subprocess.run(["/usr/bin/ssh-keygen","-q","-t","ed25519","-N","","-f",str(key)],check=True)
        allowed=trust/"allowed"
        allowed.write_text(q.PRINCIPAL+" "+" ".join(key.with_suffix(".pub").read_text().split()[:2])+"\n")
        self.trust=(str(allowed),m.digest(allowed.read_bytes()),q.PRINCIPAL)
        self.a=self.fixture(False,key)
        self.b=self.fixture(True,key)
        key.unlink()

    def fixture(self,final,key):
        version,profile,_=q.s.profile_config(final)
        tag="b" if final else "a"
        commit=tag*40
        source_pin=tag*64
        out=self.root/tag
        out.mkdir(mode=0o700)
        receipt={"profile":q.s.TOOLCHAIN,"releaseAuthorized":False,
                 "baseArchiveSHA256":p.BASE,
                 "upstream":{n:{"version":v,"zipSHA256":h,"verifiedModuleSum":s}
                             for n,(v,h,s) in p.UPSTREAM.items()},
                 "sourcePatches":{n:{"beforeSHA256":a,"afterSHA256":b}
                                  for n,(a,b) in p.PATCHES.items()},
                 "noticePins":m.NOTICE_PINS}
        # Inert ELF header fixture, not executable code.
        ident=b"\x7fELF\x02\x01\x01"+b"\0"*9
        raw=ident+struct.pack("<HHIQQQIHHHHHH",2,62,1,0x400000,64,0,0,64,56,1,0,0,0)
        raw+=struct.pack("<IIQQQQQQ",1,5,0,0x400000,0,121,121,4096)+tag.encode()
        files={"gcontainers":raw,"LICENSE":b"inert fixture notice",
               "GC-SECURITY-TRIAL.json":m.canonical(receipt)}
        goroot=Path(subprocess.check_output(["go","env","GOROOT"],text=True).strip())
        for n in q.NOTICES:
            files[n]=(goroot/n.split("-")[-1]).read_bytes()
        if final:files["FINAL-NATIVE-SCOPE.md"]=b"0.1.0 NOT release authorization"
        graph=([q.s.s.ROOT+"/cmd/gcontainers"],["runtime"],
               {n:["vendor/golang.org/x/"+n+"/fixture"] for n in m.MODULES})
        files["SBOM.cdx.json"]=q.s.metadata(commit,source_pin,m.digest(raw),receipt,graph,files,final)
        manifest={"schema":1,"project":"GoreeCloud/containers","channel":"qualification",
                  "version":version,"profile":profile,"target":"linux-amd64",
                  "sourceCommit":commit,"sourceArchiveSHA256":source_pin,
                  "toolchain":q.s.TOOLCHAIN,"releaseAuthorized":False,
                  "files":{n:{"sha256":m.digest(b),"bytes":len(b)} for n,b in sorted(files.items())}}
        for n,b in files.items():m.write_new(out/n,b)
        m.write_new(out/q.MANIFEST,m.canonical(manifest))
        subprocess.run(["/usr/bin/ssh-keygen","-Y","sign","-f",str(key),"-n",q.NAMESPACE,str(out/q.MANIFEST)],check=True,
                       stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        return q.i.Selection(str(out),commit,m.digest(m.canonical(manifest)))

    def op(self,action,a=None,b=None):
        q.i.operate(action,str(self.parent),a or self.a,self.trust,b,
                    authenticator=q.authenticate,generation_identity=q.MANIFEST)

    def test_lifecycle(self):
        self.op("install")
        self.op("stage",b=self.b)
        self.op("inspect-pair",b=self.b)
        self.op("exchange",b=self.b)
        self.op("inspect",self.b)
        self.op("exchange",self.b,self.a)
        self.op("remove-reserve",b=self.b)
        self.op("remove")
        self.assertEqual(list(self.parent.iterdir()),[self.parent/"unrelated"])

    def test_auth_refusals(self):
        q.authenticate(self.a,self.trust)
        q.authenticate(self.b,self.trust)
        with self.assertRaises(ValueError):
            q.authenticate(self.a,(self.trust[0],"0"*64,self.trust[2]))
        with self.assertRaises(ValueError):
            q.authenticate(self.a,(self.trust[0],self.trust[1],"official"))
        with self.assertRaises(ValueError):
            q.authenticate(q.i.Selection(self.a.directory,self.a.commit,"0"*64),self.trust)
        sig=Path(self.b.directory)/(q.MANIFEST+".sig")
        raw=sig.read_bytes()
        sig.write_bytes((Path(self.a.directory)/(q.MANIFEST+".sig")).read_bytes())
        with self.assertRaises(ValueError):q.authenticate(self.b,self.trust)
        sig.write_bytes(raw)
        target=Path(self.b.directory)/"SBOM.cdx.json"
        target.write_bytes(b"tampered")
        with self.assertRaises(ValueError):q.authenticate(self.b,self.trust)
        self.assertEqual(list(self.parent.iterdir()),[self.parent/"unrelated"])

if __name__=="__main__":
    unittest.main(verbosity=2)

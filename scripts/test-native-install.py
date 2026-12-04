#!/usr/bin/env python3
"""Test-only signed inert artifacts; no executable code is launched."""
import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("installer", Path(__file__).with_name("install-native-candidate.py"))
i = importlib.util.module_from_spec(spec)
spec.loader.exec_module(i)
spec = importlib.util.spec_from_file_location("manifest_tests", Path(__file__).with_name("test-release-manifest.py"))
t = importlib.util.module_from_spec(spec)
spec.loader.exec_module(t)
m = i.m

class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="gc-native-install-test-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.parent = self.root / "gc-native-install.Abcd1234"
        self.parent.mkdir(mode=0o700)
        (self.parent / "unrelated").write_bytes(b"preserve")
        trust = self.root / "trust"
        trust.mkdir(mode=0o700)
        key = trust / "test-key"
        subprocess.run(["/usr/bin/ssh-keygen","-q","-t","ed25519","-N","","-f",str(key)],check=True)
        allowed = trust / "allowed"
        allowed.write_text("qualification-test-only " + key.with_suffix(".pub").read_text())
        self.trust = (str(allowed),m.digest(allowed.read_bytes()),"qualification-test-only")
        goroot = Path(subprocess.check_output(["go","env","GOROOT"],text=True).strip())
        self.a,self.b = [self.build(x,goroot,key) for x in ("a","b")]
        key.unlink()

    def build(self, x, goroot, key):
        commit = x*40
        profile = i.PROFILE
        inner = {"BUILD-INFO": ("sourceCommit="+commit+"\nversion=0.1.0-rc.2\ntarget=linux/amd64\n"
                  "toolchain=go1.27.4\nreleaseAuthorized=false\nprovenanceVerified=false\nprofile="+profile+"\n").encode(),
                 "LICENSE": b"fixture", "gcontainers": b"\x7fELF inert "+x.encode()}
        inner["SHA256SUMS"]=t.sums(inner)
        outer={"GO-LICENSE":(goroot/"LICENSE").read_bytes(),"GO-PATENTS":(goroot/"PATENTS").read_bytes(),
               m.archive_name(profile).replace("-with-notices.tar.gz",".tar.gz"):t.tar_bytes(inner)}
        outer["DISTRIBUTION-SHA256SUMS"]=t.sums(outer)
        raw=t.tar_bytes(outer)
        archive=self.root/(x+".tar.gz");archive.write_bytes(raw)
        dist=self.root/x;dist.mkdir(mode=0o700)
        m.prepare(dist,archive,commit,m.digest(raw),goroot,profile)
        subprocess.run(["/usr/bin/ssh-keygen","-Y","sign","-f",str(key),"-n",m.NAMESPACE,str(dist/m.MANIFEST)],
                       check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        return i.Selection(str(dist),commit,m.digest(raw))

    def op(self, action, a=None, b=None, trust=None):
        i.operate(action,str(self.parent),a or self.a,trust or self.trust,b)

    def test_lifecycle(self):
        self.op("install")
        self.op("inspect")
        self.op("stage",b=self.b)
        self.op("inspect-pair",b=self.b)
        self.op("exchange",b=self.b)
        self.op("inspect-pair",b=self.b)
        self.op("inspect",self.b)
        self.op("exchange",self.b,self.a)
        self.op("inspect")
        self.op("remove-reserve",b=self.b)
        self.op("remove")
        self.assertEqual(list(self.parent.iterdir()),[self.parent/"unrelated"])
        self.assertEqual((self.parent/"unrelated").read_bytes(),b"preserve")

    def test_refusals(self):
        with self.assertRaises(ValueError):
            self.op("install",trust=(self.trust[0],"0"*64,self.trust[2]))
        self.assertFalse((self.parent/i.ACTIVE).exists())
        self.op("install")
        with self.assertRaises(RuntimeError):
            self.op("install")
        with self.assertRaises(RuntimeError):
            self.op("stage",b=self.a)
        self.op("stage",b=self.b)
        with self.assertRaises(RuntimeError):
            self.op("remove")
        with self.assertRaises(RuntimeError):
            self.op("exchange",self.b,self.a)
        binary=self.parent/i.RESERVE/"gcontainers"
        binary.write_bytes(b"tamper")
        with self.assertRaises(RuntimeError):
            self.op("exchange",b=self.b)
        self.op("inspect")

    def test_incomplete_and_symlink(self):
        stage=self.parent/".gc-install-incomplete";stage.mkdir()
        with self.assertRaises(RuntimeError):
            self.op("install")
        stage.rmdir()
        target=self.root/"outside";target.mkdir()
        (self.parent/i.ACTIVE).symlink_to(target,target_is_directory=True)
        with self.assertRaises(RuntimeError):
            self.op("install")
        self.assertEqual(list(target.iterdir()),[])

    def test_unsigned_rejected(self):
        (Path(self.a.directory)/(m.MANIFEST+".sig")).unlink()
        with self.assertRaises(ValueError):
            self.op("install")
        self.assertFalse((self.parent/i.ACTIVE).exists())

if __name__=="__main__":
    os.umask(0o077)
    unittest.main(verbosity=2)

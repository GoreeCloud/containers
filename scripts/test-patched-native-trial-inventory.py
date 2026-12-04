#!/usr/bin/env python3
"""Inert fixture checks for the unsigned security trial inventory."""
import gzip
import importlib.util
import io
import json
from pathlib import Path
import tarfile
import struct
import tempfile
import unittest

spec=importlib.util.spec_from_file_location("trial_inventory",Path(__file__).with_name("patched-native-trial-inventory.py"))
s=importlib.util.module_from_spec(spec)
spec.loader.exec_module(s)


def archive(commit, member="go.mod"):
    stream=io.BytesIO()
    with tarfile.open(fileobj=stream,mode="w",format=tarfile.PAX_FORMAT,
                      pax_headers={"comment":commit}) as tar:
        item=tarfile.TarInfo(member)
        data=b"module example"
        item.size=len(data)
        tar.addfile(item,io.BytesIO(data))
    return gzip.compress(stream.getvalue(),mtime=0)


class TrialInventory(unittest.TestCase):
    def test_source_commit_and_path(self):
        with tempfile.TemporaryDirectory() as t:
            s.unpack_source(archive("a"*40),Path(t),"a"*40)
            self.assertEqual((Path(t)/"go.mod").read_bytes(),b"module example")
        for commit,member in [("b"*40,"go.mod"),("a"*40,"../outside"),("a"*40,"outside")]:
            with self.subTest(commit=commit,member=member),tempfile.TemporaryDirectory() as t:
                with self.assertRaises(ValueError):
                    s.unpack_source(archive(commit,member),Path(t),"a"*40)
                self.assertEqual(list(Path(t).iterdir()),[])

    def test_static_elf(self):
        ident=b"\x7fELF\x02\x01\x01"+b"\0"*9
        header=ident+struct.pack("<HHIQQQIHHHHHH",2,62,1,0x400000,64,0,0,64,56,1,0,0,0)
        load=struct.pack("<IIQQQQQQ",1,5,0,0x400000,0,120,120,4096)
        raw=header+load
        s.static_elf(raw)
        for typ in (2,3):
            with self.subTest(typ=typ),self.assertRaises(ValueError):
                s.static_elf(header+struct.pack("<I",typ)+load[4:])
        for bad in (raw[:63],raw[:119],raw[:18]+b"\0\0"+raw[20:]):
            with self.assertRaises(ValueError):
                s.static_elf(bad)

    def fixture(self):
        marker={"profile":s.TOOLCHAIN,"releaseAuthorized":False,
                "sourcePatches":{n:{"beforeSHA256":a,"afterSHA256":b} for n,(a,b) in s.p.PATCHES.items()}}
        files={"gcontainers":b"test executable",s.p.MARKER:s.m.canonical(marker),"LICENSE":b"notice"}
        graph=([s.s.ROOT+"/cmd/gcontainers"],["runtime"],
               {n:["vendor/golang.org/x/"+n+"/fixture"] for n in s.m.MODULES})
        return marker,files,graph

    def test_inventory_binds_patches_and_base_versions(self):
        marker,files,graph=self.fixture()
        pin=s.m.digest(files["gcontainers"])
        raw=s.metadata("a"*40,"b"*64,pin,marker,graph,files)
        bom=json.loads(raw)
        self.assertEqual(bom["specVersion"],"1.5")
        self.assertEqual(bom["metadata"]["component"]["version"],"0.1.0-rc.2")
        modules={c["name"]:c for c in bom["components"] if c["type"]=="library"}
        self.assertEqual(modules["golang.org/x/text"]["version"],s.m.MODULES["text"])
        self.assertIn("normalize.go",str(modules["golang.org/x/text"]["properties"]))
        self.assertIn("releaseAuthorized",str(bom["metadata"]))
        self.assertEqual(raw,s.metadata("a"*40,"b"*64,pin,marker,graph,files))

    def test_final_profile_separate_and_requires_scope(self):
        marker,files,graph=self.fixture()
        pin=s.m.digest(files["gcontainers"])
        with self.assertRaises(ValueError):
            s.metadata("a"*40,"b"*64,pin,marker,graph,files,True)
        files["FINAL-NATIVE-SCOPE.md"]=b"scope"
        bom=json.loads(s.metadata("a"*40,"b"*64,pin,marker,graph,files,True))
        self.assertEqual(bom["metadata"]["component"]["version"],"0.1.0")
        props={x["name"]:x["value"] for x in bom["metadata"]["properties"]}
        self.assertEqual(props["goreecloud:releaseAuthorized"],"false")
        self.assertEqual(props["goreecloud:profile"],s.FINAL_PROFILE)
        self.assertEqual(s.profile_config(False)[0],"0.1.0-rc.2")

    def test_refuses_wrong_binary_patch_and_release_claim(self):
        for case in ("binary","patch","release"):
            marker,files,graph=self.fixture()
            pin=s.m.digest(files["gcontainers"])
            if case=="binary": files["gcontainers"]=b"wrong"
            elif case=="patch": marker["sourcePatches"].pop(next(iter(marker["sourcePatches"])))
            else: marker["releaseAuthorized"]=True
            files[s.p.MARKER]=s.m.canonical(marker)
            with self.subTest(case=case),self.assertRaises(ValueError):
                s.metadata("a"*40,"b"*64,pin,marker,graph,files)

if __name__=="__main__":
    unittest.main(verbosity=2)

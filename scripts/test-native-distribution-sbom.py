#!/usr/bin/env python3
"""Inert graph and artifact inventory regressions."""
import importlib.util
import unittest
from pathlib import Path

spec=importlib.util.spec_from_file_location("sbom",Path(__file__).with_name("native-distribution-sbom.py"))
s=importlib.util.module_from_spec(spec)
spec.loader.exec_module(s)
spec=importlib.util.spec_from_file_location("fixtures",Path(__file__).with_name("test-release-manifest.py"))
f=importlib.util.module_from_spec(spec)
spec.loader.exec_module(f)

class Inventory(unittest.TestCase):
    def test_graph(self):
        rows=[s.ROOT+"/cmd/gcontainers","runtime","fmt"]+["vendor/golang.org/x/"+n+"/fixture" for n in s.m.MODULES]
        a,b,c=s.graph(rows)
        self.assertEqual(len(a),1)
        self.assertEqual(b,["fmt","runtime"])
        self.assertEqual(set(c),set(s.m.MODULES))
        for bad in ["example.org/unreviewed","vendor/golang.org/x/unknown/fixture","C"]:
            with self.subTest(bad=bad),self.assertRaises(ValueError):
                s.graph(rows+[bad])
        with self.assertRaises(ValueError):
            s.graph(rows[:-1])
    def test_inventory_hashes(self):
        name=s.m.archive_name(s.PROFILE)
        inn=name.replace("-with-notices.tar.gz",".tar.gz")
        inner={"BUILD-INFO":b"metadata","LICENSE":b"fixture","gcontainers":b"binary","SHA256SUMS":b"sums"}
        outer={"DISTRIBUTION-SHA256SUMS":b"sums","GO-LICENSE":b"notice","GO-PATENTS":b"patents",inn:f.tar_bytes(inner)}
        payloads={name:f.tar_bytes(outer),**{n:b"notice" for n in s.m.NOTICE_FILES}}
        rows=[s.ROOT+"/cmd/gcontainers","runtime"]+["vendor/golang.org/x/"+n+"/fixture" for n in s.m.MODULES]
        a,b,c=s.graph(rows)
        obj=s.document("a"*40,s.m.digest(payloads[name]),b"manifest",payloads,inner["gcontainers"],a,b,c,s.m.digest(inner["LICENSE"]))
        self.assertEqual(obj["bomFormat"],"CycloneDX")
        self.assertEqual(obj["metadata"]["component"]["hashes"],s.hashref(b"binary"))
        comps={v["bom-ref"]:v for v in obj["components"]}
        self.assertEqual(len(comps),len(obj["components"]))
        self.assertEqual(comps["file:inner/gcontainers"]["hashes"],s.hashref(b"binary"))
        self.assertEqual(comps["file:distribution/MANIFEST.json"]["hashes"],s.hashref(b"manifest"))
        self.assertEqual(len(obj["dependencies"][0]["dependsOn"]),5)
        self.assertIn("not determined",str(obj["metadata"]["properties"]))
        self.assertEqual(s.m.canonical(obj),s.m.canonical(s.document("a"*40,s.m.digest(payloads[name]),b"manifest",payloads,inner["gcontainers"],a,b,c,s.m.digest(inner["LICENSE"]))))
if __name__=="__main__":
    unittest.main(verbosity=2)

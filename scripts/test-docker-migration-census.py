#!/usr/bin/env python3
import importlib.util
import json
import pathlib
import unittest
from unittest.mock import patch

spec=importlib.util.spec_from_file_location("migration_census",pathlib.Path(__file__).with_name("docker-migration-census.py"))
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

def fixture(**updates):
    r={"status":"running","health":"healthy","restart":"unless-stopped","privileged":False,
       "readonly":True,"user":"private-user","project":"private-project","networks":2,
       "networkMode":"private-network","mounts":[{"type":"bind","rw":True}],"ports":1,
       "devices":0,"capAdd":0,"memory":67108864,"nanoCPU":500000000,"cpuQuota":0,
       "pids":32,"logging":"json-file"}
    r.update(updates)
    return r

class TestCensus(unittest.TestCase):
    def test_aggregate_redacted(self):
        result=m.summarize([fixture(),fixture(status="exited",logging="private-driver")],1,["bridge","private-driver"],2,3)
        self.assertEqual(result["capabilityUsage"]["writableMounts"],1)
        self.assertEqual(result["capabilityUsage"]["multipleNetworks"],1)
        self.assertEqual(result["composeProjects"],1)
        self.assertFalse(result["migrationAuthorized"])
        self.assertFalse(result["nativeCompatibilityVerified"])
        self.assertNotIn("private-",json.dumps(result))
    def test_invalid_shape(self):
        for invalid in (fixture(mounts=[{"type":"bind","rw":"yes"}]),fixture(memory="unknown"),fixture(user=None),fixture(env="secret")):
            with self.assertRaises(ValueError):
                m.summarize([invalid],1,[],0,0)
        with self.assertRaises(ValueError):
            m.summarize([fixture()],0,[],0,0)
    def test_census_change_refused(self):
        ident="a"*64
        sequence=[ident+"\n",ident+"\n",json.dumps(fixture())+"\n","vol\n","img\n","bridge\n","b"*64+"\n"]
        with patch.object(m,"docker",side_effect=sequence):
            with self.assertRaises(ValueError):m.census()
    def test_exact_read_only_commands(self):
        ident="a"*64
        sequence=[ident+"\n",ident+"\n",json.dumps(fixture())+"\n","vol\n","img\n","bridge\n",ident+"\n",ident+"\n"]
        with patch.object(m,"docker",side_effect=sequence) as mocked:
            result=m.census()
            self.assertTrue(result["containerCensusUnchanged"])
            self.assertEqual([call.args[0] for call in mocked.call_args_list],["ps","ps","inspect","volume","image","network","ps","ps"])
            self.assertNotIn(".Config.Env",m.PROJECTION)
            self.assertNotIn(".Source",m.PROJECTION)
    def test_duplicate_keys(self):
        with self.assertRaises(ValueError):
            json.loads('{"status":"running","status":"exited"}',object_pairs_hook=m.unique_object)
    def test_id_validation(self):
        for bad in ("--help","a"*64+"\n"+"a"*64,"not-an-id"):
            with self.assertRaises(ValueError):m.checked_ids(bad)

if __name__=="__main__":unittest.main()

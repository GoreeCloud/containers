#!/usr/bin/env python3
"""Authenticate and transact only test-signed patched qualification generations."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

def load(name, path):
    spec=importlib.util.spec_from_file_location(name,Path(__file__).with_name(path))
    obj=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj

i=load("native_installer","install-native-candidate.py")
s=load("trial_inventory","patched-native-trial-inventory.py")
m=s.m
MANIFEST="TRIAL-MANIFEST.json"
NAMESPACE="goreecloud-containers-patched-qualification-v1"
PRINCIPAL="qualification-test-only"
BASE_FILES={"gcontainers","LICENSE","GC-SECURITY-TRIAL.json","SBOM.cdx.json"}
NOTICES={"Go-"+n:pin for n,pin in m.NOTICE_PINS.items()}
NOTICES.update({"Go-vendor-"+module+"-"+n:pin
                for module in m.MODULES for n,pin in m.NOTICE_PINS.items()})

def authenticate(selection,trust):
    root=m.private_dir(selection.directory)
    trust_path,pin,principal=trust
    allowed=Path(trust_path)
    m.private_dir(allowed.parent)
    m.require(root!=allowed.parent and root not in allowed.parents and
              allowed.parent not in root.parents,"independent trust required")
    m.require(principal==PRINCIPAL,"qualification test identity required")
    s.hexpin(selection.commit,40)
    s.hexpin(selection.archive_pin)
    s.hexpin(pin)
    raw=m.bounded(root/MANIFEST,16384)
    m.require(m.digest(raw)==selection.archive_pin,"independent manifest pin mismatch")
    obj=json.loads(raw)
    m.require(m.canonical(obj)==raw,"noncanonical manifest")
    final=obj.get("profile")==s.FINAL_PROFILE
    version,profile,_=s.profile_config(final)
    names=BASE_FILES|set(NOTICES)|({"FINAL-NATIVE-SCOPE.md"} if final else set())
    m.require({x.name for x in root.iterdir()}==names|{MANIFEST,MANIFEST+".sig"},
              "unexpected distribution members")
    signature=m.bounded(root/(MANIFEST+".sig"),16384)
    signers=m.bounded(allowed,16384)
    m.require(m.digest(signers)==pin and
              re.fullmatch(rb"qualification-test-only ssh-ed25519 [A-Za-z0-9+/=]+\n",signers),
              "independent test trust pin required")
    with tempfile.TemporaryDirectory(prefix="gc-patched-verify-") as tmp:
        t=Path(tmp)
        m.write_new(t/"allowed",signers)
        m.write_new(t/"signature",signature)
        result=subprocess.run(["/usr/bin/ssh-keygen","-Y","verify","-f",str(t/"allowed"),
                  "-I",principal,"-n",NAMESPACE,"-s",str(t/"signature")],input=raw,
                  stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10,
                  env={"PATH":"/usr/bin:/bin","LC_ALL":"C"})
        m.require(result.returncode==0,"test signature refused")
    data={n:m.bounded(root/n,64*1024*1024 if n=="gcontainers" else 65536) for n in names}
    expected={"schema":1,"project":"GoreeCloud/containers","channel":"qualification",
              "version":version,"profile":profile,"target":"linux-amd64",
              "sourceCommit":selection.commit,"sourceArchiveSHA256":s.hexpin(obj["sourceArchiveSHA256"]),
              "toolchain":s.TOOLCHAIN,"releaseAuthorized":False,
              "files":{n:{"sha256":m.digest(b),"bytes":len(b)} for n,b in sorted(data.items())}}
    m.require(raw==m.canonical(expected),"manifest or payload mismatch")
    for n,pin in NOTICES.items():
        m.require(m.digest(data[n])==pin,"upstream notice mismatch")
    s.static_elf(data["gcontainers"])
    marker=json.loads(data["GC-SECURITY-TRIAL.json"])
    m.require(m.digest(data["GC-SECURITY-TRIAL.json"])==
              "8b6b471529b5ecdc086fb1d897de5a6a50d75fff79edab7ab2199bbc80a7cc0e",
              "exact reviewed patch receipt required")
    bom=json.loads(data["SBOM.cdx.json"])
    props={x["name"]:x["value"] for x in bom["properties"]}
    graph=tuple(json.loads(props["goreecloud:buildGraph:"+n]) for n in
                ("firstParty","stdlib","vendors"))
    payloads={n:b for n,b in data.items() if n!="SBOM.cdx.json"}
    m.require(data["SBOM.cdx.json"]==s.metadata(selection.commit,obj["sourceArchiveSHA256"],
              m.digest(data["gcontainers"]),marker,graph,payloads,final),"SBOM binding mismatch")
    if final:
        m.require(b"NOT release authorization" in data["FINAL-NATIVE-SCOPE.md"],
                  "missing qualification warning")
    data[MANIFEST]=raw
    data[MANIFEST+".sig"]=signature
    return data

def main():
    os.umask(0o077)
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("action",choices=("install","stage","inspect","inspect-pair","exchange","remove-reserve","remove"))
    for n in ("parent","distribution","source-commit","manifest-sha256","allowed-signers","trust-sha256"):
        p.add_argument("--"+n,required=True)
    for n in ("other-distribution","other-source-commit","other-manifest-sha256"):
        p.add_argument("--"+n)
    a=p.parse_args()
    try:
        other=(a.other_distribution,a.other_source_commit,a.other_manifest_sha256)
        m.require(not any(other) or all(other),"complete second selection required")
        # Isolated test directory only. Never use a production path or official key.
        i.operate(a.action,a.parent,i.Selection(a.distribution,a.source_commit,a.manifest_sha256),
                  (a.allowed_signers,a.trust_sha256,PRINCIPAL),i.Selection(*other) if all(other) else None,
                  authenticator=authenticate,generation_identity=MANIFEST)
    except (RuntimeError,ValueError,OSError,KeyError,TypeError,subprocess.SubprocessError):
        raise SystemExit("Patched qualification operation refused; preserve evidence.") from None

if __name__=="__main__":
    main()

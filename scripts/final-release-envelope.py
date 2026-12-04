#!/usr/bin/env python3
"""Prepare/verify the exact 0.1.0 owner-signed release envelope. Never sign."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

spec=importlib.util.spec_from_file_location("qualification",Path(__file__).with_name("install-patched-qualification.py"))
q=importlib.util.module_from_spec(spec)
spec.loader.exec_module(q)
m=q.m
BUILD="27ac000505146a5f907a033313f9d7f4f1d300e3"
MANIFEST_PIN="a09f95dffd0b43ba37a147eeae4913f245d684de65e305ea64f91975aa1e954b"
BINARY_PIN="72bfa22553b780683c45e2dbecd8d0687d403ee515af1f3c8a47c7e7390e3254"
SBOM_PIN="f37a1e1592d8d208067166188b501b31c6759c1a0943f11e2fd3dd51f8795d06"
SOURCE_PIN="d37eb7bfc81b2e1ebea8a7ea6e16771b82bd16c2f553a1dc50c5994c388a1a2c"
TRUST_PIN="f258bd5a000972804328ccce44127260e810a151539c33075a0caa1a67a90bf8"
FINGERPRINT="SHA256:ESCxCcY9eUhyb6+D67JdyQMHf3TwsDXmpvTJ6Qm8DAI"
PRINCIPAL="goreecloud-containers-release"
NAMESPACE="goreecloud-containers-stable-envelope-v1"
ENVELOPE="RELEASE.json"
FILES=q.BASE_FILES|set(q.NOTICES)|{"FINAL-NATIVE-SCOPE.md",q.MANIFEST}

def payloads(root,extras=()):
    m.require({x.name for x in root.iterdir()}==FILES|set(extras),
              "unexpected release members")
    raw=m.bounded(root/q.MANIFEST,16384)
    m.require(m.digest(raw)==MANIFEST_PIN,"wrong independently qualified manifest")
    obj=json.loads(raw)
    m.require(obj["sourceCommit"]==BUILD and obj["sourceArchiveSHA256"]==SOURCE_PIN
              and obj["profile"]==q.s.FINAL_PROFILE and obj["version"]=="0.1.0"
              and obj["channel"]=="qualification" and obj["releaseAuthorized"] is False,
              "wrong qualification identity")
    data={n:m.bounded(root/n,64*1024*1024 if n=="gcontainers" else 65536)
          for n in FILES-{q.MANIFEST}}
    m.require(obj["files"]=={n:{"bytes":len(b),"sha256":m.digest(b)}
                              for n,b in data.items()} and m.canonical(obj)==raw,
              "payload or canonical manifest mismatch")
    m.require(m.digest(data["gcontainers"])==BINARY_PIN and
              m.digest(data["SBOM.cdx.json"])==SBOM_PIN,"wrong final tested artifact")
    for n,pin in q.NOTICES.items():
        m.require(m.digest(data[n])==pin,"notice mismatch")
    q.s.static_elf(data["gcontainers"])
    data[q.MANIFEST]=raw
    return data

def envelope(data,review_commit,review_tree,rights_record):
    q.s.hexpin(review_commit,40)
    q.s.hexpin(review_tree,40)
    m.require(re.fullmatch(r"https://github\.com/GoreeCloud/containers/issues/13#issuecomment-[0-9]+",
                            rights_record) is not None,"exact owner rights record required")
    return m.canonical({
        "schema":1,"project":"GoreeCloud/containers","version":"0.1.0",
        "intendedChannel":"stable","scope":"bounded-native-final-qualification",
        "target":"linux-amd64","sourceBuildCommit":BUILD,"sourceArchiveSHA256":SOURCE_PIN,
        "reviewCommit":review_commit,"reviewTree":review_tree,
        "ownerRightsRecord":rights_record,"qualificationManifestSHA256":MANIFEST_PIN,
        "signer":{"principal":PRINCIPAL,"namespace":NAMESPACE,
                  "fingerprint":FINGERPRINT,"allowedSignersSHA256":TRUST_PIN},
        "files":{n:{"bytes":len(b),"sha256":m.digest(b)} for n,b in sorted(data.items())},
        "publicationRequiresProtectedMainAndAcceptance":True,
        "productionMigrationAuthorized":False,
        "identityIntegration":"deferred",
    })

def trust_bytes(path,root):
    allowed=Path(path)
    m.private_dir(allowed.parent)
    m.require(allowed.parent!=root and root not in allowed.parents and
              allowed.parent not in root.parents,"independent public trust required")
    raw=m.bounded(allowed,16384)
    m.require(m.digest(raw)==TRUST_PIN and
              re.fullmatch(rb"goreecloud-containers-release ssh-ed25519 [A-Za-z0-9+/=]+\n",raw),
              "pinned owner trust required")
    return raw

def verify_signature(raw,signature,allowed):
    with tempfile.TemporaryDirectory(prefix="gc-stable-envelope-verify-") as tmp:
        t=Path(tmp)
        m.write_new(t/"allowed",allowed)
        m.write_new(t/"signature",signature)
        result=subprocess.run(["/usr/bin/ssh-keygen","-Y","verify","-f",str(t/"allowed"),
                  "-I",PRINCIPAL,"-n",NAMESPACE,"-s",str(t/"signature")],input=raw,
                  stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10,
                  env={"PATH":"/usr/bin:/bin","LC_ALL":"C"})
        m.require(result.returncode==0,"official owner signature refused")

def prepare(a):
    root=m.private_dir(a.directory)
    out=m.private_dir(a.output)
    m.require(not any(out.iterdir()) and root!=out and root not in out.parents
              and out not in root.parents,"new independent output required")
    trust_bytes(a.allowed_signers,out)
    data=payloads(root)
    raw=envelope(data,a.review_commit,a.review_tree,a.rights_record)
    for n,b in data.items():m.write_new(out/n,b)
    m.write_new(out/ENVELOPE,raw)
    print("UNSIGNED proposed release envelope; no publication authorization")
    print("Release envelope SHA256:",m.digest(raw))

def verified(a):
    root=m.private_dir(a.directory)
    allowed=trust_bytes(a.allowed_signers,root)
    q.s.hexpin(a.envelope_sha256)
    data=payloads(root,(ENVELOPE,ENVELOPE+".sig"))
    raw=m.bounded(root/ENVELOPE,16384)
    m.require(m.digest(raw)==a.envelope_sha256 and
              raw==envelope(data,a.review_commit,a.review_tree,a.rights_record),
              "independently selected release envelope mismatch")
    sig=m.bounded(root/(ENVELOPE+".sig"),16384)
    verify_signature(raw,sig,allowed)
    data[ENVELOPE]=raw
    data[ENVELOPE+".sig"]=sig
    return data

def main():
    os.umask(0o077)
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest="action",required=True)
    for action in ("prepare","verify","install","inspect","remove"):
        a=sub.add_parser(action)
        for name in ("directory","allowed-signers","review-commit","review-tree","rights-record"):
            a.add_argument("--"+name,required=True)
        if action=="prepare":a.add_argument("--output",required=True)
        else:a.add_argument("--envelope-sha256",required=True)
        if action in ("install","inspect","remove"):a.add_argument("--parent",required=True)
    a=p.parse_args()
    try:
        m.require(os.geteuid()!=0,"unprivileged operation required")
        if a.action=="prepare":prepare(a)
        elif a.action=="verify":
            verified(a)
            print("PASS owner signature, exact release envelope and payloads; publication state not verified")
        else:
            # First official generation: no preceding officially signed release.
            # Only the already reviewed isolated installation transaction is used.
            selection=q.i.Selection(a.directory,BUILD,a.envelope_sha256)
            q.i.operate(a.action,a.parent,selection,(a.allowed_signers,TRUST_PIN,PRINCIPAL),
                        authenticator=lambda _s,_t:verified(a),generation_identity=ENVELOPE)
    except (RuntimeError,ValueError,OSError,KeyError,TypeError,subprocess.SubprocessError):
        raise SystemExit("Final release envelope operation refused; preserve evidence.") from None

if __name__=="__main__":main()

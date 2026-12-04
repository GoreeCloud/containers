#!/usr/bin/env python3
"""Verify only public owner custody evidence, never a private key or release."""
import argparse
import importlib.util
import os
from pathlib import Path
import re
import subprocess
import tempfile

spec=importlib.util.spec_from_file_location("custody",Path(__file__).with_name("owner-release-custody.py"))
c=importlib.util.module_from_spec(spec)
spec.loader.exec_module(c)
m=c.m
FILES={"allowed-signers","challenge.txt","original.sig","restored.sig","custody-receipt.json"}

def verify(directory,expected_fingerprint,expected_trust_pin):
    m.require(os.geteuid()!=0,"unprivileged verification required")
    m.require(re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}",expected_fingerprint) is not None,
              "independent expected public fingerprint required")
    m.require(re.fullmatch(r"[a-f0-9]{64}",expected_trust_pin) is not None,"independent trust pin required")
    root=m.private_dir(directory)
    m.require({p.name for p in root.iterdir()}==FILES,"unexpected custody evidence files")
    raw={n:m.bounded(root/n,16384) for n in FILES}
    allowed=raw["allowed-signers"]
    prefix=c.PRINCIPAL.encode()+b" "
    m.require(allowed.startswith(prefix),"unexpected principal")
    pub,fp=c.public_key(allowed[len(prefix):])
    m.require(allowed==prefix+pub+b"\n" and fp==expected_fingerprint and m.digest(allowed)==expected_trust_pin,
              "public identity or trust pin mismatch")
    challenge=raw["challenge.txt"]
    m.require(re.fullmatch(rb"GoreeCloud Containers owner custody challenge v1\n[0-9a-f]{64}\n",challenge) is not None,
              "wrong custody challenge format")
    expected={"schema":1,"principal":c.PRINCIPAL,"namespace":c.NAMESPACE,
              "publicFingerprint":fp,"allowedSignersSHA256":expected_trust_pin,
              "challengeSHA256":m.digest(challenge),
              "signatures":{n:m.digest(raw[n+".sig"]) for n in ("original","restored")},
              "ownerAttestsIndependentEncryptedRestore":True,
              "originalAndRestoredChallengeVerified":True,"releaseAuthorized":False}
    m.require(raw["custody-receipt.json"]==m.canonical(expected),"noncanonical or mismatched custody receipt")
    with tempfile.TemporaryDirectory(prefix="gc-custody-verify-") as temp:
        t=Path(temp)
        m.write_new(t/"allowed-signers",allowed)
        for n in ("original","restored"):
            sig=t/(n+".sig")
            m.write_new(sig,raw[n+".sig"])
            result=subprocess.run([c.SSH,"-Y","verify","-f",str(t/"allowed-signers"),"-I",c.PRINCIPAL,
                                   "-n",c.NAMESPACE,"-s",str(sig)],input=challenge,env=c.ENV,
                                  stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10)
            m.require(result.returncode==0,"custody signature refused")
    print("PASS pinned public identity, receipt bytes and both custody challenge signatures")
    print("Independent encrypted recovery is owner-attested, not independently observable from signatures.")
    print("releaseAuthorized=false")
    return expected

def main():
    os.umask(0o077)
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--directory",required=True)
    p.add_argument("--expected-fingerprint",required=True)
    p.add_argument("--expected-trust-sha256",required=True)
    a=p.parse_args()
    try:verify(a.directory,a.expected_fingerprint,a.expected_trust_sha256)
    except (ValueError,OSError,EOFError,subprocess.SubprocessError):
        raise SystemExit("Public custody evidence refused; no release authorization.") from None
if __name__=="__main__":main()

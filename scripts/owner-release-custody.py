#!/usr/bin/env python3
"""Owner local terminal only. Sign a random custody challenge, never a release."""
import argparse
import base64
import hashlib
import importlib.util
import os
from pathlib import Path
import secrets
import stat
import struct
import subprocess
import tempfile

spec=importlib.util.spec_from_file_location("manifest",Path(__file__).with_name("release-manifest.py"))
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
PRINCIPAL="goreecloud-containers-release"
NAMESPACE="goreecloud-containers-owner-custody-v1"
ENV={"PATH":"/usr/bin:/bin","LC_ALL":"C"}
SSH="/usr/bin/ssh-keygen"

def string(raw,pos):
    m.require(len(raw)>=pos+4,"invalid SSH header")
    n=struct.unpack_from(">I",raw,pos)[0]
    pos+=4
    m.require(n<=len(raw)-pos,"invalid SSH header length")
    return raw[pos:pos+n],pos+n

def encrypted_header(raw):
    lines=raw.splitlines()
    m.require(len(lines)>2 and lines[0]==b"-----BEGIN OPENSSH PRIVATE KEY-----"
              and lines[-1]==b"-----END OPENSSH PRIVATE KEY-----","OpenSSH encrypted key required")
    data=base64.b64decode(b"".join(lines[1:-1]),validate=True)
    magic=b"openssh-key-v1\x00"
    m.require(data.startswith(magic),"invalid key header")
    cipher,p=string(data,len(magic))
    kdf,p=string(data,p)
    options,p=string(data,p)
    m.require(cipher in (b"aes256-ctr",b"aes256-cbc",b"aes256-gcm@openssh.com",b"chacha20-poly1305@openssh.com")
              and kdf==b"bcrypt" and options,"passphrase-protected OpenSSH key required")
    salt,off=string(options,0)
    m.require(len(salt)>=16 and len(options)==off+4 and struct.unpack_from(">I",options,off)[0]>=100,
              "key must use at least 100 bcrypt KDF rounds")

def key_path(name):
    p=Path(name)
    m.private_dir(p.parent)
    m.require(p.is_absolute() and p.resolve(strict=True)==p,"canonical private key path required")
    info=p.lstat()
    m.require(stat.S_IMODE(info.st_mode)==0o600,"private key mode must be 0600")
    encrypted_header(m.bounded(p,65536))
    return p,info

def public_key(raw):
    fields=raw.strip().split()
    m.require(len(fields)>=2 and fields[0]==b"ssh-ed25519","Ed25519 key required")
    blob=base64.b64decode(fields[1],validate=True)
    kind,p=string(blob,0)
    key,p=string(blob,p)
    m.require(kind==b"ssh-ed25519" and len(key)==32 and p==len(blob),"invalid public key")
    return b"ssh-ed25519 "+base64.b64encode(blob), "SHA256:"+base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")

def ssh_public(path):
    result=subprocess.run([SSH,"-y","-f",str(path)],stdout=subprocess.PIPE,env=ENV,check=True,timeout=300)
    return public_key(result.stdout)

def unchanged(p,before):
    now=p.lstat()
    m.require(os.path.samestat(before,now) and before.st_ctime_ns==now.st_ctime_ns and before.st_mode==now.st_mode,
              "key identity changed")

def qualify(original,restored,output):
    m.require(os.geteuid()!=0 and all(os.isatty(n) for n in (0,1,2)),
              "run as owner in local interactive terminal")
    with open("/dev/tty","rb"): pass
    m.require(not any(os.environ.get(n) for n in ("SSH_CONNECTION","SSH_CLIENT","SSH_TTY")),
              "do not run via SSH or remote automation")
    out=m.private_dir(output)
    m.require(not any(out.iterdir()),"new empty private receipt directory required")
    a,ai=key_path(original)
    b,bi=key_path(restored)
    m.require(not os.path.samestat(ai,bi) and a.parent!=b.parent,"separate restored key required")
    for key in (a,b):
        m.require(out!=key.parent and key.parent not in out.parents and out not in key.parents,
                  "independent receipt directory required")
    print("This signs a random custody challenge, NOT a release. No private key is copied.")
    print("Confirm that the restored key came from an independently held encrypted backup,")
    print("and that you control the unlocking secret separately. Do not enter a password here.")
    m.require(input("Type VERIFY-INDEPENDENT-OWNER-RECOVERY: ")=="VERIFY-INDEPENDENT-OWNER-RECOVERY",
              "owner recovery attestation required")
    ap,af=ssh_public(a);bp,bf=ssh_public(b)
    m.require(ap==bp and af==bf,"restored public identity mismatch")
    challenge=b"GoreeCloud Containers owner custody challenge v1\n"+secrets.token_hex(32).encode()+b"\n"
    allowed=PRINCIPAL.encode()+b" "+ap+b"\n"
    with tempfile.TemporaryDirectory(prefix="gc-owner-custody-",dir=out) as temp:
        t=Path(temp)
        m.write_new(t/"allowed-signers",allowed)
        signatures={}
        for label,key,info in (("original",a,ai),("restored",b,bi)):
            c=t/label
            m.write_new(c,challenge)
            unchanged(key,info)
            subprocess.run([SSH,"-Y","sign","-f",str(key),"-n",NAMESPACE,str(c)],env=ENV,check=True,timeout=300)
            unchanged(key,info)
            sig=t/(label+".sig")
            subprocess.run([SSH,"-Y","verify","-f",str(t/"allowed-signers"),"-I",PRINCIPAL,
                            "-n",NAMESPACE,"-s",str(sig)],input=challenge,env=ENV,check=True,timeout=10)
            signatures[label]=m.bounded(sig,16384)
        receipt={"schema":1,"principal":PRINCIPAL,"namespace":NAMESPACE,
                 "publicFingerprint":af,"allowedSignersSHA256":m.digest(allowed),
                 "challengeSHA256":m.digest(challenge),
                 "signatures":{n:m.digest(v) for n,v in signatures.items()},
                 "ownerAttestsIndependentEncryptedRestore":True,
                 "originalAndRestoredChallengeVerified":True,"releaseAuthorized":False}
        for name,data in (("allowed-signers",allowed),("challenge.txt",challenge),
                          ("original.sig",signatures["original"]),("restored.sig",signatures["restored"]),
                          ("custody-receipt.json",m.canonical(receipt))):
            m.write_new(out/name,data)
    print("PASS owner challenge for original and restored key; no release signed.")
    print("Public fingerprint:",af)
    print("Allowed-signers SHA256:",m.digest(allowed))
    print("Retain the public receipt independently. Do not transfer private key material.")

def main():
    os.umask(0o077)
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("original-key","restored-key","output"):p.add_argument("--"+n,required=True)
    a=p.parse_args()
    try:qualify(a.original_key,a.restored_key,a.output)
    except (ValueError,OSError,EOFError,subprocess.SubprocessError):
        raise SystemExit("Owner custody qualification refused; preserve public evidence. No release signed.") from None
if __name__=="__main__":main()

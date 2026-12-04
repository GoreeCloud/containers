#!/usr/bin/env python3
"""Generate exact native RC2 artifact inventory, not a release authorization."""
import argparse
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile

spec = importlib.util.spec_from_file_location("manifest", Path(__file__).with_name("release-manifest.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
PROFILE = "bounded-native-qualification"
ROOT = "github.com/GoreeCloud/containers"
VERSION = m.PROFILES[PROFILE]

def run(args, cwd, env):
    return subprocess.check_output(args, cwd=cwd, env=env, timeout=240)

def graph(rows):
    first, std, vendors = [], [], {n: [] for n in m.MODULES}
    for name in rows:
        if name.startswith(ROOT + "/"):
            first.append(name)
        elif name.startswith("vendor/"):
            parts = name.split("/")
            m.require(len(parts) >= 5 and parts[1:3] == ["golang.org", "x"] and parts[3] in vendors,
                      "unreviewed vendored module")
            vendors[parts[3]].append(name)
        else:
            m.require("." not in name.split("/")[0] and name != "C", "external package outside reviewed scope")
            std.append(name)
    m.require(first and std and all(vendors.values()) and ROOT + "/cmd/gcontainers" in first,
              "incomplete native build graph")
    return sorted(first), sorted(std), {n: sorted(v) for n, v in vendors.items()}

def hashref(raw):
    return [{"alg": "SHA-256", "content": m.digest(raw)}]

def document(commit, pin, manifest, payloads, binary, first, std, vendors, license_pin):
    rootref = "application:gcontainers"
    root = {"type": "application", "bom-ref": rootref, "name": "gcontainers",
            "version": VERSION, "hashes": hashref(binary),
            "licenses": [{"license": {"id": "MIT"}}],
            "properties": [{"name":"goreecloud:sourceCommit","value":commit},
                           {"name":"goreecloud:profile","value":PROFILE},
                           {"name":"goreecloud:declaredLicenseSHA256","value":license_pin}]}
    libs = [{"type": "library", "bom-ref": "toolchain:stdlib", "name": "Go standard library",
             "version": "1.27.4", "licenses": [{"license": {"id": "BSD-3-Clause"}}]}]
    libs.extend({"type":"library","bom-ref":"module:golang.org/x/"+n,
                 "name":"golang.org/x/"+n,"version":v,
                 "licenses":[{"license":{"id":"BSD-3-Clause"}}]}
                for n,v in sorted(m.MODULES.items()))
    inner_name = m.archive_name(PROFILE).replace("-with-notices.tar.gz", ".tar.gz")
    outer = m.fixed_archive(payloads[m.archive_name(PROFILE)],
                            ("DISTRIBUTION-SHA256SUMS", "GO-LICENSE", "GO-PATENTS", inner_name))
    inner = m.fixed_archive(outer[inner_name], ("BUILD-INFO","LICENSE","SHA256SUMS","gcontainers"))
    files = {"distribution/"+n:b for n,b in payloads.items()}
    files["distribution/"+m.MANIFEST] = manifest
    files.update({"outer/"+n:b for n,b in outer.items()})
    files.update({"inner/"+n:b for n,b in inner.items()})
    components = libs + [{"type":"file","bom-ref":"file:"+n,"name":n,"hashes":hashref(b)}
                         for n,b in sorted(files.items())]
    return {
        "bomFormat":"CycloneDX","specVersion":"1.5","version":1,
        "metadata":{"component":root,"properties":[
            {"name":"goreecloud:archiveSHA256","value":pin},
            {"name":"goreecloud:manifestSHA256","value":m.digest(manifest)},
            {"name":"goreecloud:scope","value":"static RC2 executable and unsigned manifest-covered distribution; build graph not exact linked symbol set"},
            {"name":"goreecloud:releaseAuthorized","value":"false"},
            {"name":"goreecloud:rightsConclusion","value":"not determined by this inventory"},
            {"name":"goreecloud:externalRuntime","value":"runc 1.6.0 separately installed and pinned; not distributed"}
        ]},
        "components":components,
        "dependencies":[{"ref":rootref,"dependsOn":[x["bom-ref"] for x in libs]}],
        "properties":[{"name":"goreecloud:buildGraph:firstParty","value":json.dumps(first,separators=(",",":"))},
                      {"name":"goreecloud:buildGraph:stdlib","value":json.dumps(std,separators=(",",":"))},
                      {"name":"goreecloud:buildGraph:vendors","value":json.dumps(vendors,sort_keys=True,separators=(",",":"))}]
    }

def prepare(repo, dist, commit, pin, manifest_pin, output):
    m.require(os.geteuid()!=0 and os.uname().sysname=="Linux" and os.uname().machine=="x86_64",
              "unprivileged Linux amd64 required")
    repo = Path(repo).resolve(strict=True)
    dist = m.private_dir(dist)
    output = Path(output)
    m.private_dir(output.parent)
    m.require(output.is_absolute() and output.parent != dist and dist not in output.parents,
              "separate private output required")
    m.require(re.fullmatch("[a-f0-9]{64}",manifest_pin) is not None,"independent manifest pin required")
    m.identity(commit,pin,PROFILE)
    manifest = m.bounded(dist/m.MANIFEST,16384)
    m.require(m.digest(manifest)==manifest_pin,"manifest pin mismatch")
    m.require(set(p.name for p in dist.iterdir())==set(m.profile_files(PROFILE))|{m.MANIFEST},
              "exact unsigned qualification directory required")
    payloads = {n:m.bounded(dist/n) for n in m.profile_files(PROFILE)}
    m.check_payloads(payloads,pin,commit,PROFILE)
    expected=m.identity(commit,pin,PROFILE)
    expected["files"]={n:{"sha256":m.digest(b),"bytes":len(b)} for n,b in payloads.items()}
    m.require(manifest==m.canonical(expected),"manifest content mismatch")
    outer=m.fixed_archive(payloads[m.archive_name(PROFILE)],
                          ("DISTRIBUTION-SHA256SUMS","GO-LICENSE","GO-PATENTS",m.archive_name(PROFILE).replace("-with-notices.tar.gz",".tar.gz")))
    inner=m.fixed_archive(outer[m.archive_name(PROFILE).replace("-with-notices.tar.gz",".tar.gz")],
                          ("BUILD-INFO","LICENSE","SHA256SUMS","gcontainers"))
    go=shutil.which("go")
    m.require(go is not None,"reviewed Go toolchain required")
    env={"PATH":"/usr/bin:/bin","HOME":os.environ["HOME"],"GOENV":"off","GOTOOLCHAIN":"local",
         "GOPROXY":"off","GOSUMDB":"off","GOFLAGS":"","CGO_ENABLED":"0","GOOS":"linux","GOARCH":"amd64",
         "GOAMD64":"v1","GOMAXPROCS":"1","LC_ALL":"C"}
    m.require(run([go,"version"],repo,env).strip()==b"go version go1.27.4 linux/amd64","wrong toolchain")
    goroot = run([go,"env","GOROOT"],repo,env).decode().strip()
    run(["/usr/bin/python3","-I","-B",str(Path(__file__).with_name("prepare-go-security-trial.py")),
         "check-legacy","--goroot",goroot],repo,env)
    m.require(run(["/usr/bin/git","rev-parse",commit+"^{commit}"],repo,env).decode().strip()==commit,"wrong source")
    raw=run(["/usr/bin/git","archive","--format=tar",commit,"go.mod","cmd","internal","LICENSE"],repo,env)
    m.require(len(raw)<=32*1024*1024,"source archive exceeds bound")
    with tempfile.TemporaryDirectory(prefix="gc-native-sbom-") as tmp:
        root=Path(tmp)
        with tarfile.open(fileobj=io.BytesIO(raw),mode="r:") as tar:
            for member in tar.getmembers():
                m.require(member.isfile() or member.isdir(),"unexpected source archive member")
            tar.extractall(root,filter="data")
        m.require((root/"LICENSE").read_bytes()==inner["LICENSE"],"source license mismatch")
        modules=run([go,"list","-m","-f","{{.Path}} {{.Version}}","all"],root,env).decode().strip()
        m.require(modules==ROOT,"unreviewed external module")
        rows=run([go,"list","-deps","-tags","gc_native_qualification","-f","{{.ImportPath}}","./cmd/gcontainers"],root,env).decode().splitlines()
        m.require(len(rows)==len(set(rows)),"duplicate package import")
        first,std,vendors=graph(rows)
        # Independent rebuild of exactly the reviewed archive source; do not execute it.
        binary=root/"rebuilt"
        run([go,"build","-tags","gc_native_qualification","-trimpath","-buildvcs=false","-o",str(binary),"./cmd/gcontainers"],root,env)
        m.require(binary.read_bytes()==inner["gcontainers"],"rebuild differs from distributed binary")
        elf=run(["/usr/bin/readelf","-h","-l",str(binary)],root,env).decode()
        m.require("ELF64" in elf and "Advanced Micro Devices X86-64" in elf and "INTERP" not in elf and "DYNAMIC" not in elf,
                  "static amd64 executable required")
    result=document(commit,pin,manifest,payloads,inner["gcontainers"],first,std,vendors,m.digest(inner["LICENSE"]))
    m.write_new(output,m.canonical(result))
    print("PASS exact binary rebuild, static ELF, notices and artifact-specific SBOM")
    print("SBOM SHA256:",m.digest(m.canonical(result)))
    print("Build graph:",len(first),"first-party,",len(std),"stdlib,",sum(map(len,vendors.values())),"vendored packages")

def main():
    os.umask(0o077)
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("repo","distribution","source-commit","archive-sha256","manifest-sha256","output"):
        p.add_argument("--"+n,required=True)
    a=p.parse_args()
    try:
        prepare(a.repo,a.distribution,a.source_commit,a.archive_sha256,a.manifest_sha256,a.output)
    except (ValueError,OSError,EOFError,tarfile.TarError,subprocess.SubprocessError):
        raise SystemExit("SBOM operation refused; preserve evidence.") from None

if __name__=="__main__":
    main()

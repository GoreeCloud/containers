#!/usr/bin/env python3
"""Build and inventory a patch-bound native qualification trial, not a release."""
import argparse
import gzip
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import struct
import tarfile

def load(name, file):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(file))
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj

p = load("trial", "prepare-go-security-trial.py")
s = load("inventory", "native-distribution-sbom.py")
m = p.m
PROFILE = "bounded-native-security-trial"
VERSION = "0.1.0-rc.2"
TOOLCHAIN = "go1.27.4+gc-security-trial.1"
FINAL_PROFILE = "bounded-native-final-qualification"
FINAL_SCOPE = "docs/FINAL-NATIVE-SCOPE.md"
def profile_config(final):
    if final:
        return "0.1.0", FINAL_PROFILE, "gc_native_final_qualification"
    return VERSION, PROFILE, "gc_native_qualification"

def hexpin(value, n=64):
    m.require(re.fullmatch("[a-f0-9]{%d}" % n, value) is not None,
              "independent exact pin required")
    return value

def unpack_source(raw, dest, commit):
    # The exact archive hash is checked before calling this function.
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:
        plain = stream.read(32 * 1024 * 1024 + 1)
    m.require(len(plain) <= 32 * 1024 * 1024, "source archive bound")
    with tarfile.open(fileobj=io.BytesIO(plain), mode="r:") as tar:
        m.require(tar.pax_headers.get("comment") == commit, "source archive commit mismatch")
        names = set()
        members = tar.getmembers()
        m.require(len(members) < 10000, "source member bound")
        for item in members:
            path = PurePosixPath(item.name)
            m.require(not path.is_absolute() and ".." not in path.parts and
                      path.parts and str(path) == item.name and item.name not in names and
                      (path.parts[0] in {"cmd", "internal", "scripts", "go.mod", "LICENSE"} or
                       item.name in {"docs", FINAL_SCOPE}) and
                      (item.isfile() or item.isdir()), "unsafe source archive")
            names.add(item.name)
        tar.extractall(dest, filter="data")

def static_elf(raw):
    m.require(len(raw) >= 64 and raw[:7] == b"\x7fELF\x02\x01\x01",
              "ELF64 little-endian required")
    kind, machine, version, entry, phoff, _, _, ehsize, phsize, count, _, _, _ = struct.unpack_from(
        "<HHIQQQIHHHHHH", raw, 16)
    m.require(kind == 2 and machine == 62 and version == 1 and ehsize == 64
              and phsize == 56 and 0 < count <= 128 and phoff >= 64
              and phoff + count * phsize <= len(raw), "invalid executable header")
    loads = []
    for i in range(count):
        typ, flags, offset, va, _, filesz, memsz, _ = struct.unpack_from(
            "<IIQQQQQQ", raw, phoff + i * phsize)
        m.require(typ not in (2, 3), "dynamic or interpreter segment refused")
        m.require(offset <= len(raw) and filesz <= len(raw) - offset,
                  "program segment outside binary")
        if typ == 1:
            m.require(filesz <= memsz, "invalid load size")
            loads.append((flags, va, filesz))
    m.require(any(flags & 1 and va <= entry < va + filesz for flags, va, filesz in loads),
              "entrypoint outside executable file-backed load")


def metadata(commit, source_pin, binary_pin, marker, graph, payloads, final=False):
    version, profile, _ = profile_config(final)
    if final:
        m.require("FINAL-NATIVE-SCOPE.md" in payloads, "missing final scope")
    first, std, vendors = graph
    m.require(marker["profile"] == TOOLCHAIN and marker["releaseAuthorized"] is False,
              "trial provenance required")
    m.require(set(marker["sourcePatches"]) == set(p.PATCHES), "patch coverage mismatch")
    for name, (before, after) in p.PATCHES.items():
        m.require(marker["sourcePatches"][name] == {"beforeSHA256": before, "afterSHA256": after},
                  "patch pin mismatch")
    m.require(m.digest(payloads["gcontainers"]) == binary_pin, "binary pin mismatch")
    m.require(payloads["GC-SECURITY-TRIAL.json"] == m.canonical(marker), "marker mismatch")
    root = "application:gcontainers"
    modules = [{"type":"library", "bom-ref":"module:golang.org/x/"+n,
                "name":"golang.org/x/"+n, "version":v,
                "licenses":[{"license":{"id":"BSD-3-Clause"}}],
                "properties":[{"name":"goreecloud:sourceOverlay",
                               "value":json.dumps({k:v for k,v in marker["sourcePatches"].items()
                                                    if k.startswith(n+"/")},sort_keys=True,separators=(",",":"))}]}
               for n,v in sorted(m.MODULES.items())]
    libs = [{"type":"library","bom-ref":"toolchain:stdlib","name":"Go standard library",
             "version":"1.27.4","licenses":[{"license":{"id":"BSD-3-Clause"}}],
             "properties":[{"name":"goreecloud:patchedToolchain","value":TOOLCHAIN}]}] + modules
    files = [{"type":"file","bom-ref":"file:"+n,"name":n,"hashes":s.hashref(raw)}
             for n,raw in sorted(payloads.items())]
    bom = {"bomFormat":"CycloneDX","specVersion":"1.5","version":1,
           "metadata":{"component":{"type":"application","bom-ref":root,"name":"gcontainers",
                                    "version":version,"hashes":s.hashref(payloads["gcontainers"]),
                                    "licenses":[{"license":{"id":"MIT"}}]},
                       "properties":[
                           {"name":"goreecloud:sourceCommit","value":commit},
                           {"name":"goreecloud:sourceArchiveSHA256","value":source_pin},
                           {"name":"goreecloud:profile","value":profile},
                           {"name":"goreecloud:toolchainReceiptSHA256",
                            "value":m.digest(payloads["GC-SECURITY-TRIAL.json"])},
                           {"name":"goreecloud:releaseAuthorized","value":"false"},
                           {"name":"goreecloud:scope","value":"exact trial executable and notices; conservative package graph, not linked reachability"},
                           {"name":"goreecloud:externalRuntime","value":"separate pinned runc 1.6.0; not distributed"},
                           {"name":"goreecloud:rightsConclusion","value":"not determined"}]},
           "components":libs+files,
           "dependencies":[{"ref":root,"dependsOn":[v["bom-ref"] for v in libs]}],
           "properties":[{"name":"goreecloud:buildGraph:"+n,
                          "value":json.dumps(v,sort_keys=True,separators=(",",":"))}
                         for n,v in (("firstParty",first),("stdlib",std),("vendors",vendors))]}
    return m.canonical(bom)

def build(a):
    m.require(os.geteuid()!=0 and os.uname().sysname=="Linux" and os.uname().machine=="x86_64",
              "unprivileged Linux amd64 required")
    root = m.private_dir(a.output)
    m.require(not any(root.iterdir()), "new empty trial output required")
    version, profile, tag = profile_config(a.final_version_candidate)
    commit, source_pin, binary_pin = hexpin(a.source_commit,40), hexpin(a.source_sha256), hexpin(a.binary_sha256)
    raw = p.checked(m.bounded(a.source_archive, 32*1024*1024), source_pin)
    src = root/"source"
    src.mkdir(mode=0o700)
    unpack_source(raw, src, commit)
    tool = root/"toolchain"
    tool.mkdir(mode=0o700)
    p.prepare(str(tool),a.base_archive,a.net_archive,a.text_archive)
    go = str(tool/"go/bin/go")
    env = {"PATH":str(tool/"go/bin")+":/usr/bin:/bin","HOME":os.environ["HOME"],
           "GOROOT":str(tool/"go"),"GOCACHE":str(root/"cache"),"GOENV":"off",
           "GOTOOLCHAIN":"local","GOPROXY":"off","GOSUMDB":"off","GOFLAGS":"",
           "CGO_ENABLED":"0","GOOS":"linux","GOARCH":"amd64","GOAMD64":"v1",
           "GOMAXPROCS":"2","GOWORK":"off","LC_ALL":"C"}
    m.require(s.run([go,"version"],src,env).strip()==b"go version go1.27.4 linux/amd64",
              "base compiler mismatch")
    m.require(s.run([go,"list","-m","-f","{{.Path}} {{.Version}}","all"],src,env).decode().strip()==s.ROOT,
              "unreviewed external module")
    rows=s.run([go,"list","-deps","-tags",tag,"-f","{{.ImportPath}}","./cmd/gcontainers"],src,env).decode().splitlines()
    m.require(len(rows)==len(set(rows)),"duplicate package import")
    graph=s.graph(rows)
    binary=root/"rebuilt"
    s.run([go,"build","-tags",tag,"-trimpath","-buildvcs=false",
           "-o",str(binary),"./cmd/gcontainers"],src,env)
    exe=p.checked(m.bounded(binary),binary_pin)
    static_elf(exe)
    # Do not execute the rebuilt binary; exact independent bytes are required.
    go_root=tool/"go"
    vendor=go_root/"src/vendor/golang.org/x"
    marker_raw=m.bounded(go_root/p.MARKER,16384)
    marker=json.loads(marker_raw)
    payloads={"gcontainers":exe,"LICENSE":m.bounded(src/"LICENSE",16384),
              p.MARKER:marker_raw}
    for name,pin in m.NOTICE_PINS.items():
        payloads["Go-"+name]=p.checked((go_root/name).read_bytes(),pin)
        for n in m.MODULES:
            payloads["Go-vendor-"+n+"-"+name]=p.checked((vendor/n/name).read_bytes(),pin)
    if a.final_version_candidate:
        scope=m.bounded(src/FINAL_SCOPE,16384)
        m.require(b"0.1.0" in scope and b"NOT release authorization" in scope, "invalid scope record")
        payloads["FINAL-NATIVE-SCOPE.md"]=scope
    payloads["SBOM.cdx.json"]=metadata(commit,source_pin,binary_pin,marker,graph,payloads,a.final_version_candidate)
    manifest={"schema":1,"project":"GoreeCloud/containers","channel":"qualification",
              "version":version,"profile":profile,"target":"linux-amd64",
              "sourceCommit":commit,"sourceArchiveSHA256":source_pin,
              "toolchain":TOOLCHAIN,"releaseAuthorized":False,
              "files":{n:{"sha256":m.digest(b),"bytes":len(b)} for n,b in sorted(payloads.items())}}
    out=root/"unsigned-trial"
    out.mkdir(mode=0o700)
    for name,b in payloads.items():
        m.write_new(out/name,b)
    m.write_new(out/"TRIAL-MANIFEST.json",m.canonical(manifest))
    # The output is deliberately not installable by the legacy verifier.
    print("PASS independent patched binary, static ELF, patch-aware SBOM and unsigned trial manifest")
    print("Executable SHA256:",binary_pin)
    print("SBOM SHA256:",m.digest(payloads["SBOM.cdx.json"]))
    print("Trial manifest SHA256:",m.digest(m.canonical(manifest)))

def main():
    os.umask(0o077)
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("output","source-commit","source-sha256","binary-sha256","source-archive",
                 "base-archive","net-archive","text-archive"):
        parser.add_argument("--"+name,required=True)
    parser.add_argument("--final-version-candidate",action="store_true")
    try:
        build(parser.parse_args())
    except (ValueError,OSError,EOFError,KeyError,tarfile.TarError,subprocess.SubprocessError):
        raise SystemExit("Patched native trial inventory refused; preserve evidence.") from None

if __name__=="__main__":
    main()

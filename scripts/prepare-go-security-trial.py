#!/usr/bin/env python3
"""Prepare an isolated, pinned Go security trial. Never install, package or sign."""
import argparse
import importlib.util
import io
import os
from pathlib import Path, PurePosixPath
import tarfile
import zipfile

spec = importlib.util.spec_from_file_location(
    "manifest", Path(__file__).with_name("release-manifest.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

BASE = "7226736c2339719cda28fbf3a54d71aa63bcefe376e98cef00034268dab24840"
UPSTREAM = {
    "net": ("v0.56.0", "bbc975b3ec9cd86892cfc515badc125657e135c00162d0da5de33f6d07930464",
            "h1:Rw8j/hFzGvJUZwNBXnAtf5sVDVt+65SK2C7IxCxZt5o="),
    "text": ("v0.39.0", "cbfa33111dfa6cbafef63103b82c544d35df425824ac94ea19629a12bdbf0523",
             "h1:UbZz4pLOvn600D6Oh6GGEI6VAmndrEBLv8/6BEXzyus="),
}
PATCHES = {
    "net/dns/dnsmessage/svcb.go": (
        "2a6051c720262a3ebb63c191f6886dd26b5b049a823345a4c15586395f69b4f2",
        "689afdde7dc631b9a39285e8dd7e7cd667572c2be8e1b60cd13fae77fc8fcb75"),
    "text/unicode/norm/forminfo.go": (
        "fceb28bef5efec8347536a89018e906f607a70a91051d9360b3656867efe2d9e",
        "844dadc7a0dc991a4b87a195699476a90655292d302abe2d2f7ddff5968f74bc"),
    "text/unicode/norm/iter.go": (
        "16a40d326f9b37c5430a18894f718007728ce8324afb08d8c0a17ce7289714b0",
        "4d580123776d78ff862131bd8c99fa5758f3cb70530619edc80ed4ee173cd83a"),
    "text/unicode/norm/normalize.go": (
        "b9e7aeff51e6cb036ff4e8c6255410e7068c112e329a137d333e639f63c4a8ab",
        "9e4fdc543d3b7aabf046ead80f2ef60746f579a7a4691c3c7d6bf69f4c4fa713"),
}
MARKER = "GC-SECURITY-TRIAL.json"


def checked(raw, expected):
    m.require(m.digest(raw) == expected, "source pin mismatch")
    return raw


def legacy_check(goroot):
    base = Path(goroot).resolve(strict=True)
    m.require(not (base / MARKER).exists(), "security trial is not a legacy toolchain")
    for path, (old, _) in PATCHES.items():
        checked((base / "src/vendor/golang.org/x" / path).read_bytes(), old)


def upstream_files(module, archive):
    version, pin, _ = UPSTREAM[module]
    raw = checked(m.bounded(archive, 100_000_000), pin)
    prefix = "golang.org/x/" + module + "@" + version + "/"
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        m.require(len(z.namelist()) == len(set(z.namelist())), "duplicate archive names")
        def entry(name, expected):
            item = z.getinfo(prefix + name)
            m.require(not item.is_dir() and 0 < item.file_size <= 1_000_000,
                      "unsafe source member")
            return checked(z.read(item), expected)
        notices = {name: entry(name, pin) for name, pin in m.NOTICE_PINS.items()}
        sources = {path: entry(path.split("/", 1)[1], new)
                   for path, (_, new) in PATCHES.items() if path.startswith(module + "/")}
    return notices, sources


def prepare(output, base_archive, net_archive, text_archive):
    m.require(os.geteuid() != 0, "owner-local nonroot trial required")
    out = m.private_dir(output)
    m.require(not any(out.iterdir()), "new empty output directory required")
    raw = checked(m.bounded(base_archive, 100_000_000), BASE)
    inputs = {name: upstream_files(name, archive) for name, archive in
              (("net", net_archive), ("text", text_archive))}
    # Validate all archive paths and member types before extracting.
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tar:
        members = tar.getmembers()
        m.require(0 < len(members) < 40000 and
                  sum(member.size for member in members) < 700_000_000, "archive bounds")
        names = set()
        for item in members:
            p = PurePosixPath(item.name)
            m.require(not p.is_absolute() and p.parts and p.parts[0] == "go"
                      and ".." not in p.parts and str(p) == item.name
                      and item.name not in names and (item.isfile() or item.isdir()),
                      "unsafe archive member")
            names.add(item.name)
        tar.extractall(out, filter="data")
    root = out / "go"
    legacy_check(root)
    vendor = root / "src/vendor/golang.org/x"
    for module, (notices, sources) in inputs.items():
        for name, raw in notices.items():
            m.require((vendor / module / name).read_bytes() == raw, "notice mismatch")
        for path, raw in sources.items():
            target = vendor / path
            checked(target.read_bytes(), PATCHES[path][0])
            target.write_bytes(raw)
            checked(target.read_bytes(), PATCHES[path][1])
    receipt = {
        "profile": "go1.27.4+gc-security-trial.1", "releaseAuthorized": False,
        "baseArchiveSHA256": BASE,
        "upstream": {n: {"version": v, "zipSHA256": h, "verifiedModuleSum": s}
                     for n, (v, h, s) in UPSTREAM.items()},
        "sourcePatches": {n: {"beforeSHA256": a, "afterSHA256": b}
                          for n, (a, b) in PATCHES.items()},
        "noticePins": m.NOTICE_PINS,
    }
    m.write_new(root / MARKER, m.canonical(receipt))
    print("PASS isolated pinned security trial; NOT release authorized")


def main():
    os.umask(0o077)
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="action", required=True)
    legacy = sub.add_parser("check-legacy")
    legacy.add_argument("--goroot", required=True)
    trial = sub.add_parser("prepare")
    for n in ("output", "base-archive", "net-archive", "text-archive"):
        trial.add_argument("--" + n, required=True)
    a = p.parse_args()
    try:
        if a.action == "check-legacy":
            legacy_check(a.goroot)
            print("PASS legacy Go source pins")
        else:
            prepare(a.output, a.base_archive, a.net_archive, a.text_archive)
    except (ValueError, OSError, EOFError, KeyError, tarfile.TarError, zipfile.BadZipFile):
        raise SystemExit("Go toolchain trial refused; preserve evidence.") from None


if __name__ == "__main__":
    main()

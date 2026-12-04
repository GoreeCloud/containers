#!/usr/bin/env python3
"""Offline restricted RC manifest preparation and SSH signature verification.

Uses the GoreeCloud CLI-ADM release pattern (MIT, qualification/release/package.py
at 98cfc8798de42e91978e0e48f1bdbf216db26b62). No signing, installation or publish.
Trusted owner-private directories and independently pinned trust are required.
"""
import argparse
import hashlib
import gzip
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import tarfile

NAMESPACE = "goreecloud-containers-release-v1"
PROFILES = {"restricted-qualification": "0.1.0-rc.1", "bounded-native-qualification": "0.1.0-rc.2"}
DEFAULT_PROFILE = "restricted-qualification"


def archive_name(profile):
    if profile not in PROFILES:
        raise ValueError("unsupported qualification profile")
    return "gcontainers-" + PROFILES[profile] + "-linux-amd64-with-notices.tar.gz"


ARCHIVE = archive_name(DEFAULT_PROFILE)
MANIFEST = "MANIFEST.json"
MODULES = {
    "crypto": "v0.52.1-0.20260526024921-9beb694f9766",
    "net": "v0.55.1-0.20260731170536-c1d18010be90",
    "sys": "v0.45.0",
    "text": "v0.37.0",
}
NOTICE_PINS = {
    "LICENSE": "911f8f5782931320f5b8d1160a76365b83aea6447ee6c04fa6d5591467db9dad",
    "PATENTS": "96f408bfae65bf137fc2525d3ecb030271c50c1e90799f87abf8846d8dd505cc",
}
NOTICE_FILES = ("DEPENDENCIES.json",) + tuple(
    "Go-vendor-" + module + "-" + name
    for module in MODULES for name in NOTICE_PINS
)



def profile_files(profile):
    return (archive_name(profile),) + NOTICE_FILES


FILES = profile_files(DEFAULT_PROFILE)


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(obj):
    return (json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode()


def private_dir(path):
    p = Path(path)
    require(p.is_absolute() and p.resolve(strict=True) == p, "canonical directory required")
    s = p.stat()
    require(stat.S_ISDIR(s.st_mode) and s.st_uid == os.getuid() and stat.S_IMODE(s.st_mode) == 0o700,
            "owner-private directory required")
    return p


def bounded(path, limit=64 * 1024 * 1024):
    path = Path(path)
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and
            before.st_uid == os.getuid() and not before.st_mode & 0o022 and
            0 < before.st_size <= limit, "unsafe input")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC), "rb") as f:
        opened = os.fstat(f.fileno())
        raw = f.read(limit + 1)
        after = os.fstat(f.fileno())
    current = path.lstat()
    require(len(raw) == before.st_size and all(
        os.path.samestat(before, s) and s.st_ctime_ns == before.st_ctime_ns and
        s.st_size == before.st_size and s.st_mode == before.st_mode and s.st_nlink == 1
        for s in (opened, after, current)), "input changed")
    return raw


def write_new(path, raw):
    with path.open("xb") as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())


def identity(commit, archive_pin, profile=DEFAULT_PROFILE):
    archive_name(profile)
    require(re.fullmatch("[0-9a-f]{40}", commit) is not None, "exact source required")
    require(re.fullmatch("[0-9a-f]{64}", archive_pin) is not None, "independent archive pin required")
    return {"schema": 1, "project": "GoreeCloud/containers", "channel": "qualification",
            "version": PROFILES[profile], "profile": profile,
            "target": "linux-amd64", "sourceCommit": commit, "toolchain": "go1.27.4",
            "archiveSHA256": archive_pin, "releaseAuthorized": False}


def deps():
    return canonical({"schema": 1, "toolchain": "go1.27.4",
                      "externalGoModules": [], "toolchainVendorModules": MODULES,
                      "scope": "restricted CLI dependency inventory; not a full system SBOM"})


def fixed_archive(raw, names):
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:
        plain = stream.read(64 * 1024 * 1024 + 1)
    require(len(plain) <= 64 * 1024 * 1024, "expanded archive exceeds bound")
    result = {}
    with tarfile.open(fileobj=io.BytesIO(plain), mode="r:") as tar:
        for member in tar:
            require(member.isfile() and member.name in names and member.name not in result
                    and 0 < member.size <= 64 * 1024 * 1024, "unexpected archive entry")
            result[member.name] = tar.extractfile(member).read()
        end = tar.offset
    require(set(result) == set(names) and not plain[end:].strip(b"\0"), "archive schema mismatch")
    return result


def check_archive(raw, commit, profile=DEFAULT_PROFILE):
    inner_name = archive_name(profile).replace("-with-notices.tar.gz", ".tar.gz")
    outer = fixed_archive(raw, ("DISTRIBUTION-SHA256SUMS", "GO-LICENSE", "GO-PATENTS", inner_name))
    for name in NOTICE_PINS:
        require(digest(outer["GO-" + name]) == NOTICE_PINS[name], "Go notice mismatch")
    sums = "".join(digest(outer[n]) + "  " + n + "\n"
                   for n in ("GO-LICENSE", "GO-PATENTS", inner_name)).encode()
    require(outer["DISTRIBUTION-SHA256SUMS"] == sums, "outer checksum mismatch")
    inner = fixed_archive(outer[inner_name], ("BUILD-INFO", "LICENSE", "SHA256SUMS", "gcontainers"))
    info = ("sourceCommit=" + commit + "\nversion=" + PROFILES[profile] + "\ntarget=linux/amd64\n"
            "toolchain=go1.27.4\nreleaseAuthorized=false\nprovenanceVerified=false\n"
            "profile=" + profile + "\n").encode()
    require(inner["BUILD-INFO"] == info, "embedded source/profile mismatch")
    sums = "".join(digest(inner[n]) + "  " + n + "\n"
                   for n in ("BUILD-INFO", "LICENSE", "gcontainers")).encode()
    require(inner["SHA256SUMS"] == sums, "inner checksum mismatch")
    require(inner["gcontainers"].startswith(b"\x7fELF"), "ELF binary required")


def check_payloads(payloads, pin, commit, profile=DEFAULT_PROFILE):
    name = archive_name(profile)
    require(set(payloads) == set(profile_files(profile)), "incorrect distribution contents")
    require(digest(payloads[name]) == pin, "archive pin mismatch")
    check_archive(payloads[name], commit, profile)
    require(payloads["DEPENDENCIES.json"] == deps(), "dependency inventory mismatch")
    for mod in MODULES:
        for name, expected in NOTICE_PINS.items():
            require(digest(payloads["Go-vendor-" + mod + "-" + name]) == expected, "notice pin mismatch")


def prepare(directory, archive, commit, pin, goroot, profile=DEFAULT_PROFILE):
    root = private_dir(directory)
    require(not any(root.iterdir()), "new empty output directory required")
    base = Path(goroot).resolve(strict=True) / "src/vendor"
    modules = (base / "modules.txt").read_text(encoding="utf-8").splitlines()
    payloads = {archive_name(profile): bounded(archive), "DEPENDENCIES.json": deps()}
    for mod, version in MODULES.items():
        require("# golang.org/x/" + mod + " " + version in modules, "toolchain vendor revision mismatch")
        for name in NOTICE_PINS:
            # Public reviewed toolchain notices, not secrets or mutable user files.
            payloads["Go-vendor-" + mod + "-" + name] = (base / "golang.org/x" / mod / name).read_bytes()
    check_payloads(payloads, pin, commit, profile)
    obj = identity(commit, pin, profile)
    obj["files"] = {name: {"sha256": digest(raw), "bytes": len(raw)} for name, raw in payloads.items()}
    for name, raw in payloads.items():
        write_new(root / name, raw)
    write_new(root / MANIFEST, canonical(obj))
    print("UNSIGNED qualification manifest prepared; owner signature required")


def verify(directory, trust, trust_pin, principal, commit, pin, profile=DEFAULT_PROFILE):
    root = private_dir(directory)
    trust = Path(trust)
    private_dir(trust.parent)
    require(trust.is_absolute() and trust.parent != root and root not in trust.parents,
            "independent trust location required")
    require(re.fullmatch("[A-Za-z0-9._@-]{1,128}", principal) is not None, "invalid principal")
    require(re.fullmatch("[0-9a-f]{64}", trust_pin) is not None, "independent trust pin required")
    require({p.name for p in root.iterdir()} == set(profile_files(profile)) | {MANIFEST, MANIFEST + ".sig"}, "unexpected distribution files")
    raw = bounded(root / MANIFEST, 16384)
    signature = bounded(root / (MANIFEST + ".sig"), 16384)
    allowed = bounded(trust, 16384)
    require(digest(allowed) == trust_pin, "trust pin mismatch")
    with tempfile.TemporaryDirectory(prefix="gc-containers-verify-") as tmp:
        sig = Path(tmp) / "signature"
        signers = Path(tmp) / "allowed"
        write_new(sig, signature)
        write_new(signers, allowed)
        result = subprocess.run(
            ["/usr/bin/ssh-keygen", "-Y", "verify", "-f", str(signers), "-I", principal,
             "-n", NAMESPACE, "-s", str(sig)], input=raw, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, timeout=10, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
        require(result.returncode == 0, "signature refused")
    obj = json.loads(raw)
    payloads = {name: bounded(root / name) for name in profile_files(profile)}
    check_payloads(payloads, pin, commit, profile)
    expected = identity(commit, pin, profile)
    expected["files"] = {name: {"sha256": digest(data), "bytes": len(data)} for name, data in payloads.items()}
    require(raw == canonical(expected) and obj == expected, "manifest or payload mismatch")
    print("PASS signature, independent trust/source/archive pins, notices and qualification scope")
    return payloads


def main():
    os.umask(0o077)
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="action", required=True)
    for mode in ("prepare", "verify"):
        s = sub.add_parser(mode)
        s.add_argument("--directory", required=True)
        s.add_argument("--source-commit", required=True)
        s.add_argument("--archive-sha256", required=True)
        s.add_argument("--profile", choices=tuple(PROFILES), default=DEFAULT_PROFILE)
        if mode == "prepare":
            s.add_argument("--archive", required=True)
            s.add_argument("--goroot", required=True)
        else:
            s.add_argument("--allowed-signers", required=True)
            s.add_argument("--trust-sha256", required=True)
            s.add_argument("--principal", required=True)
    a = p.parse_args()
    try:
        if a.action == "prepare":
            prepare(a.directory, a.archive, a.source_commit, a.archive_sha256, a.goroot, a.profile)
        else:
            verify(a.directory, a.allowed_signers, a.trust_sha256, a.principal, a.source_commit, a.archive_sha256, a.profile)
    except (ValueError, OSError, EOFError, tarfile.TarError, subprocess.SubprocessError):
        raise SystemExit("Release manifest operation refused; preserve evidence.") from None


if __name__ == "__main__":
    main()

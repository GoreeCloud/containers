#!/usr/bin/env python3
"""Offline, owner-local RC2 package qualification. Never execute package code."""
import argparse
import importlib.util
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import tarfile
from dataclasses import dataclass

def load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

m = load("release-manifest")
p = load("install-preview")
PROFILE = "bounded-native-qualification"
ACTIVE = "gcontainers-native-candidate"
RESERVE = ACTIVE + "-reserve"
MODES = {**p.MODES, "GO-LICENSE": 0o600, "GO-PATENTS": 0o600,
         "DEPENDENCIES.json": 0o600, **{n: 0o600 for n in m.NOTICE_FILES}}
require = p.require

@dataclass(frozen=True)
class Selection:
    directory: str
    commit: str
    archive_pin: str

def authenticate(selection, trust):
    # Consume the exact bytes returned by signature verification, not paths
    # reopened after verification. Retain all distribution notices.
    data = m.verify(selection.directory, *trust, selection.commit,
                    selection.archive_pin, PROFILE)
    inner_name = m.archive_name(PROFILE).replace("-with-notices.tar.gz", ".tar.gz")
    outer = m.fixed_archive(data[m.archive_name(PROFILE)],
                            ("DISTRIBUTION-SHA256SUMS", "GO-LICENSE", "GO-PATENTS", inner_name))
    inner = m.fixed_archive(outer[inner_name], p.FILES)
    files = {**inner, "GO-LICENSE": outer["GO-LICENSE"], "GO-PATENTS": outer["GO-PATENTS"],
             **{n: data[n] for n in m.NOTICE_FILES}}
    require(set(files) == set(MODES), "installed schema mismatch")
    return files

def modes_for(files):
    # Authentication establishes the exact fixed schema; transaction helpers
    # also reject path components even for independently authenticated schemas.
    require(all(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", n)
                for n in files) and "gcontainers" in files, "invalid generation names")
    return {n: 0o700 if n == "gcontainers" else 0o600 for n in files}


def review(fd, name, files):
    d = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
    try:
        info = os.fstat(d)
        require(info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700,
                "unsafe generation")
        require(set(os.listdir(d)) == set(files), "unexpected installed files")
        for n, mode in modes_for(files).items():
            require(p.read_private(d, n, mode) == files[n], "installed bytes mismatch")
        identity(fd, name, d)
        return d
    except BaseException:
        os.close(d)
        raise

def identity(fd, name, d):
    require(os.path.samestat(os.fstat(d), os.stat(name, dir_fd=fd, follow_symlinks=False)),
            "generation identity changed")

def publish(fd, name, files, parent):
    p.absent(fd, name)
    stage = ".gc-install-" + secrets.token_hex(16)
    os.mkdir(stage, 0o700, dir_fd=fd)
    d = os.open(stage, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
    try:
        for n, mode in modes_for(files).items():
            with os.fdopen(os.open(n, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                                   mode, dir_fd=d), "wb") as out:
                out.write(files[n])
                out.flush()
                os.fsync(out.fileno())
        os.fsync(d)
        checked = review(fd, stage, files)
        try:
            identity(fd, stage, d)
            p.check_parent(fd, parent)
            p.rename_new(fd, stage, name)
            os.fsync(fd)
            identity(fd, name, checked)
            os.close(review(fd, name, files))
        finally:
            os.close(checked)
    finally:
        os.close(d)

def retire(fd, name, files, parent):
    d = review(fd, name, files)
    retired = ".gc-retired-" + secrets.token_hex(16)
    try:
        p.check_parent(fd, parent)
        identity(fd, name, d)
        p.rename_new(fd, name, retired)
        os.fsync(fd)
        identity(fd, retired, d)
        os.close(review(fd, retired, files))
        for n in modes_for(files):
            os.unlink(n, dir_fd=d)
        os.fsync(d)
        require(not os.listdir(d), "retired generation not empty")
        identity(fd, retired, d)
        os.rmdir(retired, dir_fd=fd)
        os.fsync(fd)
    finally:
        os.close(d)

def operate(action, parent, first, trust, second=None, *, authenticator=authenticate,
            generation_identity="BUILD-INFO"):
    require(os.geteuid() != 0 and os.uname().sysname == "Linux" and os.uname().machine == "x86_64",
            "nonroot Linux amd64 required")
    require(re.fullmatch(r"gc-native-install\.[A-Za-z0-9]{8}", Path(parent).name) is not None,
            "isolated qualification parent required")
    require(action in ("install", "stage", "inspect", "inspect-pair", "exchange", "remove-reserve", "remove"),
            "unknown operation")
    paired = action in ("stage", "inspect-pair", "exchange", "remove-reserve")
    require(paired == (second is not None), "exact generation selections required")
    a = authenticator(first, trust)
    b = None
    if paired:
        require(first.commit != second.commit and first.archive_pin != second.archive_pin,
                "distinct original source and archive pins required")
        b = authenticator(second, trust)
        require(a[generation_identity] != b[generation_identity], "distinct generations required")
    # Never target either distribution or trust directory or its ancestors/descendants.
    dest = Path(parent)
    for source in [Path(first.directory), Path(trust[0]).parent] + ([Path(second.directory)] if paired else []):
        require(dest != source and dest not in source.parents and source not in dest.parents,
                "independent installation and trust/distribution required")
    fd = p.private_parent(parent)
    try:
        p.no_incomplete_operations(fd)
        if action == "install":
            p.absent(fd, RESERVE)
            publish(fd, ACTIVE, a, parent)
        elif action == "remove":
            p.absent(fd, RESERVE)
            retire(fd, ACTIVE, a, parent)
        elif action == "inspect-pair":
            # An exchange can be interrupted after the atomic rename but before
            # the receipt reaches the operator. Classify against both original
            # authenticated selections; never infer authority from disk.
            def classify(active_bytes, reserve_bytes):
                active = review(fd, ACTIVE, active_bytes)
                try:
                    reserve = review(fd, RESERVE, reserve_bytes)
                    try:
                        identity(fd, ACTIVE, active)
                        identity(fd, RESERVE, reserve)
                        p.check_parent(fd, parent)
                    finally:
                        os.close(reserve)
                finally:
                    os.close(active)
            try:
                classify(a, b)
                state = "first-active"
            except (RuntimeError, OSError):
                classify(b, a)
                state = "second-active"
            print("generationState=" + state)
        else:
            active = review(fd, ACTIVE, a)
            try:
                if action == "stage":
                    publish(fd, RESERVE, b, parent)
                    identity(fd, ACTIVE, active)
                    os.close(review(fd, ACTIVE, a))
                elif action in ("exchange", "remove-reserve"):
                    reserve = review(fd, RESERVE, b)
                    try:
                        p.check_parent(fd, parent)
                        identity(fd, ACTIVE, active)
                        identity(fd, RESERVE, reserve)
                        if action == "exchange":
                            p.rename_generation(fd, ACTIVE, RESERVE, 2)
                            os.fsync(fd)
                            identity(fd, ACTIVE, reserve)
                            identity(fd, RESERVE, active)
                            os.close(review(fd, ACTIVE, b))
                            os.close(review(fd, RESERVE, a))
                        else:
                            retire(fd, RESERVE, b, parent)
                            identity(fd, ACTIVE, active)
                            os.close(review(fd, ACTIVE, a))
                    finally:
                        os.close(reserve)
            finally:
                os.close(active)
        p.check_parent(fd, parent)
    finally:
        os.close(fd)
    print("PASS authenticated native candidate " + action)
    print("releaseAuthorized=false; runtimeDataRemoved=false")

def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("install", "stage", "inspect", "inspect-pair", "exchange", "remove-reserve", "remove"))
    parser.add_argument("--parent", required=True)
    parser.add_argument("--distribution", required=True)
    parser.add_argument("--source-commit", required=True)
    parser.add_argument("--archive-sha256", required=True)
    parser.add_argument("--allowed-signers", required=True)
    parser.add_argument("--trust-sha256", required=True)
    parser.add_argument("--principal", required=True)
    parser.add_argument("--other-distribution")
    parser.add_argument("--other-source-commit")
    parser.add_argument("--other-archive-sha256")
    args = parser.parse_args()
    try:
        other = (args.other_distribution, args.other_source_commit, args.other_archive_sha256)
        require(not any(other) or all(other), "complete second selection required")
        operate(args.action, args.parent, Selection(args.distribution, args.source_commit, args.archive_sha256),
                (args.allowed_signers, args.trust_sha256, args.principal), Selection(*other) if all(other) else None)
    except (RuntimeError, ValueError, OSError, EOFError, tarfile.TarError, subprocess.SubprocessError):
        raise SystemExit("Authenticated candidate operation refused; preserve evidence.") from None

if __name__ == "__main__":
    main()

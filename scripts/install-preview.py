#!/usr/bin/env python3
"""Private offline Linux preview package install/remove/exchange. Never run package code."""
import argparse
import ctypes
import fcntl
import gzip
import hashlib
import io
import os
import pathlib
import re
import secrets
import stat
import tarfile

MAX = 64 * 1024 * 1024
FILES = ("BUILD-INFO", "LICENSE", "SHA256SUMS", "gcontainers")
DIGEST = re.compile(r"[0-9a-f]{64}")
COMMIT = re.compile(r"[0-9a-f]{40}")
NAME = "gcontainers-preview"
RESERVE = "gcontainers-preview-reserve"
# Restrict the installed tree to these exact files, not runtime data.
MODES = {"BUILD-INFO": 0o600, "LICENSE": 0o600,
         "SHA256SUMS": 0o600, "gcontainers": 0o700}


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def private_parent(path):
    p = pathlib.Path(path)
    require(p.is_absolute() and str(p) == path and p.resolve(strict=True) == p,
            "absolute non-aliased private parent required")
    fd = os.open(p, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        require(info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700,
                "private owned parent required")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        require(os.path.samestat(info, os.lstat(p)), "parent changed")
        return fd
    except BaseException:
        os.close(fd)
        raise


def check_parent(fd, path):
    require(os.path.samestat(os.fstat(fd), os.lstat(path)), "parent changed")


def read_private(fd, name, mode, limit=MAX):
    before = os.stat(name, dir_fd=fd, follow_symlinks=False)
    require(stat.S_ISREG(before.st_mode) and before.st_uid == os.getuid()
            and before.st_nlink == 1 and stat.S_IMODE(before.st_mode) == mode
            and 0 < before.st_size <= limit, "unsafe package file")
    f = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                dir_fd=fd)
    try:
        opened = os.fstat(f)
        require(os.path.samestat(before, opened)
                and opened.st_size == before.st_size
                and opened.st_ctime_ns == before.st_ctime_ns
                and opened.st_mode == before.st_mode and opened.st_nlink == 1,
                "file changed while opening")
        with os.fdopen(f, "rb", closefd=False) as stream:
            raw = stream.read(limit + 1)
        after = os.fstat(f)
        current = os.stat(name, dir_fd=fd, follow_symlinks=False)
        require(len(raw) == before.st_size
                and all(os.path.samestat(before, x) and
                        x.st_ctime_ns == before.st_ctime_ns and
                        x.st_size == before.st_size and
                        x.st_mode == before.st_mode and x.st_nlink == 1
                        for x in (after, current)), "package file changed")
        return raw
    finally:
        os.close(f)


def package_files(archive, pin):
    path = pathlib.Path(archive)
    require(path.is_absolute() and str(path) == archive
            and path.parent.resolve(strict=True) == path.parent,
            "absolute archive path required")
    fd = private_parent(str(path.parent))
    try:
        raw = read_private(fd, path.name, 0o600)
        check_parent(fd, str(path.parent))
    finally:
        os.close(fd)
    require(DIGEST.fullmatch(pin) and digest(raw) == pin, "archive digest mismatch")
    files = {}
    # Bound decompression before the tar parser can inspect extension records.
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as compressed:
        plain = compressed.read(MAX + 256 * 1024 + 1)
    require(len(plain) <= MAX + 256 * 1024, "expanded package too large")
    offset = 0
    with tarfile.open(fileobj=io.BytesIO(plain), mode="r:") as t:
        # Read only the exact four fixed regular entries, never extract paths.
        for name in FILES:
            m = t.next()
            require(m is not None and m.name == name and m.type == tarfile.REGTYPE and
                    m.offset == offset and m.offset_data == offset + 512 and
                    not m.pax_headers and not m.sparse and
                    0 < m.size <= (MAX if name == "gcontainers" else 65536),
                    "unexpected package member")
            with t.extractfile(m) as member:
                files[name] = member.read(m.size + 1)
            require(len(files[name]) == m.size, "truncated package member")
            offset = m.offset_data + ((m.size + 511) // 512) * 512
        require(t.next() is None and len(plain) - offset >= 1024
                and not plain[offset:].strip(b"\0"), "extra package members or trailing payload")
    return files


def validate(files, commit):
    require(COMMIT.fullmatch(commit), "exact source commit required")
    info = ("sourceCommit=" + commit + "\nversion=0.1.0-dev\n"
            "target=linux/amd64\ntoolchain=go1.27.4\n"
            "releaseAuthorized=false\nprovenanceVerified=false\n").encode()
    require(files["BUILD-INFO"] == info, "not the selected preview build")
    sums = "".join(digest(files[n]) + "  " + n + "\n"
                   for n in ("BUILD-INFO", "LICENSE", "gcontainers")).encode()
    require(files["SHA256SUMS"] == sums, "package file digest mismatch")
    require(files["gcontainers"].startswith(b"\x7fELF"), "Linux ELF required")
    return digest(sums)


def rename_generation(parent, src, dst, flags):
    libc = ctypes.CDLL(None, use_errno=True)
    rename = libc.renameat2
    rename.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int,
                       ctypes.c_char_p, ctypes.c_uint)
    rename.restype = ctypes.c_int
    if rename(parent, os.fsencode(src), parent, os.fsencode(dst), flags) != 0:
        raise OSError(ctypes.get_errno(), "atomic package rename refused")


def rename_new(parent, src, dst):
    rename_generation(parent, src, dst, 1)  # RENAME_NOREPLACE


def opened_install(parent, name):
    d = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                dir_fd=parent)
    try:
        i = os.fstat(d)
        require(i.st_uid == os.getuid() and stat.S_IMODE(i.st_mode) == 0o700
                and os.path.samestat(i, os.stat(name, dir_fd=parent, follow_symlinks=False)),
                "unsafe installation directory")
        require(set(os.listdir(d)) == set(FILES), "installation contains unexpected files")
        return d
    except BaseException:
        os.close(d)
        raise


def review(parent, name, commit, pin):
    d = opened_install(parent, name)
    try:
        files = {n: read_private(d, n, MODES[n]) for n in FILES}
        require(validate(files, commit) == pin, "installation pin mismatch")
        require(set(os.listdir(d)) == set(FILES) and
                os.path.samestat(os.fstat(d), os.stat(name, dir_fd=parent, follow_symlinks=False)),
                "installation changed")
        return d
    except BaseException:
        os.close(d)
        raise


def no_incomplete_operations(fd):
    require(not any(n.startswith((".gc-install-", ".gc-retired-"))
                    for n in os.listdir(fd)), "incomplete package evidence exists")


def absent(fd, name):
    try:
        os.stat(name, dir_fd=fd, follow_symlinks=False)
    except FileNotFoundError:
        return
    raise RuntimeError("package generation already exists")


def install(parent, archive, archive_pin, commit, active=None):
    files = package_files(archive, archive_pin)
    pin = validate(files, commit)
    fd = private_parent(parent)
    try:
        name = NAME if active is None else RESERVE
        absent(fd, name)
        no_incomplete_operations(fd)
        if active is None:
            absent(fd, RESERVE)
        else:
            require(active[0] != commit and active[1] != pin,
                    "distinct package generations required")
            old = review(fd, NAME, *active)
            os.close(old)
        stage = ".gc-install-" + secrets.token_hex(16)
        os.mkdir(stage, 0o700, dir_fd=fd)
        # Preserve incomplete stage evidence; never recursively remove.
        s = os.open(stage, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                    dir_fd=fd)
        try:
            for n in FILES:
                f = os.open(n, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                            MODES[n], dir_fd=s)
                with os.fdopen(f, "wb") as out:
                    out.write(files[n])
                    out.flush()
                    os.fsync(out.fileno())
            os.fsync(s)
        finally:
            os.close(s)
        checked = review(fd, stage, commit, pin)
        try:
            check_parent(fd, parent)
            if active is not None:
                old = review(fd, NAME, *active)
                os.close(old)
            rename_new(fd, stage, name)
            os.fsync(fd)
            require(os.path.samestat(os.fstat(checked), os.stat(
                name, dir_fd=fd, follow_symlinks=False)), "published directory changed")
            again = review(fd, name, commit, pin)
            os.close(again)
            check_parent(fd, parent)
        finally:
            os.close(checked)
        print("installationSHA256=" + pin)
        print("releaseAuthorized=false")
    finally:
        os.close(fd)


def remove(parent, commit, pin):
    require(DIGEST.fullmatch(pin), "exact installation pin required")
    fd = private_parent(parent)
    try:
        absent(fd, RESERVE)
        no_incomplete_operations(fd)
        d = review(fd, NAME, commit, pin)
        retired = ".gc-retired-" + secrets.token_hex(16)
        try:
            check_parent(fd, parent)
            rename_new(fd, NAME, retired)
            os.fsync(fd)
            again = review(fd, retired, commit, pin)
            try:
                require(os.path.samestat(os.fstat(d), os.fstat(again)),
                        "retired installation changed")
                # Exact package files only; no recursive removal or data access.
                for n in FILES:
                    os.unlink(n, dir_fd=d)
                os.fsync(d)
                require(not os.listdir(d) and os.path.samestat(os.fstat(d),
                        os.stat(retired, dir_fd=fd, follow_symlinks=False)),
                        "retired directory changed")
                os.rmdir(retired, dir_fd=fd)
                os.fsync(fd)
                check_parent(fd, parent)
            finally:
                os.close(again)
        finally:
            os.close(d)
        print("previewPackageRemoved=true")
        print("runtimeDataRemoved=false")
    finally:
        os.close(fd)


def check_pair(fd, active, reserve):
    require(active[0] != reserve[0] and active[1] != reserve[1],
            "distinct package generations required")
    for commit, pin in (active, reserve):
        require(COMMIT.fullmatch(commit) and DIGEST.fullmatch(pin),
                "exact generation pins required")
    a = review(fd, NAME, *active)
    try:
        b = review(fd, RESERVE, *reserve)
        return a, b
    except BaseException:
        os.close(a)
        raise


def close_pair(pair):
    for fd in pair:
        os.close(fd)


def check_pair_identity(fd, pair):
    for name, opened in zip((NAME, RESERVE), pair):
        require(os.path.samestat(os.fstat(opened), os.stat(
            name, dir_fd=fd, follow_symlinks=False)), "generation changed")


def exchange(parent, active, reserve):
    # Explicit offline package operation only. Both complete trees survive.
    fd = private_parent(parent)
    try:
        no_incomplete_operations(fd)
        pair = check_pair(fd, active, reserve)
        try:
            check_parent(fd, parent)
            check_pair_identity(fd, pair)
            rename_generation(fd, NAME, RESERVE, 2)  # RENAME_EXCHANGE
            os.fsync(fd)
            check_pair_identity(fd, pair[::-1])
            close_pair(check_pair(fd, reserve, active))
            check_parent(fd, parent)
        finally:
            close_pair(pair)
        print("packageExchangeVerified=true")
        print("releaseAuthorized=false")
    finally:
        os.close(fd)


def inspect(parent, first, second):
    # Read-only classification against independently retained exact pins.
    fd = private_parent(parent)
    try:
        no_incomplete_operations(fd)
        try:
            pair = check_pair(fd, first, second)
            state = "first-active"
        except (RuntimeError, OSError):
            pair = check_pair(fd, second, first)
            state = "second-active"
        try:
            check_pair_identity(fd, pair)
            check_parent(fd, parent)
        finally:
            close_pair(pair)
        print("generationState=" + state)
        print("releaseAuthorized=false")
    finally:
        os.close(fd)


def retained_name(commit, pin):
    require(COMMIT.fullmatch(commit) and DIGEST.fullmatch(pin),
            "exact retained generation pins required")
    return "gcontainers-preview-retained-" + commit + "-" + pin


def retain_reserve(parent, active, reserve):
    # Preserve complete rollback evidence; no package files are deleted.
    name = retained_name(*reserve)
    fd = private_parent(parent)
    try:
        no_incomplete_operations(fd)
        absent(fd, name)
        pair = check_pair(fd, active, reserve)
        try:
            check_parent(fd, parent)
            check_pair_identity(fd, pair)
            rename_new(fd, RESERVE, name)
            os.fsync(fd)
            for n, opened, pins in ((NAME, pair[0], active), (name, pair[1], reserve)):
                again = review(fd, n, *pins)
                try:
                    require(os.path.samestat(os.fstat(again), os.fstat(opened)),
                            "retained generation changed")
                finally:
                    os.close(again)
            absent(fd, RESERVE)
            check_parent(fd, parent)
        finally:
            close_pair(pair)
        print("retainedGeneration=" + name)
        print("releaseAuthorized=false")
    finally:
        os.close(fd)


def inspect_retained(parent, active, retained):
    name = retained_name(*retained)
    require(active[0] != retained[0] and active[1] != retained[1],
            "distinct package generations required")
    fd = private_parent(parent)
    try:
        no_incomplete_operations(fd)
        a = review(fd, NAME, *active)
        try:
            b = review(fd, name, *retained)
            try:
                for n, opened in ((NAME, a), (name, b)):
                    require(os.path.samestat(os.fstat(opened), os.stat(
                        n, dir_fd=fd, follow_symlinks=False)), "generation changed")
                check_parent(fd, parent)
            finally:
                os.close(b)
        finally:
            os.close(a)
        print("retainedGenerationVerified=true")
        print("releaseAuthorized=false")
    finally:
        os.close(fd)


def main():
    require(os.geteuid() != 0 and os.uname().sysname == "Linux"
            and os.uname().machine == "x86_64", "nonroot Linux amd64 required")
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    a = sub.add_parser("install")
    a.add_argument("parent")
    a.add_argument("archive")
    a.add_argument("archive_sha256")
    a.add_argument("commit")
    b = sub.add_parser("remove")
    b.add_argument("parent")
    b.add_argument("commit")
    b.add_argument("installation_sha256")
    stage = sub.add_parser("stage-reserve")
    for name in ("parent", "archive", "archive_sha256", "commit", "active_commit", "active_pin"):
        stage.add_argument(name)
    for command in ("exchange", "inspect-generations", "retain-reserve", "inspect-retained"):
        pair = sub.add_parser(command)
        for name in ("parent", "first_commit", "first_pin", "second_commit", "second_pin"):
            pair.add_argument(name)
    args = parser.parse_args()
    if args.action == "install":
        install(args.parent, args.archive, args.archive_sha256, args.commit)
    elif args.action == "remove":
        remove(args.parent, args.commit, args.installation_sha256)
    elif args.action == "stage-reserve":
        install(args.parent, args.archive, args.archive_sha256, args.commit,
                (args.active_commit, args.active_pin))
    else:
        first = (args.first_commit, args.first_pin)
        second = (args.second_commit, args.second_pin)
        if args.action == "exchange":
            exchange(args.parent, first, second)
        elif args.action == "inspect-generations":
            inspect(args.parent, first, second)
        elif args.action == "retain-reserve":
            retain_reserve(args.parent, first, second)
        else:
            inspect_retained(args.parent, first, second)


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, tarfile.TarError, EOFError, ValueError):
        raise SystemExit("Preview package operation refused; preserve evidence.")

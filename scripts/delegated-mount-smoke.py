#!/usr/bin/env python3
"""Synthetic delegated nonroot mount test; no runtime policy change."""
import errno
import ctypes
import os
import pathlib
import pwd
import subprocess
import sys
import tempfile

PYTHON = "/usr/bin/python3"
UNSHARE = "/usr/bin/unshare"
MOUNT = "/usr/bin/mount"
UMOUNT = "/usr/bin/umount"
SCRIPT = str(pathlib.Path(__file__).resolve())
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}
DATA = b"goreecloud-delegated-storage-fixture"

if not __debug__:
    raise SystemExit("assertions required")

def allocation(path, caller):
    account = pwd.getpwuid(os.getuid()).pw_name
    rows = []
    for line in pathlib.Path(path).read_text().splitlines():
        name, start, count = line.split(":")
        start, count = int(start), int(count)
        assert start >= 65536 and count > 0 and start + count <= 2**32
        rows.append((name, start, start + count))
    own = [a for name, a, b in rows if name in (account, str(os.getuid()))]
    assert len(own) == 1 and own[0] != caller
    assert sum(a <= own[0] < b for _, a, b in rows) == 1
    return own[0]

def ns(kind):
    return os.readlink("/proc/self/ns/" + kind)

def run(*args, timeout=5):
    subprocess.run(args, check=True, timeout=timeout, env=ENV)

def child_read(phase, target, hidden):
    # Open the directory while in the namespace administrator, then
    # drop to exactly the delegated guest before opening any payload.
    fd = os.open(target, os.O_DIRECTORY | os.O_RDONLY)
    try:
        os.fchdir(fd)
        # No exec or privilege gain after the drop.
        libc=ctypes.CDLL(None,use_errno=True)
        assert libc.prctl(38,1,0,0,0)==0
        os.setresgid(1000, 1000, 1000)
        os.setresuid(1000, 1000, 1000)
        assert os.getresuid() == os.getresgid() == (1000, 1000, 1000)
        status = dict(line.split(":", 1) for line in pathlib.Path("/proc/self/status").read_text().splitlines() if ":" in line)
        assert status["NoNewPrivs"].strip()=="1"
        assert all(int(status[k], 16) == 0 for k in ("CapEff", "CapPrm", "CapInh", "CapAmb"))
        assert pathlib.Path("data").read_bytes() == DATA
        try:
            pathlib.Path(hidden).read_bytes()
            raise AssertionError("private original reachable")
        except PermissionError:
            pass
        if phase == "rw":
            with open("guest-written", "xb") as f:
                f.write(DATA)
                f.flush()
                os.fsync(f.fileno())
            os.fsync(fd)
        else:
            assert pathlib.Path("guest-written").read_bytes() == DATA
            try:
                with open("denied", "xb"):
                    raise AssertionError("read-only write succeeded")
            except OSError as e:
                assert e.errno == errno.EROFS
        print("DELEGATED_GUEST_" + phase.upper() + "_PASS", flush=True)
    finally:
        os.close(fd)

def isolated(parent_user, parent_mount, uid, gid, subuid, subgid, workspace, phase):
    assert os.geteuid() == 0 and os.getegid() == 0
    assert ns("user") != parent_user and ns("mnt") != parent_mount
    for kind, caller, sub in (("uid", uid, subuid), ("gid", gid, subgid)):
        rows = [tuple(map(int, line.split())) for line in pathlib.Path("/proc/self/" + kind + "_map").read_text().splitlines()]
        assert sorted(rows) == [(0, int(caller), 1), (1000, int(sub), 1)]
    p = pathlib.Path(workspace)
    assert p.parent == pathlib.Path("/tmp") and p.name.startswith("gc-delegated-mount-")
    assert p.resolve() == p and p.stat().st_uid == 0 and p.stat().st_mode & 0o777 == 0o700
    src, dst = p / "volume", p / "target"
    assert all(x.is_dir() and not x.is_symlink() for x in (src, dst))
    assert not list(dst.iterdir()) and phase in ("rw", "ro")
    # Only fixture-owned data: grant the mapped guest ownership in its
    # own namespace, never chmod/chown a real volume.
    os.chown(src, 1000, 1000)
    for name in ("data", "guest-written"):
        if (src / name).exists():
            os.chown(src / name, 1000, 1000)
    run(MOUNT, "--bind", str(src), str(dst))
    try:
        run(MOUNT, "-o", "remount,bind," + phase + ",nosuid,nodev,noexec", str(dst))
        rows = [line.split() for line in pathlib.Path("/proc/self/mountinfo").read_text().splitlines()]
        match = [r for r in rows if r[4] == str(dst)]
        assert len(match) == 1 and {phase, "nosuid", "nodev", "noexec"} <= set(match[0][5].split(","))
        assert not any(x.startswith(("shared:", "master:")) for x in match[0][6:match[0].index("-")])
        child = os.fork()
        if child == 0:
            try:
                child_read(phase, dst, p / "private")
            except BaseException:
                import traceback
                traceback.print_exc()
                os._exit(1)
            os._exit(0)
        _, status = os.waitpid(child, 0)
        assert status == 0
    finally:
        run(UMOUNT, str(dst))
        # Return only synthetic fixture ownership so the parent can
        # verify and clean its own temporary data without privilege.
        for name in ("data", "guest-written"):
            if (src / name).exists():
                os.chown(src / name, 0, 0)
        os.chown(src, 0, 0)
    assert not list(dst.iterdir())

def main():
    if sys.argv[1:] == ["--execute"]:
        assert os.geteuid() != 0 and sys.platform == "linux"
        uid, gid = os.getuid(), os.getgid()
        su, sg = allocation("/etc/subuid", uid), allocation("/etc/subgid", gid)
        original = (ns("user"), ns("mnt"))
        with tempfile.TemporaryDirectory(prefix="gc-delegated-mount-", dir="/tmp") as w:
            p = pathlib.Path(w)
            p.chmod(0o700)
            for name in ("volume", "target"):
                (p / name).mkdir(mode=0o700)
            (p / "volume/data").write_bytes(DATA)
            (p / "volume/data").chmod(0o600)
            (p / "private").write_bytes(b"unmounted synthetic private data")
            for phase in ("rw", "ro"):
                # Fresh namespace each time. Ownership returned after
                # each test and mapped again before the next mount.
                run(UNSHARE, "--map-root-user", "--map-users=1000:%d:1" % su,
                    "--map-groups=1000:%d:1" % sg, "--mount", "--propagation", "private",
                    "--", PYTHON, "-I", SCRIPT, "--isolated", *original,
                    str(uid), str(gid), str(su), str(sg), w, phase, timeout=20)
                assert original == (ns("user"), ns("mnt"))
                assert not list((p / "target").iterdir())
                assert (p / "volume/guest-written").read_bytes() == DATA
                assert not (p / "volume/denied").exists()
            print("DELEGATED_MOUNT_REATTACH_PASS")
    elif len(sys.argv) == 10 and sys.argv[1] == "--isolated":
        isolated(*sys.argv[2:])
    else:
        raise SystemExit("usage: delegated-mount-smoke.py --execute")

if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""First-party rootless mount experiment; never attaches a production volume."""
import errno
import os
import pathlib
import subprocess
import sys
import tempfile

PYTHON = "/usr/bin/python3"
UNSHARE = "/usr/bin/unshare"
MOUNT = "/usr/bin/mount"
UMOUNT = "/usr/bin/umount"
SCRIPT = str(pathlib.Path(__file__).resolve())
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}

if not __debug__:
    raise SystemExit("fixture requires assertions enabled")

def ns(kind):
    return os.readlink("/proc/self/ns/" + kind)

def run(*args):
    subprocess.run(args, check=True, timeout=20 if args[0] == UNSHARE else 5, env=ENV)

def mount_options(target):
    rows = [line.split() for line in pathlib.Path("/proc/self/mountinfo").read_text().splitlines()]
    matches = [r for r in rows if r[4] == str(target)]
    assert len(matches) == 1
    row = matches[0]
    assert not any(x.startswith(("shared:", "master:")) for x in row[6:row.index("-")])
    return set(row[5].split(","))

def isolated(user, mount, caller, workspace, phase):
    assert os.geteuid() == 0 and ns("user") != user and ns("mnt") != mount
    assert pathlib.Path("/proc/self/uid_map").read_text().split() == ["0", caller, "1"]
    p = pathlib.Path(workspace)
    assert p.parent == pathlib.Path("/tmp") and p.name.startswith("gc-mount-fixture-")
    assert p.resolve() == p and p.stat().st_uid == 0 and p.stat().st_mode & 0o777 == 0o700
    source, dest = p / "source", p / "target"
    assert source.is_dir() and dest.is_dir() and not source.is_symlink() and not dest.is_symlink()
    assert not list(dest.iterdir())
    assert phase in ("write", "verify")
    run(MOUNT, "--bind", str(source), str(dest))
    try:
        mode = "rw" if phase == "write" else "ro"
        run(MOUNT, "-o", "remount,bind," + mode + ",nosuid,nodev,noexec", str(dest))
        opts = mount_options(dest)
        assert {mode, "nosuid", "nodev", "noexec"} <= opts
        assert (dest / "data").read_bytes() == b"original"
        if phase == "write":
            with (dest / "committed").open("xb") as f:
                f.write(b"durable synthetic payload")
                f.flush()
                os.fsync(f.fileno())
            fd = os.open(dest, os.O_RDONLY | os.O_DIRECTORY)
            try: os.fsync(fd)
            finally: os.close(fd)
        elif phase == "verify":
            assert (dest / "committed").read_bytes() == b"durable synthetic payload"
            try:
                with (dest / "must-not-exist").open("xb"):
                    raise AssertionError("readonly mount permitted write")
            except OSError as e:
                assert e.errno == errno.EROFS
        else:
            raise AssertionError("unknown phase")
    finally:
        run(UMOUNT, str(dest))
    assert not list(dest.iterdir())
    print("PRIVATE_MOUNT_" + phase.upper() + "_PASS", flush=True)

def main():
    if sys.argv[1:] == ["--execute"]:
        assert os.geteuid() != 0 and sys.platform == "linux"
        original = (ns("user"), ns("mnt"))
        with tempfile.TemporaryDirectory(prefix="gc-mount-fixture-", dir="/tmp") as w:
            p = pathlib.Path(w)
            p.chmod(0o700)
            for name in ("source", "target"):
                (p / name).mkdir(mode=0o700)
            (p / "source/data").write_bytes(b"original")
            (p / "source/data").chmod(0o600)
            for phase in ("write", "verify"):
                run(UNSHARE, "--user", "--map-root-user", "--mount", "--propagation", "private",
                    "--", PYTHON, "-I", SCRIPT, "--isolated", *original, str(os.geteuid()), w, phase)
                assert original == (ns("user"), ns("mnt"))
                assert not list((p / "target").iterdir())
                assert not (p / "source/must-not-exist").exists()
            assert (p / "source/committed").read_bytes() == b"durable synthetic payload"
            print("PRIVATE_MOUNT_PERSISTENCE_AND_READONLY_PASS")
    elif len(sys.argv) == 7 and sys.argv[1] == "--isolated":
        isolated(*sys.argv[2:])
    else:
        raise SystemExit("usage: private-mount-smoke.py --execute")

if __name__ == "__main__":
    main()

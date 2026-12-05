#!/usr/bin/env python3
"""Read-only Debian-family native-only host census; not deployment admission."""
import json
import os
from pathlib import Path
import shutil
import re
import subprocess
import sys

MIN_AVAILABLE_KIB = 1572864
ENGINE_PACKAGES = frozenset((
    "docker.io", "docker-ce", "docker-ce-cli", "docker-ce-rootless-extras",
    "docker-compose", "docker-compose-v2", "docker-compose-plugin",
    "docker-buildx-plugin", "docker-desktop", "podman", "podman-docker",
    "podman-compose", "containerd", "containerd.io",
))
ENGINE_COMMANDS = ("docker", "docker-compose", "podman", "podman-compose", "containerd", "ctr")
RESIDUE = (
    "/run/docker.sock", "/run/podman", "/run/containerd",
    "/var/lib/docker", "/var/lib/containerd", "/var/lib/containers",
    "/etc/docker", "/etc/containerd", "/etc/containers",
    "/sys/class/net/docker0",
)
UNITS = ("docker.service", "docker.socket", "podman.service", "podman.socket",
         "podman-restart.service", "containerd.service")

def parse_packages(raw):
    result = set()
    if not raw:
        raise ValueError("empty package census")
    for line in raw.splitlines():
        parts = line.split("\t")
        if (len(parts) != 2 or not re.fullmatch(r"[uihrp][ncHUFWti][ R]", parts[0])
                or not re.fullmatch(r"[a-z0-9][a-z0-9+.-]*(?::[a-z0-9-]+)?", parts[1])):
            raise ValueError("invalid package census")
        status, name = parts
        if name.split(":", 1)[0] in ENGINE_PACKAGES and status[1] != "n":
            result.add(name.split(":", 1)[0])
    return sorted(result)

def mem_available(raw):
    rows = [line.split() for line in raw.splitlines() if line.startswith("MemAvailable:")]
    if len(rows) != 1 or len(rows[0]) != 3 or rows[0][2] != "kB" or not rows[0][1].isdigit():
        raise ValueError("invalid memory census")
    return int(rows[0][1])

def report(packages, commands, residue, units, available):
    return {
        "readOnly": True,
        "knownEnginePackageRecordsAbsent": not packages,
        "knownEngineCommandsAbsent": not commands,
        "knownEnginePackageRecords": packages,
        "knownEngineCommands": commands,
        "knownResidue": residue,
        "knownNonInactiveUnits": units,
        "knownResidueClear": not residue and not units,
        "availableMemoryKiB": available,
        "canaryMemoryGatePassed": available >= MIN_AVAILABLE_KIB,
        "canaryMinimumAvailableKiB": MIN_AVAILABLE_KIB,
        "deploymentAuthorized": False,
        "workloadExecutionVerified": False,
        "recoveryVerified": False,
    }

def query(args, user=False):
    env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}
    if user:
        runtime = "/run/user/" + str(os.getuid())
        env.update(XDG_RUNTIME_DIR=runtime,
                   DBUS_SESSION_BUS_ADDRESS="unix:path=" + runtime + "/bus")
    return subprocess.run(args, check=True, capture_output=True, text=True,
                          timeout=5, env=env).stdout

def state(path):
    try:
        path.lstat()
        return "present"
    except FileNotFoundError:
        return "absent"
    except OSError:
        return "unknown"

def parse_units(output):
    records = {}
    for block in output.strip().split("\n\n"):
        lines = [line.split("=", 1) for line in block.splitlines()]
        if len(lines) != 2 or any(len(line) != 2 for line in lines):
            raise ValueError("invalid unit census")
        values = dict(lines)
        if set(values) != {"Id", "ActiveState"} or values["Id"] in records:
            raise ValueError("invalid unit census")
        if values["ActiveState"] not in {"active", "reloading", "refreshing", "inactive",
                                             "failed", "activating", "deactivating", "maintenance"}:
            raise ValueError("unknown unit state")
        records[values["Id"]] = values["ActiveState"]
    if set(records) != set(UNITS):
        raise ValueError("incomplete unit census")
    return {name: value for name, value in records.items() if value != "inactive"}

def unit_states(user=False):
    return parse_units(query(["/usr/bin/systemctl", *(["--user"] if user else []),
                    "show", "--property=Id", "--property=ActiveState", *UNITS], user=user))

def inspect():
    packages = parse_packages(query(["/usr/bin/dpkg-query", "-W",
                                     "-f=${db:Status-Abbrev}\\t${binary:Package}\\n"]))
    commands = sorted(name for name in ENGINE_COMMANDS if shutil.which(name))
    residue = {p: s for p in RESIDUE if (s := state(Path(p))) != "absent"}
    # Emit fixed labels, not the owner's absolute home path.
    for label, p in (("userDockerStore", Path.home()/".docker"),
                     ("userContainersStore", Path.home()/".local/share/containers")):
        if (s := state(p)) != "absent":
            residue[label] = s
    units = {scope + ":" + name: value
             for scope, user in (("system", False), ("user", True))
             for name, value in unit_states(user).items()}
    available = mem_available(Path("/proc/meminfo").read_text(encoding="ascii"))
    return report(packages, commands, residue, units, available)

def self_test():
    assert parse_packages("ii \tdocker.io\nrc \tpodman:amd64\nii \trunc\nii \tbuildah\n") == ["docker.io", "podman"]
    assert parse_packages("un \tdocker.io\nii \trunc\n") == []
    def rejects(parser, samples):
        for raw in samples:
            try:
                parser(raw)
            except ValueError:
                pass
            else:
                raise AssertionError("malformed census accepted")
    rejects(parse_packages, ("", "bad", "ii \t", "xn \tdocker.io", "ii \t../docker.io"))
    assert mem_available("MemTotal: 8000000 kB\nMemAvailable: 1572864 kB\n") == MIN_AVAILABLE_KIB
    rejects(mem_available, ("", "MemAvailable: -1 kB", "MemAvailable: 1 MB"))
    units = "\n\n".join("Id="+u+"\nActiveState="+("active" if u=="docker.socket" else "inactive") for u in UNITS)
    assert parse_units(units) == {"docker.socket": "active"}
    rejects(parse_units, ("", units.split("\n\n",1)[0], units+"\n\n"+units,
                          units.replace("ActiveState=active", "ActiveState=unknown")))
    r = report([], [], {"/run/docker.sock": "present"}, {}, MIN_AVAILABLE_KIB-1)
    assert r["knownEnginePackageRecordsAbsent"] and not r["knownResidueClear"] and not r["canaryMemoryGatePassed"]
    r = report([], [], {}, {}, MIN_AVAILABLE_KIB)
    assert r["knownResidueClear"] and r["canaryMemoryGatePassed"]
    assert not r["deploymentAuthorized"] and not r["workloadExecutionVerified"]
    print("Native-only host census: synthetic tests passed")

def main():
    if sys.argv[1:] == ["--self-test"]:
        if not __debug__:
            return 2
        self_test()
        return 0
    if len(sys.argv) != 1 or sys.platform != "linux" or os.geteuid() == 0:
        return 2
    try:
        print(json.dumps(inspect(), sort_keys=True, indent=2))
    except (OSError, ValueError, subprocess.SubprocessError):
        print("Native-only host census unavailable; no acceptance conclusion", file=sys.stderr)
        return 2
    return 0

if __name__ == "__main__":
    sys.exit(main())

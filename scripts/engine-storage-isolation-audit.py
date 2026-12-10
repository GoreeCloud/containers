#!/usr/bin/env python3
"""Conventional path metadata census; never an isolation attestation."""
import itertools
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest

ENGINES = ("docker", "podman", "goreecloud")


def observe(path, kind):
    try:
        resolved = path.resolve(strict=True)
        meta = resolved.stat()
        correct_type = stat.S_ISDIR(meta.st_mode) if kind == "storage" else stat.S_ISSOCK(meta.st_mode)
        if not correct_type:
            return ("unexpected-type", None, ())
        identity = (meta.st_dev, meta.st_ino)
        ancestors = ()
        if kind == "storage":
            ancestors = tuple((m.st_dev, m.st_ino) for m in
                              (parent.stat() for parent in resolved.parents))
        state = "redirected" if resolved != path else "observed"
        if meta.st_mode & stat.S_IWOTH:
            state = "world-writable"
        return (state, identity, ancestors)
    except FileNotFoundError:
        return ("not-observed", None, ())
    except (OSError, RuntimeError):
        return ("unknown", None, ())


def audit(candidates):
    if set(candidates) != set(ENGINES):
        raise ValueError("exactly three engines required")
    entries = {}
    summary = {}
    for engine in ENGINES:
        if set(candidates[engine]) != {"storage", "socket"}:
            raise ValueError("invalid candidate categories")
        entries[engine] = {}
        summary[engine] = {}
        for kind in ("storage", "socket"):
            paths = candidates[engine][kind]
            if len(paths) > 8 or any(not p.is_absolute() for p in paths):
                raise ValueError("invalid candidate paths")
            rows = [observe(p, kind) for p in paths]
            entries[engine][kind] = rows
            summary[engine][kind] = {
                state: sum(row[0] == state for row in rows)
                for state in ("observed", "redirected", "world-writable",
                              "not-observed", "unknown", "unexpected-type")
            }
    conflicts = []
    for first, second in itertools.combinations(ENGINES, 2):
        for kind in ("storage", "socket"):
            for left, right in itertools.product(entries[first][kind], entries[second][kind]):
                a, b = left[1], right[1]
                if a is None or b is None:
                    continue
                reason = None
                if a == b:
                    reason = "same-object"
                elif kind == "storage" and (a in right[2] or b in left[2]):
                    reason = "nested-root"
                if reason:
                    finding = {"engines": [first, second], "kind": kind, "reason": reason}
                    if finding not in conflicts:
                        conflicts.append(finding)
    return {
        "schemaVersion": 1,
        "readOnly": True,
        "scope": "conventional-path-metadata-only",
        "candidateCounts": summary,
        "observedConflicts": conflicts,
        "runtimeIdentityVerified": False,
        "runtimeIsolationVerified": False,
        "hostComplianceVerified": False,
        "deploymentAuthorized": False,
        "deletionAuthorized": False,
    }


def inspect():
    home = Path.home()
    runtime = Path("/run/user") / str(os.getuid())
    return audit({
        "docker": {"storage": [Path("/var/lib/docker"), home / ".local/share/docker"],
                   "socket": [Path("/run/docker.sock"), runtime / "docker.sock"]},
        "podman": {"storage": [Path("/var/lib/containers/storage"), home / ".local/share/containers/storage"],
                   "socket": [Path("/run/podman/podman.sock"), runtime / "podman/podman.sock"]},
        "goreecloud": {"storage": [runtime / "goreecloud-containers"],
                       "socket": []},
    })


class AuditTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.paths = {engine: {"storage": [self.base / engine], "socket": []}
                      for engine in ENGINES}

    def test_missing_never_admits(self):
        report = audit(self.paths)
        self.assertEqual(report["observedConflicts"], [])
        self.assertFalse(report["runtimeIsolationVerified"])
        self.assertFalse(report["deletionAuthorized"])
        self.assertFalse(report["deploymentAuthorized"])

    def test_same_root_redirect(self):
        root = self.base / "docker"
        root.mkdir()
        (self.base / "podman").symlink_to(root, target_is_directory=True)
        report = audit(self.paths)
        self.assertEqual(report["observedConflicts"], [
            {"engines": ["docker", "podman"], "kind": "storage", "reason": "same-object"}])

    def test_nested_root(self):
        parent = self.base / "docker"
        child = parent / "podman"
        child.mkdir(parents=True)
        self.paths["podman"]["storage"] = [child]
        self.assertEqual(audit(self.paths)["observedConflicts"][0]["reason"], "nested-root")

    def test_separate_roots(self):
        for engine in ENGINES:
            (self.base / engine).mkdir()
        report = audit(self.paths)
        self.assertEqual(report["observedConflicts"], [])
        self.assertFalse(report["hostComplianceVerified"])

    def test_wrong_type_and_world_writable(self):
        (self.base / "docker").write_text("inert", encoding="utf-8")
        p = self.base / "podman"
        p.mkdir()
        p.chmod(0o777)
        report = audit(self.paths)["candidateCounts"]
        self.assertEqual(report["docker"]["storage"]["unexpected-type"], 1)
        self.assertEqual(report["podman"]["storage"]["world-writable"], 1)

    def test_same_socket(self):
        import socket
        with socket.socket(socket.AF_UNIX) as sock:
            path = self.base / "s"
            sock.bind(str(path))
            self.paths["docker"]["socket"] = [path]
            self.paths["podman"]["socket"] = [path]
            self.assertEqual(audit(self.paths)["observedConflicts"][0]["kind"], "socket")

    def test_invalid_shape(self):
        with self.assertRaises(ValueError):
            audit({"docker": self.paths["docker"]})


def main():
    if sys.argv[1:] == ["--self-test"]:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(AuditTests)
        return 0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1
    if sys.argv[1:] != ["--read-only"] or sys.platform != "linux" or os.geteuid() == 0:
        return 2
    try:
        print(json.dumps(inspect(), sort_keys=True, indent=2))
    except (OSError, ValueError, RuntimeError):
        print("Storage census unavailable; no isolation conclusion", file=sys.stderr)
        return 2
    return 1


if __name__ == "__main__":
    sys.exit(main())

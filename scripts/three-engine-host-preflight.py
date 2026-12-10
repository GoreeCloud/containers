#!/usr/bin/env python3
"""Bounded executable-presence preflight, not installation attestation."""
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest

ENGINES = ("docker", "podman", "goreecloud")


def observe(path):
    """Inspect metadata only; never execute or follow a command via PATH."""
    try:
        entry = path.lstat()
        target = path.stat()
    except FileNotFoundError:
        # Distinguish a dangling symlink from a missing candidate.
        try:
            path.lstat()
        except FileNotFoundError:
            return "not-observed", None
        except OSError:
            return "unknown", None
        return "unsafe-or-unusable", None
    except OSError:
        return "unknown", None
    identity = (target.st_dev, target.st_ino)
    if (stat.S_ISLNK(entry.st_mode) or not stat.S_ISREG(target.st_mode)
            or not target.st_mode & 0o111 or target.st_mode & 0o022
            or not os.access(path, os.X_OK)):
        return "unsafe-or-unusable", identity
    return "present-unverified", identity


def evaluate(candidates):
    if set(candidates) != set(ENGINES):
        raise ValueError("exactly three engine candidate sets required")
    states = {}
    identities = {}
    for engine in ENGINES:
        paths = candidates[engine]
        if not 1 <= len(paths) <= 4:
            raise ValueError("candidate bound exceeded")
        findings = [observe(path) for path in paths]
        identities[engine] = {identity for _, identity in findings if identity is not None}
        observed = {state for state, _ in findings}
        if "unsafe-or-unusable" in observed:
            states[engine] = "unsafe-or-unusable"
        elif "unknown" in observed:
            states[engine] = "unknown"
        elif "present-unverified" in observed:
            states[engine] = "present-unverified"
        else:
            states[engine] = "not-observed"
    aliases = []
    for i, first in enumerate(ENGINES):
        for second in ENGINES[i + 1:]:
            if identities[first] & identities[second]:
                aliases.append([first, second])
    return {
        "schemaVersion": 1,
        "readOnly": True,
        "engineExecutableObservations": states,
        "sameFileEnginePairs": aliases,
        "allThreeExecutableCandidatesPresent": (
            not aliases and all(s == "present-unverified" for s in states.values())
        ),
        "installationVerified": False,
        "runtimeIsolationVerified": False,
        "hostComplianceVerified": False,
        "deploymentAuthorized": False,
        "scope": "fixed-path-metadata-only",
    }


def inspect():
    # Private staging generations are deliberately not searched. A missing
    # candidate does not prove the engine is absent from the whole machine.
    return evaluate({
        "docker": [Path("/usr/bin/docker"), Path("/usr/local/bin/docker")],
        "podman": [Path("/usr/bin/podman"), Path("/usr/local/bin/podman")],
        "goreecloud": [Path("/usr/bin/gcontainers"), Path("/usr/local/bin/gcontainers"),
                       Path.home() / ".local/bin/gcontainers"],
    })


class PreflightTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.paths = {engine: [Path(self.tmp.name) / engine] for engine in ENGINES}

    def create(self, engine):
        path = self.paths[engine][0]
        path.write_text("inert fixture; never executed", encoding="utf-8")
        path.chmod(0o700)
        return path

    def test_missing_and_partial(self):
        self.create("docker")
        r = evaluate(self.paths)
        self.assertEqual(r["engineExecutableObservations"]["podman"], "not-observed")
        self.assertFalse(r["allThreeExecutableCandidatesPresent"])
        self.assertFalse(r["hostComplianceVerified"])

    def test_present_never_authorizes(self):
        for engine in ENGINES:
            self.create(engine)
        r = evaluate(self.paths)
        self.assertTrue(r["allThreeExecutableCandidatesPresent"])
        for key in ("installationVerified", "runtimeIsolationVerified",
                    "hostComplianceVerified", "deploymentAuthorized"):
            self.assertFalse(r[key])

    def test_hardlink_alias(self):
        docker = self.create("docker")
        os.link(docker, self.paths["podman"][0])
        self.create("goreecloud")
        r = evaluate(self.paths)
        self.assertEqual(r["sameFileEnginePairs"], [["docker", "podman"]])
        self.assertFalse(r["allThreeExecutableCandidatesPresent"])

    def test_symlink_and_writable(self):
        docker = self.create("docker")
        self.paths["podman"][0].symlink_to(docker)
        self.create("goreecloud").chmod(0o777)
        r = evaluate(self.paths)
        self.assertEqual(r["engineExecutableObservations"]["podman"], "unsafe-or-unusable")
        self.assertEqual(r["engineExecutableObservations"]["goreecloud"], "unsafe-or-unusable")
        self.assertFalse(r["allThreeExecutableCandidatesPresent"])

    def test_dangling_symlink(self):
        self.paths["docker"][0].symlink_to(Path(self.tmp.name) / "missing")
        self.assertEqual(evaluate(self.paths)["engineExecutableObservations"]["docker"],
                         "unsafe-or-unusable")

    def test_invalid_shape(self):
        with self.assertRaises(ValueError):
            evaluate({"docker": self.paths["docker"]})
        with self.assertRaises(ValueError):
            evaluate(dict(self.paths, podman=[]))


def main():
    if sys.argv[1:] == ["--self-test"]:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(PreflightTests)
        return 0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1
    if sys.argv[1:] != ["--read-only"] or sys.platform != "linux" or os.geteuid() == 0:
        return 2
    try:
        result = inspect()
    except (OSError, RuntimeError, ValueError):
        print("Host preflight unavailable; no compliance conclusion", file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True, indent=2))
    # Even full presence is not verified provisioning. Never signal admission.
    return 1


if __name__ == "__main__":
    sys.exit(main())

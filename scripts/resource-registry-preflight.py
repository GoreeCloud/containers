#!/usr/bin/env python3
"""Validate private ownership registry structure; never authenticate assignments."""
import collections
import json
import re
import sys
import unittest

MAX_BYTES = 2 * 1024 * 1024
MAX_ROWS = 10000
TOKEN = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,127}")
COMPONENT = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}/[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}")
ENGINES = ("docker", "podman", "goreecloud")
ROLES = {
    "image": {"production", "rollback", "development", "testing", "failed"},
    "container": {"production", "stopped-production", "development", "testing", "failed", "orphaned"},
}


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate field")
        result[key] = value
    return result


def token(value, pattern=TOKEN):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def validate(raw, expected_host):
    if len(raw) > MAX_BYTES or not token(expected_host):
        raise ValueError("invalid input bound or host")
    doc = json.loads(raw.decode("utf-8", errors="strict"), object_pairs_hook=unique)
    if (type(doc) is not dict or set(doc) != {"schemaVersion", "host", "assignments"}
            or type(doc["schemaVersion"]) is not int or doc["schemaVersion"] != 1
            or doc["host"] != expected_host or not isinstance(doc["assignments"], list)
            or len(doc["assignments"]) > MAX_ROWS):
        raise ValueError("invalid registry envelope")
    seen = set()
    store_engines = {}
    counts = collections.Counter()
    components = set()
    for row in doc["assignments"]:
        if type(row) is not dict or set(row) != {"engine", "store", "kind", "id", "component", "role"}:
            raise ValueError("invalid assignment fields")
        if (not all(token(row[k]) for k in ("engine", "store", "kind", "id", "role"))
                or not token(row["component"], COMPONENT)
                or row["engine"] not in ENGINES or row["kind"] not in ROLES
                or row["role"] not in ROLES[row["kind"]]):
            raise ValueError("invalid assignment value")
        identity = tuple(row[k] for k in ("engine", "store", "kind", "id"))
        if identity in seen:
            raise ValueError("duplicate resource assignment")
        if store_engines.setdefault(row["store"], row["engine"]) != row["engine"]:
            raise ValueError("store assigned to multiple engines")
        seen.add(identity)
        counts[row["engine"]] += 1
        components.add(row["component"])
    return {
        "schemaVersion": 1,
        "readOnly": True,
        "structureValid": True,
        "assignmentCount": len(seen),
        "componentCount": len(components),
        "assignmentsByEngine": {e: counts[e] for e in ENGINES},
        "ownershipAuthenticated": False,
        "inventoryComplete": False,
        "deletionAuthorized": False,
        "deploymentAuthorized": False,
    }


class RegistryTests(unittest.TestCase):
    def setUp(self):
        self.row = dict(engine="docker", store="store-a", kind="image", id="sha256:abc",
                        component="app/api", role="production")

    def check(self, rows, host="host-a"):
        return validate(json.dumps(dict(schemaVersion=1, host=host, assignments=rows)).encode(), "host-a")

    def test_valid_and_no_authority(self):
        r = self.check([self.row, dict(self.row, engine="podman", store="store-b")])
        self.assertEqual(r["assignmentCount"], 2)
        self.assertEqual(r["componentCount"], 1)
        self.assertFalse(r["ownershipAuthenticated"])
        self.assertFalse(r["deletionAuthorized"])

    def test_duplicate_and_store_alias(self):
        for rows in ([self.row, self.row], [self.row, dict(self.row, engine="podman")]):
            with self.assertRaises(ValueError):
                self.check(rows)

    def test_wrong_host_and_role(self):
        with self.assertRaises(ValueError):
            self.check([], "host-b")
        with self.assertRaises(ValueError):
            self.check([dict(self.row, role="orphaned")])

    def test_invalid_component_and_fields(self):
        for row in (dict(self.row, component="../api"), dict(self.row, secret="fixture")):
            with self.assertRaises(ValueError):
                self.check([row])

    def test_duplicate_json_key_and_size(self):
        for raw in (b'{"host":"a","host":"b"}', b" " * (MAX_BYTES + 1)):
            with self.assertRaises(ValueError):
                validate(raw, "host-a")


def main():
    if sys.argv[1:] == ["--self-test"]:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(RegistryTests)
        return 0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1
    if len(sys.argv) != 3 or sys.argv[1] != "--validate":
        return 2
    try:
        raw = sys.stdin.buffer.read(MAX_BYTES + 1)
        print(json.dumps(validate(raw, sys.argv[2]), sort_keys=True, indent=2))
    except (ValueError, TypeError, UnicodeError, RecursionError, OSError):
        print("Registry refused; no ownership decision", file=sys.stderr)
        return 2
    return 1


if __name__ == "__main__":
    sys.exit(main())

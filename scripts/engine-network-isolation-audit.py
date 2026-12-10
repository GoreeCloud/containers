#!/usr/bin/env python3
"""Evaluate normalized local host port claims; never bind or connect."""
import collections
import ipaddress
import json
import sys
import unittest

ENGINES = ("docker", "podman", "goreecloud")
MAX_BYTES = 2 * 1024 * 1024
MAX_CLAIMS = 4096


def unique(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate field")
        obj[key] = value
    return obj


def overlaps(a, b):
    # Treat IPv6 wildcard versus IPv4 as potential overlap: v6only
    # configuration is not established by this inventory.
    if a.version != b.version:
        return a.is_unspecified and a.version == 6 or b.is_unspecified and b.version == 6
    return a == b or a.is_unspecified or b.is_unspecified


def audit(raw):
    if len(raw) > MAX_BYTES:
        raise ValueError("input bound exceeded")
    doc = json.loads(raw.decode("utf-8", errors="strict"), object_pairs_hook=unique)
    if (type(doc) is not dict or set(doc) != {"schemaVersion", "claims"}
            or type(doc["schemaVersion"]) is not int or doc["schemaVersion"] != 1
            or type(doc["claims"]) is not list or len(doc["claims"]) > MAX_CLAIMS):
        raise ValueError("invalid claim envelope")
    groups = collections.defaultdict(set)
    counts = collections.Counter()
    for claim in doc["claims"]:
        if type(claim) is not dict or set(claim) != {"engine", "protocol", "address", "port"}:
            raise ValueError("invalid claim")
        e, p, a, n = (claim[k] for k in ("engine", "protocol", "address", "port"))
        if (e not in ENGINES or p not in ("tcp", "udp", "sctp") or type(n) is not int
                or not 1 <= n <= 65535 or type(a) is not str or len(a) > 64 or "%" in a):
            raise ValueError("invalid endpoint")
        address = ipaddress.ip_address(a)
        if address.version == 6 and address.ipv4_mapped is not None:
            address = address.ipv4_mapped
        groups[(p, n)].add((e, address))
        counts[e] += 1
    conflicts = collections.Counter()
    for group in groups.values():
        for i, first in enumerate(ENGINES):
            left = [addr for engine, addr in group if engine == first]
            for second in ENGINES[i + 1:]:
                right = [addr for engine, addr in group if engine == second]
                if any(overlaps(a, b) for a in left for b in right):
                    conflicts[(first, second)] += 1
    return {
        "schemaVersion": 1, "readOnly": True,
        "claimsByEngine": {e: counts[e] for e in ENGINES},
        "potentialConflicts": [
            {"engines": list(pair), "protocolPortGroups": count}
            for pair, count in sorted(conflicts.items())
        ],
        "claimCompletenessVerified": False,
        "networkIsolationVerified": False,
        "deploymentAuthorized": False,
    }


class NetworkTests(unittest.TestCase):
    def claim(self, engine, address, port=8080, protocol="tcp"):
        return dict(engine=engine, address=address, port=port, protocol=protocol)

    def check(self, *claims):
        return audit(json.dumps(dict(schemaVersion=1, claims=claims)).encode())

    def test_wildcard_overlap(self):
        r = self.check(self.claim("docker", "0.0.0.0"), self.claim("podman", "127.0.0.1"))
        self.assertEqual(r["potentialConflicts"][0]["protocolPortGroups"], 1)
        self.assertFalse(r["networkIsolationVerified"])

    def test_ipv6_conservative(self):
        r = self.check(self.claim("docker", "::"), self.claim("goreecloud", "127.0.0.1"))
        self.assertEqual(len(r["potentialConflicts"]), 1)

    def test_mapped_address(self):
        r = self.check(self.claim("docker", "::ffff:127.0.0.1"), self.claim("podman", "127.0.0.1"))
        self.assertEqual(len(r["potentialConflicts"]), 1)

    def test_distinct_bindings(self):
        r = self.check(self.claim("docker", "127.0.0.1"),
                       self.claim("podman", "127.0.0.2"),
                       self.claim("podman", "127.0.0.1", protocol="udp"),
                       self.claim("goreecloud", "127.0.0.1", port=8081))
        self.assertEqual(r["potentialConflicts"], [])
        self.assertFalse(r["deploymentAuthorized"])

    def test_deduplication(self):
        a = self.claim("docker", "0.0.0.0")
        b = self.claim("podman", "127.0.0.1")
        self.assertEqual(self.check(a, a, b, b)["potentialConflicts"][0]["protocolPortGroups"], 1)

    def test_invalid_input(self):
        for claim in (self.claim("unknown", "127.0.0.1"), self.claim("docker", "bad"),
                      self.claim("docker", "::1", port=0), self.claim("docker", "fe80::1%eth0")):
            with self.assertRaises(ValueError):
                self.check(claim)
        with self.assertRaises(ValueError):
            audit(b'{"claims":[],"claims":[]}')


def main():
    if sys.argv[1:] == ["--self-test"]:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(NetworkTests)
        return 0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1
    if sys.argv[1:] != ["--audit"]:
        return 2
    try:
        print(json.dumps(audit(sys.stdin.buffer.read(MAX_BYTES + 1)), sort_keys=True, indent=2))
    except (ValueError, TypeError, UnicodeError, RecursionError, OSError):
        print("Port claim audit refused; no isolation conclusion", file=sys.stderr)
        return 2
    return 1


if __name__ == "__main__":
    sys.exit(main())

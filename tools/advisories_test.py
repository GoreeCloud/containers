import unittest

from advisories import affected, compiled, engine_matches, in_range


class Range(unittest.TestCase):
    def test_ranges(self):
        many = ">= 2.2.0, < 2.2.10, >= 2.3.0, < 2.3.7, >= 2.4.0, < 2.4.2"
        for version, text, want in [
            ("v1.6.0", ">= 1.6.0-rc.1, <= 1.6.0", True),
            ("v1.6.1", ">= 1.6.0-rc.1, <= 1.6.0", False),
            ("v1.6.0-rc.1", ">= 1.6.0-rc.1, <= 1.6.0", True),
            ("v1.5.3", ">= 1.6.0-rc.1, <= 1.6.0", False),
            ("v2.4.1", many, True),
            ("v2.4.3", many, False),
            ("v2.3.7", many, False),
            ("v2.2.9", many, True),
            # Published with spaces instead of commas, and a bare version.
            ("v2.4.0", ">= 2.0.0 < 2.0.13, >= 2.1.0 < 2.2.9, 2.4.0", True),
            ("v2.4.3", ">= 2.0.0 < 2.0.13, >= 2.1.0 < 2.2.9, 2.4.0", False),
            ("v2.0.13", ">= 2.0.0 < 2.0.13, >= 2.1.0 < 2.2.9, 2.4.0", False),
            ("v1.7.3", "<= 1.7.35", True),
            ("v1.10.0", "< 1.9.0", False),
            ("v0.9.0", "< 1.0.0-rc.1, 2.0.0", True),
            ("v1.0.0-rc.10", "<= 1.0.0-rc.9", False),
        ]:
            with self.subTest(version=version, text=text):
                self.assertEqual(in_range(version, text), want)

    def test_unreadable_is_affected(self):
        for text in (None, "", "all versions", ">= 1.0.0, until fixed"):
            self.assertTrue(in_range("v9.9.9", text))

    def test_open_range_uses_patched_versions(self):
        v = {"vulnerable_version_range": ">= 2.0.4", "patched_versions": "2.0.9, 2.2.4, 2.3.1"}
        for version, want in [("v2.0.3", False), ("v2.0.8", True), ("v2.0.9", False), ("v2.1.5", True),
                              ("v2.2.3", True), ("v2.3.0", True), ("v2.3.1", False), ("v2.4.3", False)]:
            with self.subTest(version=version):
                self.assertEqual(affected(version, v), want)
        self.assertTrue(affected("v2.4.3", {"vulnerable_version_range": ">= 2.0.4", "patched_versions": ""}))
        # A closed range is never overridden by the patched list.
        self.assertTrue(affected("v1.6.0", {"vulnerable_version_range": "<= 1.6.0", "patched_versions": "1.5.4"}))


class Matching(unittest.TestCase):
    def test_only_the_named_module(self):
        a = [{"ghsa_id": "X", "summary": "s", "vulnerabilities": [
            {"package": {"name": "other"}, "vulnerable_version_range": "< 9.0.0"}]}]
        self.assertEqual(list(engine_matches(a, "mine", "v1.0.0")), [])
        self.assertEqual(list(engine_matches(a, "other", "v1.0.0")), [("X", "s")])

    def test_dismissed_only_when_packages_are_named_and_absent(self):
        def adv(paths):
            return {"affected": [{"package": {"name": "m"},
                                  "ecosystem_specific": {"imports": [{"path": p} for p in paths]}}]}
        self.assertFalse(compiled(adv(["m/http2"]), "m", {"m/bpf"}))
        self.assertTrue(compiled(adv(["m/http2"]), "m", {"m/bpf", "m/http2"}))
        self.assertTrue(compiled(adv([]), "m", {"m/bpf"}))
        self.assertTrue(compiled({"affected": [{"package": {"name": "m"}}]}, "m", {"m/bpf"}))


if __name__ == "__main__":
    unittest.main()

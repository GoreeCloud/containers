import contextlib
import io
import os
import tempfile
import unittest
from unittest import mock

import advisories
from advisories import affected, compiled, engine_matches, in_range, open_ended, outside_published_range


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


class OpenRange(unittest.TestCase):
    """A record whose copy in OSV lacks the end of the range, as GHSA-fjhj-hvgg-j937 did."""

    ID = "GHSA-fjhj-hvgg-j937"

    def osv(self, *events, name="m"):
        return {"summary": "s", "affected": [{"package": {"name": name}, "ranges": [
            {"type": "SEMVER", "events": [{"introduced": "1.0.0-RC1"}, *events]}]}]}

    def published(self, text=">= 1.0.0-RC1, < 1.3.0", name="m", ghsa=ID):
        return {"ghsa_id": ghsa, "vulnerabilities": [{"package": {"name": name}, "vulnerable_version_range": text}]}

    def test_open_ended(self):
        self.assertTrue(open_ended(self.osv(), "m"))
        self.assertFalse(open_ended(self.osv({"fixed": "1.48.0"}), "m"))
        self.assertFalse(open_ended(self.osv({"last_affected": "1.17.0"}), "m"))
        self.assertFalse(open_ended(self.osv(), "another"))
        self.assertFalse(open_ended({"affected": [{"package": {"name": "m"}}]}, "m"))

    def test_only_a_clear_answer_excludes(self):
        def outside(version, published):
            return outside_published_range(published, self.ID, "m", version)
        self.assertTrue(outside("v1.48.0", self.published()))
        self.assertTrue(outside("v1.3.0", self.published()))
        for version, published in [
            ("v1.2.0", self.published()),
            ("v1.0.0-RC1", self.published()),
            ("v1.48.0", self.published(">= 1.0.0-RC1")),
            ("v1.48.0", self.published(None)),
            ("v1.48.0", self.published("")),
            ("v1.48.0", self.published("until further notice")),
            ("v1.48.0", self.published(name="another")),
            ("v1.48.0", self.published(ghsa="GHSA-xxxx-xxxx-xxxx")),
            ("v1.48.0", {"ghsa_id": self.ID, "vulnerabilities": []}),
            ("v1.48.0", {}),
        ]:
            with self.subTest(version=version, published=published):
                self.assertFalse(outside(version, published))
        # One matching range is enough, whatever the others say.
        both = self.published()
        both["vulnerabilities"] += self.published(">= 1.40.0, < 1.49.0")["vulnerabilities"]
        self.assertFalse(outside("v1.48.0", both))

    def scan(self, version, detail, published, hit=ID):
        """Run the whole check of one package list with prepared replies."""
        asked = []

        def fetch(url, body=None):
            asked.append(url)
            if url.endswith("/querybatch"):
                return {"results": [{"vulns": [{"id": hit}]}]}
            if url.startswith("https://api.osv.dev/"):
                return detail
            if isinstance(published, Exception):
                raise published
            return published

        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "packages.tsv")
            with open(path, "w", encoding="utf-8") as f:
                f.write(f"m/p\tm\t{version}\n")
            with mock.patch.object(advisories, "fetch", fetch), contextlib.redirect_stdout(io.StringIO()) as out:
                problems = advisories.scan(path, {})
        return len(problems), any("api.github.com" in u for u in asked), out.getvalue()

    def test_scan(self):
        count, asked, out = self.scan("v1.48.0", self.osv(), self.published())
        self.assertEqual((count, asked), (0, True))
        # It is set aside in the open, not in silence.
        self.assertIn(f"outside the range its publisher gives: m v1.48.0 {self.ID}", out)
        self.assertEqual(self.scan("v1.2.0", self.osv(), self.published())[:2], (1, True))
        # A range that OSV does close is never questioned.
        self.assertEqual(self.scan("v1.47.0", self.osv({"fixed": "1.48.0"}), self.published())[:2], (1, False))
        # Nor is a record that did not come from GitHub.
        self.assertEqual(self.scan("v1.48.0", self.osv(), self.published(), hit="GO-2026-0001")[:2], (1, False))
        # No answer stops the check instead of passing it.
        with self.assertRaises(OSError):
            self.scan("v1.48.0", self.osv(), OSError("unreachable"))


if __name__ == "__main__":
    unittest.main()

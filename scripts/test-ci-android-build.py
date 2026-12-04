#!/usr/bin/env python3
import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location("ci_android_build", Path(__file__).with_name("ci-android-build.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

ERROR = "Could not GET 'https://repo.maven.apache.org/maven2/com/squareup/javawriter/2.5.0/javawriter-2.5.0.pom'. Received status code 429 from server: Too Many Requests"
CONTEXT = ["Could not resolve all files for configuration ':gradle:compileClasspath'", "Gradle threw an error while downloading artifacts from the network"]


class RetryTests(unittest.TestCase):
    def test_known_failure_only(self):
        self.assertTrue(m.rate_limited(CONTEXT + [ERROR]))
        for lines in ([], [ERROR], CONTEXT + [ERROR.replace("429", "403")],
                      CONTEXT + [ERROR.replace("repo.maven.apache.org", "example.org")],
                      CONTEXT + [ERROR, "Could not GET 'https://example.org/file'. timeout"],
                      ["Dart compilation failed"], CONTEXT + ["HTTP 429"]):
            self.assertFalse(m.rate_limited(lines), lines)

    def exercise(self, results, expected, delays):
        calls = []
        sleeps = []
        outcomes = iter(results)
        def attempt(cwd):
            calls.append(cwd)
            return next(outcomes)
        self.assertEqual(m.build("fixture", attempt, sleeps.append), expected)
        self.assertEqual(sleeps, delays)
        self.assertEqual(len(calls), len(results))

    def test_success(self):
        self.exercise([(0, False)], 0, [])

    def test_transient_then_success(self):
        self.exercise([(1, True), (0, False)], 0, [30])

    def test_retry_exhausted(self):
        self.exercise([(1, True)] * 3, 1, [30, 90])

    def test_nontransient(self):
        self.exercise([(7, False)], 7, [])

    def test_failure_after_retry(self):
        self.exercise([(1, True), (2, False)], 2, [30])

    def test_signal(self):
        self.exercise([(-15, True)], 1, [])


if __name__ == "__main__":
    unittest.main()

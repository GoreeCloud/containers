#!/usr/bin/env python3
"""Bounded Android CI retry for the observed Maven Central rate-limit failure."""
import collections
import os
import pathlib
import re
import subprocess
import sys
import time

DELAYS = (30, 90)
COMMAND = ("flutter", "build", "apk", "--debug", "--no-pub")
MAVEN_429 = re.compile(r"Could not GET 'https://repo\.maven\.apache\.org/maven2/[^'\s]+[.]pom'\. Received status code 429 from server: Too Many Requests")


def rate_limited(lines):
    """Only retry the known Gradle download failure, not arbitrary build errors."""
    errors = [line for line in lines if "Could not GET " in line or "Could not HEAD " in line]
    return bool(errors) and all(MAVEN_429.search(line) for line in errors) and any(
        "Gradle threw an error while downloading artifacts from the network" in line for line in lines
    ) and any("Could not resolve all files for configuration" in line for line in lines)


def run_attempt(cwd):
    # Preserve the normal live build log; retain only a bounded diagnostic tail.
    tail = collections.deque(maxlen=400)
    with subprocess.Popen(COMMAND, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          text=True, encoding="utf-8", errors="replace") as child:
        for line in child.stdout:
            print(line, end="", flush=True)
            tail.append(line)
        code = child.wait()
    return code, rate_limited(tail)


def build(cwd, attempt=run_attempt, sleep=time.sleep):
    for index in range(len(DELAYS) + 1):
        code, transient = attempt(cwd)
        if code == 0:
            return 0
        if code < 0 or not transient or index == len(DELAYS):
            return code if code > 0 else 1
        delay = DELAYS[index]
        print(f"Maven Central HTTP 429: bounded retry {index + 1}/{len(DELAYS)} after {delay}s", flush=True)
        sleep(delay)
    raise AssertionError("unreachable")


def main():
    if os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("RUNNER_OS") != "Linux" or os.environ.get("RUNNER_ARCH") != "X64":
        raise SystemExit("Linux x64 CI required")
    if len(sys.argv) != 1:
        raise SystemExit("no command arguments accepted")
    cwd = pathlib.Path(__file__).resolve().parent.parent / "desktop" / "dashboard"
    if not (cwd / "pubspec.lock").is_file():
        raise SystemExit("locked dashboard source required")
    raise SystemExit(build(cwd))


if __name__ == "__main__":
    main()

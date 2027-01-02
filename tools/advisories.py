#!/usr/bin/env python3
"""Fail if anything compiled into a build has a known advisory.

Two sources are checked, because either can lag: OSV for every compiled module,
and GitHub's published advisories for the engines themselves. In December 2026
OSV did not yet list CVE-2026-151720 while the runc project already did.

OSV copies GitHub's advisories, and the copy can lack where a range ends. Such a
record would match every later version forever, so its publisher is asked.

usage: advisories.py packages.tsv...   (import path, module, version per line)
"""
import json
import os
import re
import sys
import urllib.request

ENGINES = {
    "github.com/opencontainers/runc": "opencontainers/runc",
    "github.com/containerd/containerd/v2": "containerd/containerd",
}
# The check must be able to find a real problem, or its silence means nothing.
CONTROL = ("github.com/opencontainers/runc", "v1.6.0", "GHSA-xvf6-j2xc-68w3")
CONSTRAINT = re.compile(r"(>=|<=|>|<|=)?\s*v?(\d+(?:\.\d+)*(?:-[0-9A-Za-z.-]+)?)")


def version_key(v):
    core, _, pre = v.lstrip("v").partition("-")
    nums = ([int(n) for n in core.split(".")] + [0, 0, 0])[:3]
    ids = [(0, int(p), "") if p.isdigit() else (1, 0, p) for p in pre.split(".")] if pre else []
    return nums, not pre, ids


def in_range(version, text):
    """Evaluate a GitHub range such as '>= 1.0, < 1.2, >= 2.0, < 2.1, 3.0'.

    Unreadable text counts as affected, so a format change fails the check.
    """
    if not text or re.sub(r"[\s,]+", "", CONSTRAINT.sub("", text)):
        return True
    groups = []
    for op, ver in CONSTRAINT.findall(text):
        if not groups or op in ("", "=", ">", ">=") or groups[-1][-1][0] in ("", "=", "<", "<="):
            groups.append([])
        groups[-1].append((op, version_key(ver)))
    have = version_key(version)
    ops = {
        "": have.__eq__, "=": have.__eq__, ">": have.__gt__, ">=": have.__ge__,
        "<": have.__lt__, "<=": have.__le__,
    }
    return any(all(ops[op](v) for op, v in g) for g in groups)


def fixed_by(version, patched):
    """True if the patched releases cover this version's release line.

    Some advisories give an open range (">= 2.0.4") and name the fixes only in
    a list such as "2.0.9, 2.2.4, 2.3.1".
    """
    fixes = [version_key(v) for _, v in CONSTRAINT.findall(patched or "")]
    if not fixes:
        return False
    have = version_key(version)
    same_line = [f for f in fixes if f[0][:2] == have[0][:2]]
    if same_line:
        return have >= min(same_line)
    return have[0][:2] > max(f[0][:2] for f in fixes)


def affected(version, vulnerability):
    text = vulnerability.get("vulnerable_version_range")
    if not in_range(version, text):
        return False
    open_ended = bool(text) and "<" not in text and ">" in text
    return not (open_ended and fixed_by(version, vulnerability.get("patched_versions")))


def fetch(url, body=None):
    headers = {"Content-Type": "application/json", "User-Agent": "goreecloud-containers"}
    if url.startswith("https://api.github.com/") and os.environ.get("GITHUB_TOKEN"):
        headers["Authorization"] = "Bearer " + os.environ["GITHUB_TOKEN"]
    data = json.dumps(body).encode() if body is not None else None
    with urllib.request.urlopen(urllib.request.Request(url, data, headers), timeout=60) as r:
        return json.load(r)


def engine_advisories(module):
    found = []
    for page in range(1, 20):
        batch = fetch(
            f"https://api.github.com/repos/{ENGINES[module]}/security-advisories"
            f"?state=published&per_page=100&page={page}")
        found += batch
        if len(batch) < 100:
            return found
    raise RuntimeError(f"too many advisories for {module}")


def engine_matches(advisories, module, version):
    for a in advisories:
        for v in a.get("vulnerabilities") or []:
            if (v.get("package") or {}).get("name") == module and affected(version, v):
                yield a["ghsa_id"], a["summary"]


def compiled(advisory, module, packages):
    """True unless the advisory names packages and none of them is compiled."""
    for entry in advisory.get("affected", []):
        if entry["package"]["name"] != module:
            continue
        paths = [i["path"] for i in (entry.get("ecosystem_specific") or {}).get("imports", [])]
        if not paths or packages & set(paths):
            return True
    return False


def open_ended(advisory, module):
    """True if OSV names no end of the affected versions for this module at all."""
    ranges = [r for entry in advisory.get("affected", []) if entry["package"]["name"] == module
              for r in entry.get("ranges", [])]
    return bool(ranges) and not any(
        "fixed" in event or "last_affected" in event for r in ranges for event in r.get("events", []))


def outside_published_range(published, advisory_id, module, version):
    """True only if the advisory itself names this module and excludes this version.

    Another advisory, a module it does not name, or a range that is missing,
    open or unreadable leaves the version affected.
    """
    if published.get("ghsa_id") != advisory_id:
        return False
    ranges = [v.get("vulnerable_version_range") for v in published.get("vulnerabilities") or []
              if (v.get("package") or {}).get("name") == module]
    return bool(ranges) and not any(in_range(version, text) for text in ranges)


def scan(path, engines):
    modules = {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            package, module, version = line.rstrip("\n").split("\t")
            if version:
                modules.setdefault((module, version), set()).add(package)
    if not modules:
        sys.exit(f"{path}: no packages listed; the build did not record what it compiled")
    problems, dismissed = [], []
    keys = sorted(modules)
    # The engine being built is the main module and so has no version of its own.
    replies = fetch("https://api.osv.dev/v1/querybatch", {"queries": [
        {"package": {"name": m, "ecosystem": "Go"}, "version": v.lstrip("v")} for m, v in keys]})["results"]
    if len(replies) != len(keys):
        raise RuntimeError("OSV returned an incomplete reply")
    for (module, version), reply in zip(keys, replies):
        if reply.get("next_page_token"):
            raise RuntimeError(f"OSV reply for {module} is paginated")
        for hit in reply.get("vulns", []):
            detail = fetch("https://api.osv.dev/v1/vulns/" + hit["id"])
            row = f"{module} {version} {hit['id']} {detail.get('summary', '')}"
            if not compiled(detail, module, modules[module, version]):
                dismissed.append("not compiled in: " + row)
            # Only GitHub's own records are asked about, never another database's.
            elif hit["id"].startswith("GHSA-") and open_ended(detail, module) and outside_published_range(
                    fetch("https://api.github.com/advisories/" + hit["id"]), hit["id"], module, version):
                dismissed.append("outside the range its publisher gives: " + row)
            else:
                problems.append(row)
        if module in ENGINES:
            problems += [f"{module} {version} {i} {s}" for i, s in engine_matches(engines[module], module, version)]
    print(f"{path}: {len(keys)} modules, {len(problems)} affected")
    for row in dismissed:
        print("  " + row)
    for row in problems:
        print("  AFFECTED:", row)
    return problems


def main(argv):
    if not argv:
        sys.exit(__doc__)
    engines = {m: engine_advisories(m) for m in ENGINES}
    module, version, expected = CONTROL
    if expected not in {i for i, _ in engine_matches(engines[module], module, version)}:
        sys.exit("control failed: a known vulnerable runc was not detected; do not trust this result")
    pins = dict(l.split("=", 1) for l in open(
        os.path.join(os.path.dirname(__file__), "../tests/qualification/pins.env"), encoding="utf-8").read().splitlines()
        if "=" in l and not l.startswith("#"))
    problems = []
    for module, key in (("github.com/opencontainers/runc", "RUNC_VERSION"),
                        ("github.com/containerd/containerd/v2", "CONTAINERD_VERSION")):
        hits = [f"{module} {pins[key]} {i} {s}" for i, s in engine_matches(engines[module], module, pins[key])]
        print(f"pinned {module} {pins[key]}: {len(hits)} affected")
        for h in hits:
            print("  AFFECTED:", h)
        problems += hits
    for path in argv:
        problems += scan(path, engines)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

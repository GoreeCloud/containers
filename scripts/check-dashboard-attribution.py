#!/usr/bin/env python3
"""Verify attribution files in three private artifacts plus the Gradle release graph."""
import hashlib
import pathlib
import re
import sys
import zipfile

FONT = "assets/attribution/"
MAVEN = "assets/third_party/flutter_dashboard/"
FONT_PIN = "be698262aecd042c0de6f886cc0af622f8def446462026992cc530275d8a9e74"
APACHE_PIN = "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30"

def check(root, apk, graph):
    material = root / FONT
    license_file = (material / "MATERIAL-ICONS-LICENSE.txt").read_bytes()
    assert hashlib.sha256(license_file).hexdigest() == FONT_PIN
    notice = (material / "MATERIAL-ICONS-NOTICE.txt").read_bytes()
    assert b"Copyright 2019 Google LLC." in notice and b"subsets the font" in notice
    output_dirs = [root / "build/web/assets", root / "build/linux/x64/debug/bundle/data/flutter_assets"]
    for output in output_dirs:
        assert (output / FONT / "MATERIAL-ICONS-LICENSE.txt").read_bytes() == license_file
        assert (output / FONT / "MATERIAL-ICONS-NOTICE.txt").read_bytes() == notice
    text = graph.read_text()
    assert "releaseRuntimeClasspath" in text and "BUILD SUCCESSFUL" in text and "FAILED" not in text
    deps = {
        ":".join((g, n, resolved or requested))
        for g, n, requested, resolved in re.findall(
            r"(?:\+---|\\---) ([\w.-]+):([\w.-]+):([\w.-]+)(?: -> ([\w.-]+))?", text
        ) if "bom" not in n
    }
    with zipfile.ZipFile(apk) as z:
        entries = z.namelist()
        for folder, name, expected in (
            ("assets/flutter_assets/" + FONT, "MATERIAL-ICONS-LICENSE.txt", license_file),
            ("assets/flutter_assets/" + FONT, "MATERIAL-ICONS-NOTICE.txt", notice),
        ):
            member = folder + name
            assert entries.count(member) == 1 and z.read(member) == expected
        assert entries.count(MAVEN + "APACHE-2.0.txt") == 1
        assert hashlib.sha256(z.read(MAVEN + "APACHE-2.0.txt")).hexdigest() == APACHE_PIN
        assert entries.count(MAVEN + "ANDROID-MAVEN-ATTRIBUTION.txt") == 1
        index = z.read(MAVEN + "ANDROID-MAVEN-ATTRIBUTION.txt")
        file = root / "android/app/src/main" / MAVEN / "ANDROID-MAVEN-ATTRIBUTION.txt"
        assert index == file.read_bytes()
        rows = [line.split("\t") for line in index.decode().splitlines() if "\t" in line]
        included = dict(rows)
        assert len(rows) == len(included)
        assert included and set(included) == deps, (sorted(deps - set(included)), sorted(set(included) - deps))
        assert sum(bool(re.fullmatch("[a-f0-9]{64}", h)) for h in included.values()) == len(deps - {d for d in deps if d.startswith("io.flutter:")})
    print(f"DASHBOARD_ATTRIBUTION_PASS: web/Linux/Android font license, {len(deps)} Android classpath entries")

if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("do not disable attribution checks with Python optimization")
    if len(sys.argv) != 4:
        raise SystemExit("usage: check-dashboard-attribution.py DASHBOARD_DIR APK GRADLE_RELEASE_GRAPH")
    check(*(pathlib.Path(x) for x in sys.argv[1:]))

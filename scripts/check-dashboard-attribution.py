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

def expected_assets(root):
    material = root / FONT
    license_file = (material / "MATERIAL-ICONS-LICENSE.txt").read_bytes()
    assert hashlib.sha256(license_file).hexdigest() == FONT_PIN
    notice = (material / "MATERIAL-ICONS-NOTICE.txt").read_bytes()
    assert b"Copyright 2019 Google LLC." in notice and b"subsets the font" in notice
    template_files = {
        "FLUTTER-SDK-LICENSE.txt": "a598db94b6290ffbe10b5ecf911057b6a943351c727fdda9e5f2891d68700a20",
        "FLUTTER-TEMPLATE-IMAGES-LICENSE.txt": "89519eca6f7b9529b35bdddd623a58c3af06a88c458dbd6531ddb4675acf75a9",
    }
    template_bytes = {}
    for name, digest in template_files.items():
        content = (material / name).read_bytes()
        assert hashlib.sha256(content).hexdigest() == digest
        template_bytes[name] = content
    template_notice = (material / "FLUTTER-TEMPLATE-NOTICE.txt").read_bytes()
    assert b"flutter_template_images 4.2.0" in template_notice
    assert b"does not grant trademark rights" in template_notice
    template_bytes["FLUTTER-TEMPLATE-NOTICE.txt"] = template_notice
    return {"MATERIAL-ICONS-LICENSE.txt": license_file,
            "MATERIAL-ICONS-NOTICE.txt": notice, **template_bytes}


def check_directory(root, output):
    for name, content in expected_assets(root).items():
        assert (output / FONT / name).read_bytes() == content, name


def check_apk(root, apk):
    with zipfile.ZipFile(apk) as z:
        entries = z.namelist()
        for name, content in expected_assets(root).items():
            member = "assets/flutter_assets/" + FONT + name
            assert entries.count(member) == 1 and z.read(member) == content, name
        assert entries.count(MAVEN + "APACHE-2.0.txt") == 1
        assert hashlib.sha256(z.read(MAVEN + "APACHE-2.0.txt")).hexdigest() == APACHE_PIN
        assert entries.count(MAVEN + "ANDROID-MAVEN-ATTRIBUTION.txt") == 1
        index = z.read(MAVEN + "ANDROID-MAVEN-ATTRIBUTION.txt")
        file = root / "android/app/src/main" / MAVEN / "ANDROID-MAVEN-ATTRIBUTION.txt"
        assert index == file.read_bytes()
        return index


def check(root, apk, graph):
    check_directory(root, root / "build/web/assets")
    check_directory(root, root / "build/linux/x64/debug/bundle/data/flutter_assets")
    index = check_apk(root, apk)
    text = graph.read_text()
    assert "releaseRuntimeClasspath" in text and "BUILD SUCCESSFUL" in text and "FAILED" not in text
    deps = {
        ":".join((g, n, resolved or requested))
        for g, n, requested, resolved in re.findall(
            r"(?:\+---|\\---) ([\w.-]+):([\w.-]+):([\w.-]+)(?: -> ([\w.-]+))?", text
        ) if "bom" not in n
    }
    rows = [line.split("\t") for line in index.decode().splitlines() if "\t" in line]
    included = dict(rows)
    assert len(rows) == len(included)
    assert included and set(included) == deps, (sorted(deps - set(included)), sorted(set(included) - deps))
    assert sum(bool(re.fullmatch("[a-f0-9]{64}", h)) for h in included.values()) == len(deps - {d for d in deps if d.startswith("io.flutter:")})
    print(f"DASHBOARD_ATTRIBUTION_PASS: web/Linux/Android font license, {len(deps)} Android classpath entries")

if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("do not disable attribution checks with Python optimization")
    if len(sys.argv) == 4 and sys.argv[1] in ("--directory", "--apk-assets"):
        mode, root, artifact = sys.argv[1], pathlib.Path(sys.argv[2]), pathlib.Path(sys.argv[3])
        if mode == "--directory":
            check_directory(root, artifact)
        else:
            check_apk(root, artifact)
        print("PACKAGED_ATTRIBUTION_ASSETS_PASS", mode)
    elif len(sys.argv) == 4 and not sys.argv[1].startswith("-"):
        check(*(pathlib.Path(x) for x in sys.argv[1:]))
    else:
        raise SystemExit("usage: check-dashboard-attribution.py [--directory|--apk-assets] DASHBOARD_DIR ARTIFACT; or DASHBOARD_DIR APK GRADLE_RELEASE_GRAPH")

#!/usr/bin/env python3
"""Check recorded technical source-license boundaries; never grant rights."""
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys

def require(condition, reason):
    if not condition:
        raise ValueError(reason)

def checked_file(root, name, expected):
    p = PurePosixPath(name)
    require(p.parts and not p.is_absolute() and ".." not in p.parts
            and str(p) == name, "invalid license inventory path")
    f = root / name
    require(f.is_file() and f.resolve(strict=True) == f and f.stat().st_size <= 2_000_000,
            "unsafe or missing source/notice: " + name)
    require(re.fullmatch("[a-f0-9]{64}", expected) is not None and
            hashlib.sha256(f.read_bytes()).hexdigest() == expected,
            "source/notice changed without inventory review: " + name)

def check(root):
    root = root.resolve(strict=True)
    inventory = json.loads((root/"docs/SOURCE-LICENSES.json").read_text())
    require(inventory["schema"] == 1 and inventory["releaseAuthorized"] is False
            and inventory["reviewStatus"] == "technical-inventory-owner-authority-pending",
            "technical review is not a release grant")
    tracked = set(subprocess.check_output(
        ["/usr/bin/git","ls-files","-z"],cwd=root,text=True).rstrip("\0").split("\0"))
    sources = inventory["desktopFiles"]
    owned = set(inventory["firstPartyClientCandidates"])
    require(not owned.intersection(sources) and
            {f for f in tracked if f.startswith("desktop/")} == set(sources) | owned,
            "unclassified or missing desktop source")
    required = {"LICENSE","licenses/CLI-ADM-MIT.txt",
                "desktop/vendor/gc_ui_expressive/LICENSE","desktop/licenses/Flutter-LICENSE",
                "desktop/licenses/Dart-crypto-LICENSE"}
    require(set(inventory["noticeSHA256"]) == required and required <= tracked,
            "primary notice coverage mismatch")
    require("NOTICE.md" in tracked and (root/"NOTICE.md").is_file(), "missing root notice")
    for name, pin in inventory["noticeSHA256"].items():
        checked_file(root,name,pin)
    adaptation = inventory["origins"]["cli-adm"]
    require(adaptation["adaptation"] == "scripts/release-manifest.py"
            and adaptation["adaptation"] in tracked, "missing adapted CLI-ADM source")
    checked_file(root,adaptation["adaptation"],adaptation["adaptedSourceSHA256"])
    for name, entry in sources.items():
        require(entry["origin"] in ("gc-ui","flutter-scaffold","retained-notice"),
                "unknown source origin")
        checked_file(root,name,entry["sha256"])
    for name in owned:
        require(name.startswith(("desktop/dashboard/lib/","desktop/dashboard/test/"))
                or name == "desktop/dashboard/README.md","invalid first-party client candidate")
        require((root/name).is_file(),"missing candidate")
    # No new binary assets can silently enter this source-only profile.
    require(not any(Path(f).suffix.lower() in
                    {".png",".jpg",".jpeg",".webp",".gif",".ico",".svg",".otf",".ttf",
                     ".woff",".woff2",".jar",".aar",".apk",".so",".exe",".dll"}
                    for f in tracked), "unreviewed binary or artwork in source scope")
    base=root/"desktop/dashboard"
    android=(base/"android/app/src/main/AndroidManifest.xml").read_text()
    html=(base/"web/index.html").read_text()
    web=json.loads((base/"web/manifest.json").read_text())
    require("android:icon" not in android and "apple-touch-icon" not in html and
            "favicon.png" not in html and not web.get("icons"),
            "unapproved preview artwork reference")
    require("github.com/GoreeCloud/containers" in (root/"go.mod").read_text()
            and not re.search(r"(?m)^\s*(require|replace|exclude)\b",(root/"go.mod").read_text()),
            "external Go dependency requires license review")
    print("PASS source license inventory, notice pins and preview artwork exclusion; owner authority pending")

if __name__ == "__main__":
    try:
        check(Path(__file__).resolve().parents[1])
    except (ValueError,OSError,KeyError,subprocess.SubprocessError) as exc:
        sys.exit("Source-license scope refused: "+str(exc))

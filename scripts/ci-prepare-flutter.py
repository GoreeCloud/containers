#!/usr/bin/env python3
"""Ephemeral CI SDK setup; verify exact official archive before extraction."""
import hashlib
import os
import pathlib
import subprocess
import tempfile
import urllib.request
import zipfile

BASE = "https://storage.googleapis.com/flutter_infra_release/releases/"
ARCHIVES = {
    "Linux": ("stable/linux/flutter_linux_3.27.4-stable.tar.xz",
              "64df4273de625433c7ba41967932b782f5f9abf3199db8330782d64508379344"),
    "Windows": ("stable/windows/flutter_windows_3.27.4-stable.zip",
                "1141d3edb64c454273feac88f31f84945a1f3309a72c58aa9a5f2bb2b0fc8db3"),
}
def main():
    if os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("RUNNER_ARCH") != "X64":
        raise SystemExit("CI x64 runner required")
    os_name = os.environ.get("RUNNER_OS")
    if os_name not in ARCHIVES or (os.name == "nt") != (os_name == "Windows"):
        raise SystemExit("unsupported CI runner")
    root = pathlib.Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    relative, expected = ARCHIVES[os_name]
    work = pathlib.Path(tempfile.mkdtemp(prefix="gc-flutter-", dir=root))
    archive = work / pathlib.Path(relative).name
    url = BASE + relative
    digest = hashlib.sha256()
    count = 0
    with urllib.request.urlopen(url, timeout=60) as response, archive.open("xb") as out:
        if response.geturl() != url:
            raise RuntimeError("unexpected archive redirect")
        while block := response.read(1024 * 1024):
            count += len(block)
            if count > 2 * 1024**3:
                raise RuntimeError("archive exceeds bound")
            digest.update(block)
            out.write(block)
    if digest.hexdigest() != expected:
        raise RuntimeError("SDK archive digest mismatch")
    print("Flutter SDK archive digest verified", flush=True)
    sdk = work / "sdk"
    sdk.mkdir()
    if os_name == "Windows":
        with zipfile.ZipFile(archive) as z:
            z.extractall(sdk)
    else:
        subprocess.run(["tar", "-xJf", str(archive), "-C", str(sdk)], check=True)
    archive.unlink()
    flutter = sdk / "flutter" / "bin"
    binary = flutter / ("flutter.bat" if os_name == "Windows" else "flutter")
    if not binary.is_file():
        raise RuntimeError("SDK launcher missing")
    with open(os.environ["GITHUB_PATH"], "a", encoding="utf-8") as path:
        path.write(str(flutter) + "\n")
    print("Verified SDK added for subsequent CI steps")

if __name__ == "__main__":
    main()

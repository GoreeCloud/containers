#!/usr/bin/env python3
"""Disposable CI only: import inert data, save, native verify/materialize/import.

No pulls, builds, running containers, production stores, external images or
artifact upload. Any failure remains a qualification failure, never a waiver.
"""
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import uuid

MAX_ARCHIVE = 2 << 20
PIN = re.compile(r"sha256:[a-f0-9]{64}")
PAYLOAD = b"goreecloud inert exporter qualification\n"


def pin(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def run(args, timeout=60):
    result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            timeout=timeout, check=False)
    if result.returncode or len(result.stdout) > MAX_ARCHIVE:
        # Only first-party fixed errors are printed; never dump engine output.
        if Path(args[0]).name == "gcontainers":
            reason = result.stderr.decode("utf-8", "replace").strip()
            if re.fullmatch(r"[a-zA-Z0-9 :;,.()_/-]{1,240}", reason):
                print("native refusal:", reason, flush=True)
        raise RuntimeError("command failed: " + Path(args[0]).name)
    return result.stdout


def inspect_archive(path):
    if not 0 < path.stat().st_size <= MAX_ARCHIVE:
        raise ValueError("fixture archive size outside test bound")
    with tarfile.open(path, "r:") as archive:
        entries = archive.getmembers()
        if len(entries) > 64:
            raise ValueError("fixture archive has too many entries")
        members = {}
        for m in entries:
            name = m.name.removeprefix("./")
            if name in members:
                raise ValueError("duplicate fixture member")
            members[name] = m
        def read(name):
            m = members[name]
            if not m.isfile() or not 0 < m.size <= MAX_ARCHIVE:
                raise ValueError("invalid fixture metadata")
            f = archive.extractfile(m)
            if f is None:
                raise ValueError("missing fixture metadata")
            return f.read(MAX_ARCHIVE + 1)
        if "index.json" in members and "oci-layout" in members:
            raw = read("index.json")
            index = json.loads(raw)
            children = index["manifests"]
            if len(children) != 1 or not PIN.fullmatch(children[0]["digest"]):
                raise ValueError("fixture requires one direct manifest")
            return "oci", [pin(raw), children[0]["digest"], "amd64"]
        rows = json.loads(read("manifest.json"))
        if len(rows) != 1 or not re.fullmatch(r"[a-f0-9]{64}\.json", rows[0]["Config"]):
            raise ValueError("unsupported legacy fixture archive shape")
        config = read(rows[0]["Config"])
        if pin(config)[7:] + ".json" != rows[0]["Config"]:
            raise ValueError("legacy config pin mismatch")
        return "docker", [pin(config)]


def image_ids(base):
    rows = run(base + ["image", "ls", "-aq", "--no-trunc"]).decode("ascii").splitlines()
    result = set()
    for row in rows:
        value = row if row.startswith("sha256:") else "sha256:" + row
        if not PIN.fullmatch(value):
            raise ValueError("invalid image inventory")
        result.add(value)
    if len(result) > 128:
        raise ValueError("unexpected runner image inventory")
    return result


def image_identity(base, ref):
    value = run(base + ["image", "inspect", "--format", "{{.Id}}", ref]).decode("ascii").strip()
    if not value.startswith("sha256:"):
        value = "sha256:" + value
    if not PIN.fullmatch(value):
        raise ValueError("invalid fixture image identity")
    return value


def qualify(engine, base, gc, work):
    directory = work / engine
    directory.mkdir(mode=0o700)
    ref = "localhost/goreecloud-export-fixture:" + uuid.uuid4().hex
    before = image_ids(base)
    rootfs = directory / "rootfs.tar"
    with tarfile.open(rootfs, "w", format=tarfile.USTAR_FORMAT) as archive:
        entry = tarfile.TarInfo("fixture")
        entry.mode = 0o600
        entry.size = len(PAYLOAD)
        archive.addfile(entry, io.BytesIO(PAYLOAD))
    imported = None
    try:
        args = ["image", "import"]
        if engine == "docker":
            args += ["--platform", "linux/amd64"]
        else:
            args += ["--arch", "amd64", "--os", "linux"]
        result = run(base + args + [str(rootfs), ref]).decode("ascii").strip()
        imported = result if result.startswith("sha256:") else "sha256:" + result
        if not PIN.fullmatch(imported) or imported in before or image_identity(base, ref) != imported:
            raise ValueError("fixture identity not independently established")
        archive = directory / "image.tar"
        save = ["image", "save", "-o", str(archive)]
        if engine == "podman":
            save += ["--format", "oci-archive"]
        run(base + save + [ref])
        kind, pins = inspect_archive(archive)
        print(engine + " actual export format: " + kind, flush=True)
        args = [str(archive), pin(archive.read_bytes()), str(archive.stat().st_size), *pins]
        verified = json.loads(run([str(gc), "image", "verify-" + kind + "-archive", *args]))
        if verified["diffIdsVerified"] is not True or verified["executionAuthorized"] is not False:
            raise ValueError("native verification did not establish inert result")
        layouts, staged = directory / "layouts", directory / "staged"
        layouts.mkdir(mode=0o700)
        staged.mkdir(mode=0o700)
        layout = json.loads(run([str(gc), "image", "materialize-" + kind + "-archive", *args,
                                 str(layouts), "--experimental"]))
        if layout["diffIdsVerified"] is not True or layout["executionAuthorized"] is not False:
            raise ValueError("native conversion did not establish inert result")
        store = directory / "store"
        seed = directory / "seed"
        seed.write_bytes(b"unrelated inert store seed")
        run([str(gc), "image", "import", "--store", str(store), "--file", str(seed), "--experimental"])
        command = [str(gc), "image", "import-layout", str(store), layout["directory"], layout["indexDigest"],
                   layout["manifestDigest"], str(layout["manifestSize"]), str(staged), "--experimental"]
        for attempt in range(2):
            report = json.loads(run(command))
            if report["diffIdsVerified"] is not True or report["executionAuthorized"] is not False:
                raise ValueError("inert import result invalid")
            if (report["importedBlobs"], report["reusedBlobs"]) != ((3, 0) if attempt == 0 else (0, 3)):
                raise ValueError("unexpected native blob reuse")
            if (Path(report["directory"]) / "fixture").read_bytes() != PAYLOAD:
                raise ValueError("native staged content mismatch")
        run([str(gc), "image", "audit", "--store", str(store)])
        print(engine + " native round trip and repeat reuse PASS", flush=True)
    finally:
        # No force, prune or deletion by a guessed ID. Exact private tag only.
        if imported is not None and PIN.fullmatch(imported) and imported not in before:
            if image_identity(base, ref) != imported:
                raise RuntimeError("fixture identity changed; refuse cleanup")
            run(base + ["image", "rm", ref])
            if image_ids(base) != before:
                raise RuntimeError("runner image inventory differs after fixture cleanup")
            print(engine + " exact fixture image cleanup verified", flush=True)


def main():
    if (sys.argv[1:] != ["--hosted-ci"] or os.geteuid() == 0 or
            os.environ.get("GITHUB_ACTIONS") != "true" or
            os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted"):
        raise RuntimeError("disposable GitHub-hosted nonroot CI only")
    for name in ("docker", "podman", "go"):
        if shutil.which(name) is None:
            raise RuntimeError("required runner tool missing: " + name)
    with tempfile.TemporaryDirectory(prefix="gc-export-") as tmp:
        work = Path(tmp).resolve()
        gc = work / "gcontainers"
        run(["go", "build", "-o", str(gc), "./cmd/gcontainers"], timeout=180)
        docker = ["/usr/bin/docker", "--host", "unix:///var/run/docker.sock"]
        podman = ["/usr/bin/podman", "--remote=false", "--root", str(work / "podman-root"),
                  "--runroot", str(work / "podman-run"), "--storage-driver", "vfs"]
        failures = []
        for engine, base in (("docker", docker), ("podman", podman)):
            try:
                print(engine + " version: " + run(base + ["--version"]).decode("ascii").strip(), flush=True)
                qualify(engine, base, gc, work)
            except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as exc:
                print(engine + " qualification failed: " + type(exc).__name__, flush=True)
                failures.append(engine)
        if failures:
            raise RuntimeError("one or more incumbent export qualifications failed")
    print("INCUMBENT_EXPORT_QUALIFICATION_PASS", flush=True)


if __name__ == "__main__":
    main()

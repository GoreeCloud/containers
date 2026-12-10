#!/usr/bin/env python3
"""Disposable hosted CI: measure native staging, not production/runtime parity."""
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import statistics
import subprocess
import sys
import tarfile
import tempfile

MIB = 1 << 20


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def digest_file(p):
    with p.open("rb") as f:
        return "sha256:" + hashlib.file_digest(f, "sha256").hexdigest()


def encode(v):
    return json.dumps(v, sort_keys=True, separators=(",", ":")).encode()


def pin(b):
    return "sha256:" + hashlib.sha256(b).hexdigest()


def fixture(work, mib):
    count = 3 if mib == 240 else 1
    per_layer = mib // count
    require(per_layer * count == mib, "invalid fixture size")
    block = (b"goreecloud-fixture" * 65536)[:MIB]
    payload = hashlib.sha256()
    with (work / "payload").open("xb") as f:
        for _ in range(per_layer):
            f.write(block)
            payload.update(block)
    raw_args, descriptors, paths, diff_ids, pairs = [], [], [], [], []
    for i in range(count):
        source = work / ("layer-" + str(i) + ".tar")
        name, alias = "fixture-" + str(i), "alias-" + str(i)
        with tarfile.open(source, "w", format=tarfile.USTAR_FORMAT) as t:
            m = tarfile.TarInfo(name)
            m.size, m.mode = per_layer*MIB, 0o600
            with (work / "payload").open("rb") as f:
                t.addfile(m, f)
            m = tarfile.TarInfo(alias)
            m.type, m.linkname, m.mode = tarfile.LNKTYPE, name, 0o600
            t.addfile(m)
        layer_pin = digest_file(source)
        raw_args += [str(source), "tar", layer_pin, str(source.stat().st_size), layer_pin]
        descriptors.append({"mediaType": "application/vnd.oci.image.layer.v1.tar",
                            "digest": layer_pin, "size": source.stat().st_size})
        paths.append(source)
        diff_ids.append(layer_pin)
        pairs.append((name, alias))
    (work / "payload").unlink()
    config = encode({"architecture": "amd64", "os": "linux",
                     "rootfs": {"type": "layers", "diff_ids": diff_ids}})
    cp = pin(config)
    manifest = encode({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
                       "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": cp, "size": len(config)},
                       "layers": descriptors})
    mp = pin(manifest)
    index = encode({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json",
                    "manifests": [{"mediaType": "application/vnd.oci.image.manifest.v1+json",
                                   "digest": mp, "size": len(manifest)}]})
    archive = work / "image.tar"
    with tarfile.open(archive, "w", format=tarfile.USTAR_FORMAT) as t:
        for name, b in [("oci-layout", b'{"imageLayoutVersion":"1.0.0"}'), ("index.json", index),
                        ("blobs/sha256/" + cp[7:], config), ("blobs/sha256/" + mp[7:], manifest)]:
            m = tarfile.TarInfo(name)
            m.size, m.mode = len(b), 0o600
            t.addfile(m, io.BytesIO(b))
        for source, desc in zip(paths, descriptors):
            m = tarfile.TarInfo("blobs/sha256/" + desc["digest"][7:])
            m.size, m.mode = source.stat().st_size, 0o600
            with source.open("rb") as f:
                t.addfile(m, f)
    return (raw_args, [str(archive), digest_file(archive), str(archive.stat().st_size), pin(index), mp, "amd64"],
            "sha256:" + payload.hexdigest(), pairs)


def trial(gc, work, mode, args, mib, payload_pin, pairs):
    with tempfile.TemporaryDirectory(prefix="trial-", dir=work) as tmp:
        parent = Path(tmp).resolve()
        # Keep timing output outside the private stage parent.
        output = parent / "out"
        output.mkdir(mode=0o700)
        timing = parent / "metrics"
        command = ["/usr/bin/time", "-f", "%e %U %S %M %I %O", "-o", str(timing),
                   str(gc), "image", mode, *args, str(output), "--experimental"]
        p = subprocess.run(command, capture_output=True, timeout=100, check=False)
        require(p.returncode == 0 and len(p.stdout) <= 65536, "native benchmark stage failed")
        report = json.loads(p.stdout)
        stage = report["stage"] if mode == "stage-oci-archive-graph" else report
        require(stage["finalTreeVerified"] is True and stage["executionAuthorized"] is False and
                stage["parentAdmissionVerified"] is True, "benchmark result not verified")
        require(stage["diskBacked"] == (mode != "stage-layer-graph"), "wrong staging mode")
        root = Path(stage["directory"])
        require(root.parent == output and set(output.iterdir()) == {root}, "unexpected stage or spool")
        require({p.name for p in root.iterdir()} == {n for pair in pairs for n in pair},
                "unexpected fixture tree")
        identities = set()
        unique, allocated = 0, 0
        for name, alias in pairs:
            a, b = (root / name).lstat(), (root / alias).lstat()
            require(a.st_size == mib*MIB//len(pairs) and os.path.samestat(a, b) and a.st_nlink == 2,
                    "incorrect payload or inode identity")
            require(digest_file(root / name) == payload_pin, "benchmark payload hash mismatch")
            identities.add((a.st_dev, a.st_ino))
            unique += a.st_size
            allocated += a.st_blocks*512
        require(len(identities) == len(pairs), "distinct graph inodes collapsed")
        if mode != "stage-layer-graph":
            require(mib*MIB <= stage["diskPayloadLimitBytes"] <= 256*MIB and
                    stage["spoolPayloadBytes"] == mib*MIB, "adaptive capacity report mismatch")
        values = timing.read_text().split()
        require(len(values) == 6, "invalid timing report")
        elapsed, user, system = map(float, values[:3])
        rss, inputs, outputs = map(int, values[3:])
        require(min(elapsed, user, system, rss, inputs, outputs) >= 0 and rss > 0, "invalid resource values")
        return {"elapsedSeconds": elapsed, "userSeconds": user, "systemSeconds": system,
                "peakRssKiB": rss, "fsInputBlocks": inputs, "fsOutputBlocks": outputs,
                "finalUniqueFileBytes": unique, "finalAllocatedFileBytes": allocated}


def main():
    require(sys.argv[1:] == ["--hosted-ci"] and os.geteuid() != 0 and
            os.environ.get("GITHUB_ACTIONS") == "true" and
            os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted",
            "disposable GitHub-hosted nonroot CI only")
    require(Path("/usr/bin/time").is_file() and shutil.which("go") is not None, "benchmark tools missing")
    with tempfile.TemporaryDirectory(prefix="gc-graph-benchmark-") as tmp:
        work = Path(tmp).resolve()
        require(shutil.disk_usage(work).free >= 3*(1 << 30), "benchmark capacity insufficient")
        gc = work / "gcontainers"
        subprocess.run(["go", "build", "-o", str(gc), "./cmd/gcontainers"], check=True, timeout=180)
        for mib in (24, 96, 240):
            with tempfile.TemporaryDirectory(prefix="fixture-", dir=work) as d:
                directory = Path(d)
                raw, archive, payload_pin, pairs = fixture(directory, mib)
                modes = [("stage-layer-graph-disk", raw), ("stage-oci-archive-graph", archive)]
                if mib == 24:
                    modes.insert(0, ("stage-layer-graph", raw))
                samples = {mode: [] for mode, _ in modes}
                # Rotate mode order between repetitions. No cache flushing.
                for i in range(3):
                    for mode, args in modes[i % len(modes):] + modes[:i % len(modes)]:
                        samples[mode].append(trial(gc, directory, mode, args, mib, payload_pin, pairs))
                for mode, rows in samples.items():
                    result = {"payloadMiB": mib, "mode": mode, "samples": rows,
                              "median": {key: statistics.median(row[key] for row in rows) for key in rows[0]}}
                    print("GRAPH_BENCHMARK " + json.dumps(result, sort_keys=True), flush=True)
    print("NATIVE_GRAPH_BENCHMARK_PASS", flush=True)


if __name__ == "__main__":
    main()

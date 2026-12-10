#!/usr/bin/env python3
"""Disposable hosted-runner differential test. No guest process is started."""
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import runpy
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import uuid

PREFIX = "gc-fixture"
MAX = 2 << 20
HEX = re.compile(r"[a-f0-9]{64}")
PIN = re.compile(r"sha256:[a-f0-9]{64}")


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def archive(rows):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=tarfile.USTAR_FORMAT) as t:
        for name, kind, data in rows:
            m = tarfile.TarInfo(name)
            m.type = kind
            m.mode = 0o755 if kind == tarfile.DIRTYPE else 0o600
            if kind == tarfile.REGTYPE:
                m.size = len(data)
                t.addfile(m, io.BytesIO(data))
            else:
                if kind in (tarfile.LNKTYPE, tarfile.SYMTYPE):
                    m.linkname = data
                t.addfile(m)
    return out.getvalue()


def layers():
    d, f, h, s = tarfile.DIRTYPE, tarfile.REGTYPE, tarfile.LNKTYPE, tarfile.SYMTYPE
    return [
        archive([(PREFIX, d, None), (PREFIX + "/lib", d, None),
                 (PREFIX + "/bin", d, None), (PREFIX + "/cache", d, None),
                 (PREFIX + "/lib/file", f, b"old"),
                 (PREFIX + "/bin/hard", h, PREFIX + "/lib/file"),
                 (PREFIX + "/bin/alias", h, PREFIX + "/lib/file"),
                 (PREFIX + "/bin/sym", s, "../lib/file"),
                 (PREFIX + "/cache/old", f, b"obsolete"),
                 (PREFIX + "/remove", f, b"remove"),
                 (PREFIX + "/keep", f, b"keep")]),
        archive([(PREFIX + "/lib/file", f, b"newer"),
                 (PREFIX + "/cache/new", f, b"new"),
                 (PREFIX + "/cache/.wh..wh..opq", f, b""),
                 (PREFIX + "/.wh.remove", f, b"")]),
    ]


def image_archive(raw_layers, ref, nonce, engine):
    config = encode({"architecture": "amd64", "os": "linux",
                     "config": {"Cmd": ["/gc-fixture/never-execute"],
                                "Labels": {"org.goreecloud.fixture": nonce}},
                     "rootfs": {"type": "layers", "diff_ids": [digest(b) for b in raw_layers]},
                     "history": [{"created_by": "inert fixture"} for _ in raw_layers]})
    expected = digest(config)
    if engine == "docker":
        cn = expected[7:] + ".json"
        paths = [digest(b)[7:] + "/layer.tar" for b in raw_layers]
        rows = [(cn, tarfile.REGTYPE, config)]
        rows += [(p, tarfile.REGTYPE, b) for p, b in zip(paths, raw_layers)]
        rows.append(("manifest.json", tarfile.REGTYPE, encode([
            {"Config": cn, "RepoTags": [ref], "Layers": paths}])))
    else:
        rows = []
        def put(media, b):
            pin = digest(b)
            rows.append(("blobs/sha256/" + pin[7:], tarfile.REGTYPE, b))
            return {"mediaType": media, "digest": pin, "size": len(b)}
        c = put("application/vnd.oci.image.config.v1+json", config)
        ls = [put("application/vnd.oci.image.layer.v1.tar", b) for b in raw_layers]
        media = "application/vnd.oci.image.manifest.v1+json"
        m = put(media, encode({"schemaVersion": 2, "mediaType": media, "config": c, "layers": ls}))
        m["annotations"] = {"org.opencontainers.image.ref.name": ref}
        m["platform"] = {"os": "linux", "architecture": "amd64"}
        rows += [("oci-layout", tarfile.REGTYPE, encode({"imageLayoutVersion": "1.0.0"})),
                 ("index.json", tarfile.REGTYPE, encode({"schemaVersion": 2,
                  "mediaType": "application/vnd.oci.image.index.v1+json", "manifests": [m]}))]
    return archive(rows), expected


def normalize(name):
    name = name.removeprefix("./").rstrip("/")
    require(name and not name.startswith("/") and all(p not in ("", ".", "..") for p in name.split("/")),
            "unsafe fixture export name")
    return name


def snapshot_tar(source):
    require(0 < source.stat().st_size <= MAX, "export size outside fixture bound")
    nodes = {}
    with tarfile.open(source, "r:") as t:
        for i, m in enumerate(t):
            require(i < 128, "export entry limit")
            if m.name in (".", "./"):
                continue
            n = normalize(m.name)
            if n != PREFIX and not n.startswith(PREFIX + "/"):
                continue
            require(n not in nodes, "duplicate fixture export member")
            if m.isdir():
                nodes[n] = ("d", None)
            elif m.issym():
                nodes[n] = ("s", m.linkname)
            elif m.islnk():
                nodes[n] = ("h", normalize(m.linkname))
            elif m.isfile():
                require(0 <= m.size <= MAX, "export file bound")
                f = t.extractfile(m)
                require(f is not None, "missing export payload")
                nodes[n] = ("f", f.read(MAX + 1))
            else:
                raise RuntimeError("unsupported export member")
    def resolve(n, visited):
        require(n not in visited and n in nodes, "invalid export hardlink")
        kind, v = nodes[n]
        if kind == "h":
            return resolve(v, visited | {n})
        require(kind == "f", "export hardlink target is not regular")
        return n, v
    return canonical(nodes, resolve)


def canonical(nodes, resolve):
    result, groups = {}, {}
    for n, (kind, v) in nodes.items():
        if kind in ("f", "h"):
            identity, payload = resolve(n, set())
            groups.setdefault(identity, []).append(n)
            result[n] = ("f", payload)
        else:
            result[n] = (kind, v)
    return result, sorted(tuple(sorted(g)) for g in groups.values())


def snapshot_native(root):
    nodes, identities = {}, {}
    def walk(p, n):
        require(len(nodes) < 128, "native entry bound")
        st = p.lstat()
        if stat.S_ISLNK(st.st_mode):
            nodes[n] = ("s", os.readlink(p))
        elif stat.S_ISDIR(st.st_mode):
            nodes[n] = ("d", None)
            for child in sorted(p.iterdir()):
                walk(child, n + "/" + child.name)
        elif stat.S_ISREG(st.st_mode):
            require(st.st_size <= MAX and stat.S_IMODE(st.st_mode) == 0o600, "native file bound or mode")
            nodes[n] = ("f", p.read_bytes())
            identities[n] = (st.st_dev, st.st_ino)
        else:
            raise RuntimeError("unsupported native entry")
    require([p.name for p in root.iterdir()] == [PREFIX], "unexpected native root entry")
    walk(root / PREFIX, PREFIX)
    return canonical(nodes, lambda n, _: (identities[n], nodes[n][1]))


def main():
    require(sys.argv[1:] == ["--hosted-ci"] and os.geteuid() != 0 and
            os.environ.get("GITHUB_ACTIONS") == "true" and
            os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted",
            "disposable GitHub-hosted nonroot CI only")
    helpers = runpy.run_path(str(Path(__file__).resolve().with_name("incumbent-export-qualification.py")))
    run, image_ids, image_identity = (helpers[k] for k in ("run", "image_ids", "image_identity"))
    def containers(base):
        ids = set(run(base + ["ps", "-aq", "--no-trunc"]).decode("ascii").splitlines())
        require(len(ids) <= 128 and all(HEX.fullmatch(i) for i in ids), "container inventory bound")
        return ids
    for name in ("docker", "podman", "go"):
        require(shutil.which(name) is not None, "required runner tool missing")
    with tempfile.TemporaryDirectory(prefix="gc-graph-") as tmp:
        work = Path(tmp).resolve()
        gc = work / "gcontainers"
        run(["go", "build", "-o", str(gc), "./cmd/gcontainers"], timeout=180)
        raw_layers = layers()
        args = []
        for i, b in enumerate(raw_layers):
            p = work / ("layer-" + str(i) + ".tar")
            p.write_bytes(b)
            args += [str(p), "tar", digest(b), str(len(b)), digest(b)]
        parent = work / "native"
        parent.mkdir(mode=0o700)
        report = json.loads(run([str(gc), "image", "stage-layer-graph", *args, str(parent), "--experimental"]))
        require(report["finalTreeVerified"] is True and report["executionAuthorized"] is False, "native graph failed")
        root = Path(report["directory"])
        require(root.parent == parent, "native output outside fixture")
        native = snapshot_native(root)
        disk = json.loads(run([str(gc), "image", "stage-layer-graph-disk", *args, str(parent), "--experimental"]))
        require(disk["finalTreeVerified"] is True and disk["diskBacked"] is True and
                disk["executionAuthorized"] is False, "disk graph failed")
        disk_root = Path(disk["directory"])
        require(disk_root.parent == parent and disk_root != root, "disk output outside fixture")
        require(snapshot_native(disk_root) == native, "disk and memory graph mismatch")
        require(set(parent.iterdir()) == {root, disk_root}, "unexpected named spool artifact")
        print("native disk/memory differential PASS; no named spool", flush=True)
        failures = []
        for engine, base in (
            ("docker", ["/usr/bin/docker", "--host", "unix:///var/run/docker.sock"]),
            ("podman", ["/usr/bin/podman", "--remote=false", "--root", str(work / "podman-root"),
                        "--runroot", str(work / "podman-run"), "--storage-driver", "vfs"]),
        ):
            try:
                before_i, before_c = image_ids(base), containers(base)
                nonce = uuid.uuid4().hex
                ref = "localhost/goreecloud-graph-fixture:" + nonce
                image, expected = image_archive(raw_layers, ref, nonce, engine)
                require(expected not in before_i, "fixture image already exists")
                source = work / (engine + ".tar")
                source.write_bytes(image)
                kind, pins = helpers["inspect_archive"](source)
                direct_parent = work / (engine + "-direct")
                direct_parent.mkdir(mode=0o700)
                direct_args = [str(gc), "image", "stage-" + kind + "-archive-graph",
                               str(source), digest(image), str(len(image)), *pins, str(direct_parent)]
                try:
                    run(direct_args)
                except RuntimeError:
                    pass
                else:
                    raise RuntimeError("direct stage accepted missing opt-in")
                direct = json.loads(run(direct_args + ["--experimental"]))
                require(direct["archive"]["diffIdsVerified"] is True and
                        direct["archive"]["configDigest"] == expected and
                        direct["stage"]["finalTreeVerified"] is True and
                        direct["stage"]["diskBacked"] is True and
                        direct["stage"]["executionAuthorized"] is False, "direct archive stage failed")
                direct_root = Path(direct["stage"]["directory"])
                require(direct_root.parent == direct_parent and
                        set(direct_parent.iterdir()) == {direct_root}, "unexpected direct stage artifact")
                require(snapshot_native(direct_root) == native, "direct archive graph mismatch")
                print(engine + " direct archive graph PASS; no intermediate layout or named spool", flush=True)
                cid, loaded = None, False
                try:
                    run(base + ["load", "-i", str(source)])
                    require(image_identity(base, ref) == expected, "loaded identity mismatch")
                    loaded = True
                    saved = work / (engine + "-actual-save.tar")
                    save = ["image", "save", "-o", str(saved)]
                    if engine == "podman":
                        save += ["--format", "oci-archive"]
                    run(base + save + [ref])
                    saved_kind, saved_pins = helpers["inspect_archive"](saved)
                    saved_parent = work / (engine + "-actual-direct")
                    saved_parent.mkdir(mode=0o700)
                    saved_report = json.loads(run([
                        str(gc), "image", "stage-" + saved_kind + "-archive-graph",
                        str(saved), digest(saved.read_bytes()), str(saved.stat().st_size),
                        *saved_pins, str(saved_parent), "--experimental"]))
                    require(saved_report["archive"]["diffIdsVerified"] is True and
                            saved_report["stage"]["finalTreeVerified"] is True and
                            saved_report["stage"]["diskBacked"] is True and
                            saved_report["stage"]["executionAuthorized"] is False,
                            "actual saved archive not verified")
                    saved_root = Path(saved_report["stage"]["directory"])
                    require(saved_root.parent == saved_parent and
                            set(saved_parent.iterdir()) == {saved_root}, "unexpected saved stage artifact")
                    require(snapshot_native(saved_root) == native, "actual saved archive graph mismatch")
                    print(engine + " actual multi-layer save direct graph PASS; format=" + saved_kind, flush=True)
                    name = "gc-graph-" + nonce
                    cid = run(base + ["create", "--pull=never", "--name", name, "--network=none",
                                      "--read-only", ref]).decode("ascii").strip()
                    require(HEX.fullmatch(cid) and cid not in before_c, "created identity mismatch")
                    state = lambda: run(base + ["inspect", "--format", "{{.State.Status}}", cid]).decode("ascii").strip()
                    require(state() in ("created", "configured"), "fixture not stopped")
                    exported = work / (engine + "-rootfs.tar")
                    run(base + ["export", "-o", str(exported), cid])
                    require(state() in ("created", "configured"), "fixture state changed")
                    observed = snapshot_tar(exported)
                    if native != observed:
                        print(engine + " difference: paths/content=" + str(native[0] != observed[0]) +
                              " hardlink-groups=" + str(native[1] != observed[1]), flush=True)
                        raise RuntimeError("native/incumbent graph mismatch")
                    print(engine + " multi-layer differential PASS", flush=True)
                finally:
                    if cid is not None and HEX.fullmatch(cid) and cid not in before_c:
                        require(state() in ("created", "configured"), "refuse non-stopped cleanup")
                        run(base + ["rm", cid])
                    if loaded:
                        require(image_identity(base, ref) == expected, "refuse changed image cleanup")
                        run(base + ["image", "rm", ref])
                    require(containers(base) == before_c and image_ids(base) == before_i, "fixture cleanup inventory mismatch")
                    print(engine + " exact stopped-container and image cleanup verified", flush=True)
            except (OSError, KeyError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
                print(engine + " differential failed: " + str(exc), flush=True)
                failures.append(engine)
        require(not failures, "incumbent graph differential failed")
    print("INCUMBENT_GRAPH_QUALIFICATION_PASS", flush=True)


if __name__ == "__main__":
    main()

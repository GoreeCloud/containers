# GoreeCloud Containers

**Build anywhere. Deploy everywhere. Own everything.**

A self-hosted, local-first container platform in early development. The goal is one system for building images, running containers without root, and deploying applications, with no Docker or Podman installation required.

**This is an early development version.** It can run one container at a time from a downloaded or imported image, without root. There is no installer or release, and it is not ready for everyday use. Do not use it for anything you cannot lose.

## What works today

| Part | What it does |
| --- | --- |
| [`gccontainers`](cmd/gccontainers) | Checks your computer, starts a private engine, and plans, runs, inspects, stops and removes containers. Keeps, backs up and restores their volumes. Joins them to private networks and offers their ports on your computer. |
| [Inventory adapter](adapters/containerd/inventory) | Reads containers and images from containerd. It has no write operations. |
| [Local transport](adapters/containerd/transport) | Connects only to a private local socket served by the expected user, and limits reply sizes. |
| [Engine qualification](tests/qualification) | Builds hardened runc and containerd from pinned source, then runs real containers through start, crash, recovery and removal. |
| [Advisory gate](tools/advisories.py) | Fails when anything compiled in has a known vulnerability. |

Only Linux on amd64 has been tested. See [what works and its limits](docs/IMPLEMENTED%20FEATURES.md) and [what is planned](docs/PLANNED%20FEATURES.md).

## Try it

You need Linux on amd64 with systemd and cgroup v2, plus git, Podman and about 10 GB of free disk to build the engine programs. Podman is only for building.

```
tests/qualification/qualify.sh fetch image modules build
alias gccontainers="$PWD/.qualification/out/gccontainers --engine-dir $PWD/.qualification/out"
gccontainers engine check
```

If the check finds a problem, it tells you how to fix it. Then get an image and describe a container in `web.json`:

```
gccontainers engine start
gccontainers image import app.tar
gccontainers image list
```

To download an image instead, use its full name. Without a digest, the command tells you the current one:

```
gccontainers image pull docker.io/library/alpine:3
gccontainers image pull docker.io/library/alpine:3@sha256:...
```


```json
{
  "apiVersion": "goreecloud.container/v1alpha1",
  "name": "web",
  "image": "localhost/app:v1",
  "memory": "256MiB"
}
```

```
gccontainers plan web.json
gccontainers run web.json
gccontainers logs web
gccontainers stop web
gccontainers remove web
gccontainers engine stop
```

To keep files after a container is removed, give it a volume: `"volumes": [{"name": "data", "path": "/data"}]`. Then, with the container stopped:

```
gccontainers volume backup data data.tar
gccontainers volume restore data-copy data.tar
```

To let containers reach each other by name, give them the same network. To use one from your computer, publish a port:

```json
"network": "web",
"ports": [{"host": 8080, "container": 80}]
```

Only your own computer can use that port. For other computers, add an address on purpose: `"address": "0.0.0.0"`.

A container cannot reach the internet unless you say so. Even then, your computer and your home network stay out of its reach:

```json
"internet": true
```

To have a container start again after a crash, and with the computer:

```json
"restart": "always"
```

```
gccontainers engine autostart on
```

A container that you stop stays stopped until you run it again. For a job that should only be repeated if it fails, use `"on-failure"`.

A backup is not encrypted. To encrypt it on the way out, write it to standard output: `gccontainers volume backup data - | age -r KEY > data.tar.age`.

`gccontainers help` lists everything. To repeat all engine tests and the vulnerability check, run `tests/qualification/qualify.sh all` and `python3 tools/advisories.py .qualification/evidence/packages-*.tsv`. The kit runs in throwaway containers and does not touch containers you already have.

## Your infrastructure, not ours

This software never contacts GoreeCloud servers. When there is something to deploy, you will run it on your own machines with your own accounts and credentials.

## More

[Architecture](ARCHITECTURE.md) · [Roadmap](docs/ROADMAP.md) · [Objectives](docs/COMPETITIVE-OBJECTIVES.md) · [Third-party components](IMPORTS.md) · [Security](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Changelogs](docs/CHANGELOGS.md) · [Integrations](docs/INTEGRATIONS.md)

Original source is licensed under [Apache-2.0](LICENSE).

---

Internal document revision: rev.6. Last edited: 2026-12-26T10:16:47Z.

# GoreeCloud Containers

**Build anywhere. Deploy everywhere. Own everything.**

A self-hosted, local-first container platform in early development. The goal is one system for building images, running containers without root, and deploying applications, with no Docker or Podman installation required.

**There is nothing to install yet.** This repository currently holds the first tested foundations. Do not use it for real workloads.

## What works today

| Part | What it does |
| --- | --- |
| [Inventory adapter](adapters/containerd/inventory) | Reads containers and images from containerd. It has no write operations. |
| [Local transport](adapters/containerd/transport) | Connects only to a private local socket served by the expected user, and limits reply sizes. |
| [Engine qualification](tests/qualification) | Builds hardened runc and containerd from pinned source, then runs real containers through start, crash, recovery and removal. |
| [Advisory gate](tools/advisories.py) | Fails when anything compiled in has a known vulnerability. |

Only Linux on amd64 has been tested. [Features](docs/FEATURES.md) separates what exists from what is planned.

## Try it

Run the tests (Go 1.26 or later):

```
go test ./...
```

Reproduce the engine qualification (git and Podman, about 10 GB of free disk):

```
tests/qualification/qualify.sh all
python3 tools/advisories.py .qualification/evidence/packages-*.tsv
tests/qualification/qualify.sh clean
```

It runs in throwaway containers and does not touch containers you already have.

## Your infrastructure, not ours

This software never contacts GoreeCloud servers. When there is something to deploy, you will run it on your own machines with your own accounts and credentials.

## More

[Architecture](ARCHITECTURE.md) · [Roadmap](docs/ROADMAP.md) · [Objectives](docs/OBJECTIVES.md) · [Third-party components](IMPORTS.md) · [Security](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md)

Original source is licensed under [Apache-2.0](LICENSE).

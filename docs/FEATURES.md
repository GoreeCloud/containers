# Features

## Implemented and tested (Linux amd64, development only)

- Read container and image records from one containerd namespace, sorted, bounded, and with labels and settings left out.
- Refuse sockets that other users could reach or replace.
- Build runc and containerd from pinned source without network access, and check that the results are reproducible.
- Exercise real containers: start, confinement, memory limit, exit status, stop, removal, daemon crash and recovery, and shim crash.

## Planned

- `gccontainers` command: `run`, `build`, `pull`, `push`, `inspect`, `compose`, `images`, `volumes`, `networks`, `pods`, `clusters`, `deploy`, `migrate`, `backup`, `restore`, `health`.
- Standalone, server, cluster and federated modes.
- Web and desktop workspaces, a remote agent and a private registry.

| Signature feature | Status |
| --- | --- |
| Universal Workload | Planned |
| Live Topology | Planned |
| Application Capsules | Planned |
| SafeDeploy | Planned |
| Timeline | Planned |
| Migration Studio | Planned |
| Storage Intelligence | Planned |
| Adaptive Resource Management | Planned |

## GoreeCloud platform integration

UI, Mesh, Identity, Open Sync, Wardveil and GoreeShield: none is integrated yet.

# Objectives

1. Run containers natively, with no Docker or Podman installed.
2. Work offline and on one machine first. Clusters are optional.
3. Tell people what will not work before starting it, not after.
4. Make recovery something that is tested, not assumed.
5. Keep every installation independent of GoreeCloud's own servers.

## Targets

| Target | Latest observation |
| --- | --- |
| Idle management services under 100 MiB | containerd alone: about 45 to 52 MiB. The management layer does not exist yet. |
| Cached lightweight start under 2 seconds | 0.17 to 0.42 seconds across 20 starts of a tiny test image, polled every 0.1 seconds. |
| No Docker or Podman needed | Not met. The qualification itself runs inside Podman. |
| Verified restore | Not started. |

Observed on 22 December 2026 on one shared 8-core Debian 13 virtual server. These are single-machine observations, not benchmarks.

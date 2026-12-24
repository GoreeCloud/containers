# Competitive objectives

1. Run containers natively, with no Docker or Podman installed.
2. Work offline and on one machine first. Clusters are optional.
3. Say what will not work before starting, not after.
4. Make recovery something that is tested, not assumed.
5. Keep every installation independent of GoreeCloud's own servers.

## Compared with today's tools

Docker and Podman do far more than this project does now. Neither has been benchmarked against it.

| Area | Docker, Podman | Here |
| --- | --- | --- |
| Networks, volumes, builds, registries, Compose | Yes | Not yet |
| Unsupported settings | Handling varies by field and tool | Every one is named, and nothing starts |
| Rootless problems | Often appear as low-level errors | Checked first, with a fix for each |
| Default container | Has a network and writable files | Has neither |

## Targets

| Target | Latest observation |
| --- | --- |
| Idle management services under 100 MiB | See the live test's `engine-memory` line. The rest of the management layer does not exist yet. |
| Cached lightweight start under 2 seconds | 0.17 to 0.42 seconds across 20 starts of a tiny test image, using the engine directly, on 22 December 2026 |
| No Docker or Podman needed | Met for running a container. Building the engine programs still uses Podman. |
| Verified restore | Not started |

These are observations from shared machines, not benchmarks.

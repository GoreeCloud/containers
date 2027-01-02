# Competitive objectives

Internal document revision: rev.4. Last edited: 2027-01-02T17:46:29Z.

1. Run containers natively, with no Docker or Podman installed.
2. Work offline and on one machine first. Clusters are optional.
3. Say what will not work before starting, not after.
4. Make recovery something that is tested, not assumed.
5. Keep every installation independent of GoreeCloud's own servers.

## Compared with today's tools

Docker and Podman do far more than this project does now. Neither has been benchmarked against it.

| Area | Docker, Podman | Here |
| --- | --- | --- |
| Builds, Compose, a registry of your own | Yes | Not yet |
| Address of a published TCP or UDP port | Docker: every address, unless one is given | This computer only, unless one is given |
| Volume backup | Docker needs a helper container or its desktop app; Podman exports a tar file | Built in, with a checksum, encrypted if wanted, and read back before it counts |
| Unsupported settings | Handling varies by field and tool | Every one is named, and nothing starts |
| Rootless problems | Often appear as low-level errors | Checked first, with a fix for each |
| Default container | Has a network and writable files | Has neither |

## Targets

| Target | Latest observation |
| --- | --- |
| Idle management services under 100 MiB | See the live test's `engine-memory` line. The rest of the management layer does not exist yet. |
| Cached lightweight start under 2 seconds | 0.17 to 0.42 seconds across 20 starts of a tiny test image, using the engine directly, on 22 December 2026 |
| No Docker or Podman needed | Met for running a container. Building the engine programs still uses Podman. |
| Verified restore | Met for volumes. Images and settings are not covered yet |

These are observations from shared machines, not benchmarks.

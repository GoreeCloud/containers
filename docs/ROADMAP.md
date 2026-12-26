# Roadmap

Internal document revision: rev.4. Last edited: 2026-12-26T04:32:03Z.

Order matters here; there are no dates.

1. **Foundation (done).** Pinned engines, live lifecycle evidence, guarded read-only access.
2. **First usable version (done).** A local `gccontainers` that can plan, run, inspect, stop and remove a container, with clear ownership of what it created.
3. **Images, networking and storage (current).** Volumes with backup and restore, private networks with names, ports, and pulls with digest checks are done. Next are automatic restart, internet access when asked for, and builds.
4. **Applications.** Compose files with explicit reporting of unsupported fields, health and dependencies, a registry.
5. **Interfaces and platform.** Accessible web and desktop workspaces, and the six GoreeCloud platform integrations.
6. **Clusters.** Optional scheduling, rolling updates and node recovery.

A release needs current vulnerability, licence, recovery and platform-integration evidence for exactly what is being released.

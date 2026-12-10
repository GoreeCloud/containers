# Workload migration between container engines (planning only)

Owner direction (December 9, 2026): Docker, Podman and GoreeCloud Containers are mandatory coexisting installations on all authorized current and future GoreeCloud servers. See [the coexistence standard](THREE-ENGINE-COEXISTENCE.md). This supersedes earlier optional-engine installation and replacement plans. The native engine remains independent of Docker and Podman as transitive runtime dependencies. Prefer verified first-party capabilities where appropriate, and preserve healthy workloads until a specific migration is independently qualified and authorized. No engine removal is implied by migration.

1. Inventory *read-only* all workloads, OCI images, Compose files, bind mounts, named volumes, networks, secrets, ports, users, restart policies, and backup/restore ownership.
2. Define a per-workload compatibility matrix, including Compose features and unsupported flags; refuse unknown directives rather than silently ignoring them.
3. Implement interoperable OCI image import/export and Compose parsing. Do not copy credentials or secrets into the public repository.
4. Run production-like applications in isolated **VPS Mesh staging** with dedicated test data. Validate security, privacy, health, networking, throughput, resource use and incident recovery.
5. Rehearse real restore and rollback, then select individual low-risk canary workloads. Preserve the working incumbent and original data until accepted.
6. Select the destination engine only for verified workloads. Record exact evidence, owner authorization for consequential cutovers, and remove obsolete configurations only after explicit decommissioning approval.

**Infrastructure boundary:** Apply the authoritative host authorization and placement policy. Every authorized current and future server requires all three engines; unsupported or unqualified installation is a provisioning blocker. Do not deploy to decommissioned or unauthorized hosts. Dedicated isolated native-only qualification fixtures are not the general server standard.

**Current state:** no Docker/Podman workload migrated, no legacy engine removed, no production service changed.

## Optional read-only incumbent census

Run `python3 scripts/docker-migration-census.py --read-only` only on an authorized Docker host with existing local socket access. No elevation, Docker installation, context change, environment expansion, Compose file parsing or daemon mutation. The helper uses the fixed root-owned /usr/bin/docker, local Unix socket, sanitized process environment and bounded projected metadata queries, suppresses underlying errors, and prints aggregate capability usage only. It does not export image/container names, IDs, project names, mount paths, ports, IPs, commands, environment values or logs. A changing container census or invalid observation refuses a migration decision. It does not prove an atomic snapshot or classify any service as compatible. The native Go engine does not invoke or depend on this helper.

Compare the aggregate against independently verified native features before selecting a workload; never substitute it for an authorized private per-workload compatibility and restore rehearsal. For this ecosystem, prioritize writable volumes, native multi-service networking and DNS, controlled ingress, durable restart and host-reboot recovery, executable OCI images, dependency health, config/secret handling, and transactional rollback before broad migration. Keep optional Compose compatibility distinct from the native engine. Docker's supported model is documented at https://docs.docker.com/engine/, https://docs.docker.com/engine/storage/volumes/, https://docs.docker.com/compose/how-tos/networking/, and https://docs.docker.com/compose/how-tos/startup-order/. Do not publish host-specific inventories or secrets in this public repository.

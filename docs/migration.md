# Migration from Docker and Podman (planning only)

Founder direction (November 15, 2026): after verified stable acceptance, GoreeCloud Containers is the **required default and first-priority deployment path** for GoreeCloud workloads. Docker, Docker Compose, and Podman are optional, second-priority compatibility/deployment alternatives and **must not be mandatory transitive runtime dependencies** of the stable engine. Older Docker Compose-first instructions are superseded for this target architecture. **Transitional operating rule:** existing functional Docker/Podman stacks remain in service without forced cutover until equivalent native capabilities, staging tests, data integrity, and rollback are verified. Migration is a controlled change, not an immediate removal of established engines.

1. Inventory *read-only* all workloads, OCI images, Compose files, bind mounts, named volumes, networks, secrets, ports, users, restart policies, and backup/restore ownership.
2. Define a per-workload compatibility matrix, including Compose features and unsupported flags; refuse unknown directives rather than silently ignoring them.
3. Implement interoperable OCI image import/export and Compose parsing. Do not copy credentials or secrets into the public repository.
4. Run production-like applications in isolated **VPS Mesh staging** with dedicated test data. Validate security, privacy, health, networking, throughput, resource use and incident recovery.
5. Rehearse real restore and rollback, then select individual low-risk canary workloads. Preserve the working incumbent and original data until accepted.
6. Promote to the default engine only for verified workloads. Record exact evidence, owner authorization for consequential cutovers, and remove obsolete configurations only after explicit decommissioning approval.

**Infrastructure boundary:** Primary Laptop for development and administration; VPS Mesh is the centralized hosting target. Retiring legacy servers remain migration-only, with no new workloads, agents or configurations. Do not deploy this prototype to legacy infrastructure.

**Current state:** no Docker/Podman workload migrated, no legacy engine removed, no production service changed.

## Optional read-only incumbent census

Run `python3 scripts/docker-migration-census.py --read-only` only on an authorized Docker host with existing local socket access. No elevation, Docker installation, context change, environment expansion, Compose file parsing or daemon mutation. The helper uses the fixed root-owned /usr/bin/docker, local Unix socket, sanitized process environment and bounded projected metadata queries, suppresses underlying errors, and prints aggregate capability usage only. It does not export image/container names, IDs, project names, mount paths, ports, IPs, commands, environment values or logs. A changing container census or invalid observation refuses a migration decision. It does not prove an atomic snapshot or classify any service as compatible. The native Go engine does not invoke or depend on this helper.

Compare the aggregate against independently verified native features before selecting a workload; never substitute it for an authorized private per-workload compatibility and restore rehearsal. For this ecosystem, prioritize writable volumes, native multi-service networking and DNS, controlled ingress, durable restart and host-reboot recovery, executable OCI images, dependency health, config/secret handling, and transactional rollback before broad migration. Keep optional Compose compatibility distinct from the native engine. Docker's supported model is documented at https://docs.docker.com/engine/, https://docs.docker.com/engine/storage/volumes/, https://docs.docker.com/compose/how-tos/networking/, and https://docs.docker.com/compose/how-tos/startup-order/. Do not publish host-specific inventories or secrets in this public repository.

# Mandatory three-engine server coexistence

Owner direction, December 9, 2026. This direction supersedes earlier plans to make Docker or Podman optional installations, to remove either engine after native acceptance, or to require incumbent-free general-purpose servers. Reconcile with authoritative OpenCloud documentation when accessible.

## Requirements

Every authorized current and future GoreeCloud server shall have Docker, Podman and GoreeCloud Containers deployed in separately verified, supported configurations. Deployment does not require every engine to run a workload or expose a daemon or network listener. A missing, unverified or incompatible installation is an explicit provisioning blocker, not a silent exception. Dedicated isolated qualification environments may retain their exact native-only experimental test conditions; that test is not the general server admission policy.

Proposed workload allocation (subject to workload compatibility and owner policy):
- Docker: established Compose stacks and third-party workloads requiring Docker compatibility.
- Podman: rootless and daemonless workload execution, isolated development, build and test workflows.
- GoreeCloud Containers: first-party native capabilities and qualified workloads within the exact supported release scope. Extend that scope only after security, interoperability and recovery qualification.

These roles are not exclusive; each workload receives an explicit engine assignment and rationale. A healthy workload is not migrated solely to meet an engine installation requirement. The native runtime remains independently functional without Docker or Podman as runtime dependencies.

## Isolation and retention

Preserve independent stores, sockets, namespaces, service identities, cgroups, port allocations, networks, secrets and backup ownership. Do not install Docker CLI replacement aliases, share writable runtime storage, start unnecessary privileged listeners, or enable implicit remote contexts. Assign a canonical application/component identity across engines. Apply the existing aggregate per-host component retention targets across all physical stores, including development and test copies; permit explicit bounded coexistence, scaling and rollback exceptions without deleting protected resources. Count engine installations separately from workload resource quotas.

## Provisioning admission

Verify authorized host, OS and architecture, free storage and RAM, package provenance and version, proposed package transaction, engine identity and isolation, existing workload health, supported release and independent signing trust, owner-local installation requirements, scoped non-mutating health checks, rollback and recovery. Require all three installations to be independently evidenced before declaring host compliance. Record partial compliance without changing production or bypassing permissions.

GoreeCloud Containers v0.1.0 is an owner-signed scoped Stable Linux amd64 CLI release, not general production readiness. Its release only authorizes qualified owner-local nonroot private staging on the two admitted hosts, with separately pinned runc 1.6.0. Follow its reviewed signed-envelope and installation procedure; no global install or automatic cutover is authorized. Future hosts require qualification before use.

Integrate status and governance with GoreeCloud UI, Mesh, Identity, Open Sync Cloud, Wardveil and GoreeShield as their applicable capabilities mature. Preserve the authoritative OpenCloud roles, policy and CLI registry. No installation or mutation is performed by this document.

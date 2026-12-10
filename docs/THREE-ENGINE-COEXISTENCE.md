# Mandatory three-engine server coexistence

Owner direction, December 9, 2026: three-engine coexistence is the mandatory transitional target, not the permanent architecture. The subsequent founder direction requires permanent native replacement of Docker and Podman after independent qualification. The OpenCloud Container Deployment Priority Policy section 7 was updated and verified by digest readback.

## Requirements

During transition, every authorized current and future GoreeCloud server shall have Docker, Podman and GoreeCloud Containers deployed in separately verified, supported configurations. Deployment does not require every engine to run a workload or expose a daemon or network listener. A missing, unverified or incompatible installation is an explicit provisioning blocker, not a silent exception. Dedicated isolated qualification environments may retain their exact native-only experimental test conditions; that test is not the general server admission policy.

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


## Read-only host presence preflight

From a reviewed source checkout, run `python3 -I -B scripts/three-engine-host-preflight.py --self-test` for inert fixture tests, or `python3 -I -B scripts/three-engine-host-preflight.py --read-only` as the unprivileged host operator on Linux. The latter checks a bounded set of conventional executable locations, rejects symlink and writable-file candidates, and detects cross-engine same-inode aliases. It does not invoke an engine, start a service, change an installation, inspect private native staging directories, or emit local paths. A missing candidate means not observed in that limited scope, not proof of global absence. The report cannot detect distinct-file wrappers or establish release authenticity, engine identity, socket safety, storage isolation, workload health or recovery.

The preflight returns 0 only for successful synthetic tests; live reports exit 1 because provisioning compliance remains unverified, and invalid/unavailable invocation exits 2. Do not treat executable presence as acceptance. The existing native-only census remains an isolated qualification fixture. Full admission requires independent signed-release and runtime evidence described above. CI runs the six synthetic regressions without executing real container engines.


## Read-only storage and socket isolation census

Run `python3 -I -B scripts/engine-storage-isolation-audit.py --self-test` for seven temporary-fixture tests, or `python3 -I -B scripts/engine-storage-isolation-audit.py --read-only` as an unprivileged Linux host operator. The live census checks conventional Docker and Podman rootful/rootless storage paths and local Unix socket paths, plus the conventional per-user GoreeCloud runtime-state directory. It compares resolved filesystem identities and storage ancestor identities across engines, reports same-object or nested-root conflicts, flags world-writable and unexpected-type candidates, and returns only aggregate counts and engine pair labels. It does not connect to sockets, execute engines, modify storage, or disclose paths.

This is bounded metadata observation, not complete storage-root discovery: custom engine configuration, alternate mount namespaces, bind mounts outside observed ancestry, native image stores and private staging, all users' rootless stores, ACLs, socket peer identities, TCP listeners, service identities and runtime health are outside scope. An inaccessible candidate is unknown; a missing candidate is not proof of absence. Unexplained storage residue is not a deletion candidate. No observed conflict does not establish isolation. Live invocation exits 1 without granting admission or deletion authority, invalid/unavailable invocation exits 2, and successful synthetic tests exit 0. CI runs the synthetic fixtures independently of the presence preflight.


## Ownership registry and network claim validation

The prototype resource-registry preflight accepts a bounded UTF-8 JSON snapshot on standard input: schemaVersion 1, host (the independently selected host identifier), and assignments (array of engine, store, kind, id, component, role records). Use `python3 -I -B scripts/resource-registry-preflight.py --validate EXPECTED_HOST` in an authorized private environment. Component identifiers use application/component syntax. Unknown fields, duplicate JSON keys, duplicate physical object identities, store aliases across engines, wrong hosts and invalid role/kind combinations are refused. Input is limited to 2 MiB and 10,000 assignments. Outputs contain only aggregate counts. This is structural validation, not authenticated provenance, freshness, trusted host identity, ownership verification, or a persistent registry implementation. Do not place actual assignments or private identifiers in the public repository. A future authenticated private registry must integrate with the Go discovery evaluator.

The network claim audit accepts a bounded JSON envelope (schemaVersion 1, claims array of engine, protocol, address, port). Run `python3 -I -B scripts/engine-network-isolation-audit.py --audit` with private normalized single-host port claims on standard input. It compares TCP, UDP and SCTP independently, detects equal and wildcard bind overlap, normalizes IPv4-mapped IPv6, and conservatively flags IPv6 wildcard versus IPv4. It emits only counts and engine pairs, not addresses or ports. It does not bind, connect, scan, change firewall rules or inspect live engines. Claims must be independently collected and attributed; host network mode, socket reuse, namespaces, NAT, unmanaged listeners, IPv6-only settings and omitted engines remain separate checks. No detected conflict does not establish network isolation.

Both scripts return 0 for passing synthetic tests (`--self-test`), 1 for a valid non-admitting report, and 2 for refused input. Neither grants deployment or deletion authority. The next integration must authenticate registry snapshots and verify complete local runtime observations before admission or retention enforcement.

## Eventual native-only target

Implement required Docker and Podman capabilities natively, including compatible OCI and Docker image formats, registries, builds, Compose-compatible orchestration, rootless/rootful operation, networking, persistent storage, health checks, restart/recovery and required CLI/API behavior. Use vetted dependencies without either incumbent as a runtime dependency. Benchmark equivalent workloads before claiming resource savings. Retire incumbent engines only after all workload dependencies are migrated or otherwise resolved, tested restore and rollback evidence is accepted, and owner-approved per-host decommissioning is complete. Qualified future servers may then be native-only. The transitional preflight is not a permanent requirement for such accepted hosts.

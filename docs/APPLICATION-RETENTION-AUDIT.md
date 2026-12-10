# Application retention audit (experimental)

Subordinate to OpenCloud governing documentation; synchronization pending because the owner keyring is locked. This is an isolated evaluator, not a runtime or cleanup feature.

Per host and independently deployable component: one production image, two rollback images, one development image, one testing image; one production, one development and one testing container. Zero failed objects, stopped production containers and orphan containers is a target only, never authority to delete. Explicit exceptions are needed for scaling and deployment overlap.

The evaluator accepts normalized single-host inventory across Docker, Podman and GoreeCloud stores. Distinguish physical copies from tags and rootless from rootful stores; do not count one store twice via adapters. Unknown ownership or role makes coverage incomplete; duplicate identities are rejected. Caller completeness is not proof. Findings are not deletion candidates. Shared-image ownership requires upstream reconciliation.

Next: bounded engine adapters; application-wide aggregate and byte quotas; expiration (development 72h idle, test images 24h, test containers on completion); exceptions; read-only CLI/API; privacy-minimized UI and mandatory platform integrations; protected rollback/dependency checks; lock and revalidation before explicit deletion; synthetic and isolated pilot tests. Never delete persistent data or use global prune. No production rollout until qualification and documentation reconciliation. Extended storage archives require verified restoration and separate limits; no live engine-root relocation onto generic network mounts.

## Discovery reconciliation candidate

`Discover` joins sanitized physical object observations to separately authenticated operator registry assignments. Runtime labels and tags are hints only, not authority. A canonical store must not be reported by multiple engine adapters. All observed containers (running or stopped) contribute image references; missing links, stale assignments and unresolved ownership mark coverage incomplete. An unreferenced count is not proof of safe reclamation. The function performs no engine calls and exposes no deletion list. Store identity, adapter completeness, role truth, shared ownership and live dependency verification remain upstream requirements. The discovery tests are synthetic; live engine adapter integration is not yet implemented.

## Mandatory coexistence (December 9, 2026)

Docker, Podman and GoreeCloud Containers are all required on every authorized server, current and future. See [three-engine coexistence](THREE-ENGINE-COEXISTENCE.md). Resource quotas apply to workload objects, never to engine installation count. Preserve independent engine stores, and report declared per-workload engine assignments and bounded exceptions. Cross-engine duplicate images may be necessary for compatibility, recovery or test work; neither an unreferenced image nor exceeding a quota authorizes removal. This evaluator does not establish host provisioning compliance.

## Protection review and signed registry envelope

The pure Go Protect evaluator requires independently verified ownership, inventory, dependencies, recovery, data safety and lifecycle evidence, expiry, and a development/testing/failed role. Active, referenced, shared, rollback, persistent-data, recovery-artifact and pending-operation flags block review. Unknown facts must leave the corresponding evidence gates false; no volume or other unsupported object is accepted. Review eligibility only advances an object to further review; deletion authorization is always false. The caller must establish evidence truth, exact identity, coherent snapshot, and revalidation before any future execution; no live adapter is connected.

VerifyRegistrySignature checks Ed25519 over a domain-separated, length-prefixed exact payload envelope bound to host, revision and issue/expiry times. The maximum validity interval is one hour and payload limit 2 MiB. The expected host, exact current revision, public key, independent SHA-256 public-key pin and trusted clock must come from authenticated local policy. The verifier does not parse assignments, persist revisions, prevent replay of an otherwise valid current revision, perform key enrollment/revocation, or establish ownership truth. Do not reuse the release signer or enroll a test key. Connect strict payload parsing and authenticated identity/revision custody before consuming real records; no live ownership authority, signing service, or deletion path is implemented.

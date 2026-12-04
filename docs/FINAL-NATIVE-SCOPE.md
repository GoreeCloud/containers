# GoreeCloud Containers 0.1.0 — proposed first release scope

Status: final-version qualification only. NOT release authorization.
Version 0.1.0 identifies the intended build; the independently accepted,
owner-signed distribution determines release status. No production migration.

Supported target: owner-local, unprivileged Linux amd64, only the two
previously admitted hosts, using the exact pinned separately installed
runc 1.6.0 and bounded private delegated staging workspace. No runc binary,
GUI, Android, web client, or external runtime is distributed here.

The native commands retain the existing strict command grammar, digest
and size pins, actual launcher-scope membership and admission checks.
One to three instances, at most two dependency waves, bounded immutable
offline static workloads, read-only rootfs, bounded temporary scratch,
nonroot guest identity, no sockets or networking, no persistent user
data mounts. Explicit owner confirmation for allowed local operations.
Recovery is limited to qualified receipt-bound completed boundaries;
not arbitrary crash or general-purpose application recovery. The
inspection and offline planning allowlist remains unchanged.

No remote management, automated service migration, network service,
general Compose support, live upgrade, persistent data service, or
unqualified preview capability. GoreeCloud Identity is DEFERRED to the
following Stable version, not passed or bypassed.

Required before official release: exact source authority and notices,
fresh dependency/security review, reproducible final binary and SBOM,
both-host runtime and recovery qualification of exact bytes, authenticated
install/rollback, independent owner public trust and signature, protected
default-branch admission, final published artifact verification.

# Dedicated patched OCI runtime qualification

This is a proposed qualification correction, not production runtime
acceptance. A target with system runc 1.5.3 correctly refuses the current
1.6.0 security floor. Never weaken that floor to obtain a passing canary.

The Go engine admits one additional exact canonical path:
`/usr/local/libexec/goreecloud-containers/runc`. This is outside ordinary
Docker/containerd executable lookup paths. Selection is explicit and
process-local through a PATH containing that dedicated directory first;
no global PATH, Docker configuration, package-managed binary or service
is changed. The fixed amd64 runc 1.6.0 SHA-256 is
`84da88622bbfa6dcccf52262ef52e81847ff5831190be71fdc7db1358bd199a4`.
The engine checks every parent directory is root:root, real and not
group/world writable, the file is root:root 0755, regular, single-linked,
without special bits, exact size and hash, and rechecks file identity and
metadata after hashing. The existing version and per-operation runtime
safety gates still apply. Do not create symlinks or allow arbitrary
custom executable paths. Future updates require new reviewed pins.

Use only the authenticated upstream release
https://github.com/opencontainers/runc/releases/tag/v1.6.0 and the
independently reviewed release keyring and signature. An authorized
administrator must install the exact binary into an otherwise unused
dedicated path, after inspecting permissions and checking incumbent
Docker/containerd configuration and executable lookup. No overwriting
an existing runtime, editing system-managed binaries, changing shared
PATH or restarting an incumbent service. The verifier is not a privilege
grant; no automated root installation is supplied.

The isolated stack fixtures now reject missing or wrong runtime bytes
before editing a dedicated scope, and only select the dedicated VPS
path or the previously qualified laptop/disposable-CI path. Fresh
target tests must include preflight, real rootless lifecycle and
confinement, crash recovery, rollback, resource controls, inactive
scope and unchanged incumbent workload census. Preserve failed test
evidence. The previous version-floor refusal is not a successful live
runtime test. Restricted RC distribution remains inspection-only;
native production release, signatures, main admission and supported
scope are still separate gates.

# Deletion evidence

The rootless runtime adapter captures the original private state root and exact caller-owned runtime directory before delete. A successful runtime command only completes the mutation if the anchored ID path is absent and the original state root still matches. Retained directories, replacement symlinks, runtime failure or missing pre-deletion metadata preserve the pending journal. IDs journal and locks are reserved. runc list currently mistakes GoreeCloud's lock/journal directories for runtime containers, so no failed state query or noisy listing is used as absence proof. This confirms metadata absence, not independent process death or absence of an externally recreated instance; same-UID attacks and state-root/mount races remain outside the guarantee.

The explicit nonproduction `bash scripts/oci-concurrency-smoke.sh --execute` fixture runs two independent first-party guests simultaneously in the same private runtime state root. It verifies all six namespaces are distinct from host and sibling, both guests' UID/GID, no-new-privileges, seccomp, zero capabilities, per-guest cgroup resource limits, concurrent wait/stop and delete, and an empty journal census. Both guests self-expire on failure. This is not arbitrary stack execution or Stable acceptance.

## December 4, 2026 — patched runtime concurrency requalification

The laptop fixture now requires the previously qualified root-owned runc 1.6.0 binary (SHA-256 `84da88622bbfa6dcccf52262ef52e81847ff5831190be71fdc7db1358bd199a4`) and a fresh dedicated delegated user scope. The scope must have a finite outer budget of 2 CPUs, 512 MiB and 128 tasks; the script moves only its own launcher into that scope's new child, enables CPU/memory/PID controllers in the empty parent and requires the existing engine staging guard. It refuses normal login scopes before creating any guest. Each guest must remain in that dedicated subtree, with the original per-guest limits of 0.5 CPU, 64 MiB and 32 PIDs.

For the authorized nonproduction laptop only, after checking the exact runtime pin, available capacity and a unique inactive unit name:

```sh
GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off GOENV=off GOMAXPROCS=2 GOFLAGS=-p=2 \
  systemd-run --user --scope --unit=gc-containers-canary-concurrency-UNIQUE \
  -p Delegate=yes -p CPUQuota=200% -p MemoryMax=512M -p TasksMax=128 \
  /usr/bin/bash scripts/oci-concurrency-smoke.sh --execute
```

Verify successful fixture output and independently query that exact unit's `ActiveState` afterward. Preserve evidence on failures; no forced removal or runtime downgrade. Fresh local test of this correction passed outside-scope refusal, both synthetic guests' confinement and cgroup readback, concurrent inventory/watch/wait/stop/delete, empty journal and inactive scope. Limit readback is not saturation, OOM, swap or production acceptance. No actual service or production configuration was changed. Other historical fixture pins remain separately gated.

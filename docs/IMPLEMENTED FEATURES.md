# Implemented features

Tested on Linux amd64 only. This is a development version with no release.

## `gccontainers`

| Feature | How it is tested |
| --- | --- |
| Checks the computer first and explains each obstacle and its fix | Unit tests for every obstacle; AppArmor and NoNewPrivileges for real |
| Runs its own engine as an ordinary user, in its own systemd unit | [Live test](../tests/rootless/run.sh) on a hosted Ubuntu 24.04 machine |
| Plans a run without changing anything, and names every unsupported setting at once | Unit and live tests |
| Imports OCI and Docker archives; refuses damaged ones and keeps the good copy | Live test with OCI archives; Docker archives are untested |
| Runs, lists, inspects, stops and removes containers; repeating a command is harmless | Live test |
| Limits memory, processes and CPU | Live test reads the limits from the kernel and exceeds the memory one |
| Containers survive an engine crash and are found again | Live test kills the engine |
| Leaves containers it did not create alone | Live test |
| JSON output and distinct exit codes | Unit and live tests |

Defaults are strict: no network, read-only files except `/tmp`, `/run` and `/dev/shm`, seccomp on, no way to gain rights, and fewer capabilities than Docker gives.

### Known limits

- A running container's log has no size limit. A log over 16 MiB is cleared at the next start.
- Users must be given as numbers.
- `engine stop` and a restart of the computer end containers. They do not start again by themselves.
- After an engine crash, the exit codes of containers that had already stopped are lost.
- Restarting a container keeps the files it wrote. Removing it deletes them.

## Foundations

- Read-only [inventory](../adapters/containerd/inventory) of a containerd engine.
- [Local connection](../adapters/containerd/transport) that trusts only a private socket served by the expected user.
- [Engine qualification](../tests/qualification) and [advisory check](../tools/advisories.py).

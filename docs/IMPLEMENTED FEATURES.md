# Implemented features

Internal document revision: rev.1. Last edited: 2026-12-26T01:15:42Z.

Tested on Linux amd64 only. This is a development version with no release.

## `gccontainers`

| Feature | How it is tested |
| --- | --- |
| Checks the computer first and explains each obstacle and its fix | Unit tests for every obstacle; AppArmor and NoNewPrivileges for real |
| Runs its own engine as an ordinary user, in its own systemd unit | [Live test](../tests/rootless/run.sh) on Ubuntu 24.04 and Debian 13 |
| Plans a run without changing anything, and names every unsupported setting at once | Unit and live tests |
| Imports OCI and Docker archives; refuses damaged ones and keeps the good copy | Live test with OCI archives; Docker archives are untested |
| Runs, lists, inspects, stops and removes containers; repeating a command is harmless | Live test |
| Limits memory, processes and CPU | Live test reads the limits from the kernel and exceeds the memory one |
| Containers survive an engine crash and are found again | Live test kills the engine |
| Leaves containers it did not create alone | Live test |
| Named volumes keep files after a container is removed; a volume in use cannot be removed | Live test |
| Backs up a volume to one tar file and restores it to a new volume; refuses damaged files | Live test restores a backup and starts a container on it; unit tests with damaged and hostile files |
| Keeps at most 16 MiB of each container's output, always the newest | Live test prints 40 MiB |
| JSON output and distinct exit codes | Unit and live tests |

Defaults are strict: no network, read-only files except `/tmp`, `/run` and `/dev/shm`, seccomp on, no way to gain rights, and fewer capabilities than Docker gives.

### Known limits

- A container must be stopped before its volumes can be backed up.
- A program's normal output and its errors are kept in one log, but lines written at nearly the same moment may swap places.
- Backups are not encrypted. They leave out extended attributes and access lists, and say so.
- Folders of the computer itself cannot be shared with a container.
- A volume has no size limit of its own.
- Users must be given as numbers.
- `engine stop` and a restart of the computer end containers. They do not start again by themselves.
- After an engine crash, the exit codes of containers that had already stopped are lost.
- Restarting a container keeps the files it wrote. Removing it deletes them.

## Foundations

- Read-only [inventory](../adapters/containerd/inventory) of a containerd engine.
- [Local connection](../adapters/containerd/transport) that trusts only a private socket served by the expected user.
- [Engine qualification](../tests/qualification) and [advisory check](../tools/advisories.py).

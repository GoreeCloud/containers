# Implemented features

Internal document revision: rev.9. Last edited: 2027-01-02T17:59:20Z.

Tested on Linux amd64 only. This is a development version with no release.

## `gccontainers`

| Feature | How it is tested |
| --- | --- |
| Checks the computer first and explains each obstacle and its fix | Unit tests for every obstacle; AppArmor and NoNewPrivileges for real |
| Runs its own engine as an ordinary user, in its own systemd unit | [Live test](../tests/rootless/run.sh) on Ubuntu 24.04 and Debian 13 |
| Plans a run without changing anything, and names every unsupported setting at once | Unit and live tests |
| Imports OCI and Docker archives; refuses damaged ones and keeps the good copy | Live test with OCI archives; Docker archives are untested |
| Downloads images from public registries by digest, over encrypted links to public addresses only | Live test with Docker Hub and registry.k8s.io; unit tests with a hostile registry |
| Removes images that no container uses, with everything only they needed | Live test |
| Runs, lists, inspects, stops and removes containers; repeating a command is harmless | Live test |
| Limits memory, processes and CPU | Live test reads the limits from the kernel and exceeds the memory one |
| Containers survive an engine crash and are found again | Live test kills the engine |
| Starts containers again after a crash of the program, the engine or the computer, when asked to; waits longer while they keep failing | Live test for each; a restart of the computer is [copied](../tests/rootless/reboot.sh) on a throwaway machine by ending the user's whole session |
| Asks every program to end before the engine does, also when the computer shuts down | Live test |
| Leaves containers it did not create alone | Live test |
| Named volumes keep files after a container is removed; a volume in use cannot be removed | Live test |
| Backs up a volume to one tar file and restores it to a new volume; refuses damaged files | Live test restores a backup and starts a container on it; unit tests with damaged and hostile files |
| Encrypts backups for a public key and restores them with the private one; a wrong key or a damaged file changes nothing | Live test; unit tests cut, change and extend the file; opened with the age program, and the other way round |
| Private networks: containers on one network reach each other by name, and nothing else | Live test tries other networks, the computer and the internet from inside |
| Internet access for a container that asks for it, over IPv4. This computer, private addresses and names that lead there stay out of reach | Live test with real places and an ordinary program; unit tests with random packets and hostile answers |
| Publishes TCP ports, on this computer only unless an address is given; names a taken port before starting | Live test, including 4 MiB both ways, restarts, a killed container and an engine crash |
| Publishes UDP ports in the same way; answers come from the address that was asked | Live test with the largest packets, 300 callers at a time and a restart; unit tests with a flood, silence and a program that starts late |
| Keeps at most 16 MiB of each container's output, always the newest | Live test prints 40 MiB |
| JSON output and distinct exit codes | Unit and live tests |

Defaults are strict: no network unless asked for, read-only files except `/tmp`, `/run` and `/dev/shm`, seccomp on, no way to gain rights, and fewer capabilities than Docker gives.

### Known limits

- A container must be stopped before its volumes can be backed up.
- A program's normal output and its errors are kept in one log, but lines written at nearly the same moment may swap places.
- Internet access has no IPv6 and no ping, and carries at most 512 connections and 256 UDP exchanges at a time for each container.
- If the manager of internet connections crashes, containers that are running have no internet until they are started again.
- Without internet access, every name outside a container's network is answered with "no such name".
- Names are answered for IPv4 over UDP. Tested with the resolvers of Go, glibc and musl.
- Images come from public registries only, without a login, and signatures are not checked. A proxy set in the environment is not used.
- Nothing limits how large an image becomes when it is unpacked.
- A container sees the engine as the sender of everything that comes through a published port. It can have 1,024 connections and 1,024 UDP exchanges at a time.
- Key files for encrypted backups have no password of their own, and keys from SSH or security sticks do not work.
- Backups leave out extended attributes and access lists, and say so.
- Folders of the computer itself cannot be shared with a container.
- A volume has no size limit of its own.
- Users must be given as numbers.
- While a volume is backed up, no other command can change anything and no container starts again.
- Containers start again in no particular order, and nothing checks whether a running program still works.
- A real restart of a whole computer is untested; the test ends and starts everything of one user.
- After an engine crash, the exit codes of containers that had already stopped are lost.
- Restarting a container keeps the files it wrote. Removing it deletes them.

## Foundations

- Read-only [inventory](../adapters/containerd/inventory) of a containerd engine.
- [Local connection](../adapters/containerd/transport) that trusts only a private socket served by the expected user.
- [Engine qualification](../tests/qualification) and [advisory check](../tools/advisories.py).

# Integrations

Internal document revision: rev.2. Last edited: 2026-12-26T18:17:32Z.

## GoreeCloud platform

None is integrated yet. No release is possible until each one is done or recorded as not applicable. The first Stable release needs sign-in with GoreeCloud Identity in any case.

| System | Intended use |
| --- | --- |
| GoreeCloud UI | Web and desktop workspaces |
| GoreeCloud Mesh | Authorized access for other GoreeCloud services |
| GoreeCloud Identity | Who may manage containers remotely. Local use relies on the Linux user account |
| Open Sync | Opted-in preferences only, never secrets or running state |
| Wardveil | Security events |
| GoreeShield | Privacy controls for logs and history |

## Codi

[Codi](https://github.com/GoreeCloud/codi) is GoreeCloud's default language beneath the interface. This project is written in Go because the engine's official client library is Go, and Codi had no support for that protocol or for Linux namespaces when this was checked on 24 December 2026. The parts that need neither, such as [reading descriptions](../workload), are kept separate so they can move first.

## Engines

containerd and runc run as separate programs, unmodified. The private engine cannot see Docker's, Podman's or the system's sockets, and it does not read `/etc/containerd`. See [third-party components](../IMPORTS.md).

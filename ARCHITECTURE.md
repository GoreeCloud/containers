# Architecture

## Layers

```
 interfaces    command line, web, desktop, MCP            planned
 control       one API: authorization, policy, plans      planned
 adapters      translate requests for one engine          read-only inventory exists
 engines       containerd, runc                           qualified for testing, unmodified
```

Each workload has exactly one controller. Standalone use must not need a cluster, and nothing may depend on an installed Docker or Podman.

## Decisions so far

**Engines are consumed, not copied.** containerd and runc are built from exact upstream commits. No upstream source is stored here, so updates stay simple and licences stay clear.

**The socket's directory is the security boundary.** containerd creates its socket with mode 0660. The transport therefore requires the directory to be private to its owner (0700). It refuses symlinks, and after connecting it asks the kernel which user is on the other end. Reconnects are checked again. This proves which local user runs the engine. It is not GoreeCloud Identity, and it grants no permissions.

**The daemon runs with umask 022.** containerd creates each container's root directory using its own umask. With 077, `/` becomes unreadable to an image that runs as a normal user. Privacy comes from explicit directory modes instead.

**Unknown is reported as unknown.** The inventory does not guess container state, and it returns nothing at all if any part of a read fails.

**The runtime keeps its hardening.** runc is always built with seccomp and libpathrs. The build fails without them.

## Standalone engine profile

containerd is built without its Kubernetes (CRI), ZFS and device-mapper plugins. A cluster profile will need its own qualification.

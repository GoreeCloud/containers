# Planned features

Internal document revision: rev.2. Last edited: 2026-12-26T01:42:45Z.

None of this works yet. Order follows the [roadmap](ROADMAP.md).

| Feature | Needed before it counts as done |
| --- | --- |
| Internet access when asked for, names between containers, UDP ports | Works without root; containers reach only what they should |
| Volume size limits, backups while running, scheduled backups | A restore that has been tested, not just a backup |
| Pulling images | Digest checks and no access to private addresses |
| Building images | BuildKit qualified without root |
| Automatic restart and start at login | Survives a real restart of the computer |
| Health checks | Live tests |
| User names, secrets | Read safely from the image; never visible in `inspect` |
| Several containers per application, Compose files | Unsupported fields are named, never ignored |
| `clusters`, remote agent, private registry | Separate qualification |
| Web and desktop workspaces | GoreeCloud UI, keyboard and screen reader tests |
| ARM64 and other platforms | The full live test on real machines |

Signature features, all planned: Universal Workload, Live Topology, Application Capsules, SafeDeploy, Timeline, Migration Studio, Storage Intelligence and Adaptive Resource Management.

# Architecture

Internal document revision: rev.11. Last edited: 2027-01-02T18:39:26Z.

## Layers

```
 interfaces    command line                               first version
               web, desktop, MCP                          planned
 control       plans, ownership, lifecycle                one container at a time
 adapters      translate requests for one engine          containerd
 engines       containerd, runc                           qualified for testing, unmodified
```

Each workload has exactly one controller. Standalone use must not need a cluster, and nothing may depend on an installed Docker or Podman.

## The private engine

`gccontainers engine start` creates a systemd user unit. Inside it, three steps run as the same person, never as root:

1. **Supervise** creates new user, mount, network, IPC, host name and cgroup namespaces, maps the person's own ID to 0 and their reserved range to the rest, and turns on limits for that unit only.
2. **Wait** holds until the IDs are mapped, then replaces itself, because rights inside a user namespace only take effect in a newly started program.
3. **Inside** puts an empty `/run` over the real one, so no other engine's socket is visible, and keeps containerd running. If containerd crashes, containers carry on and it is started again.

containerd finds only the shim and runc from this project's folder, and `imports` is set to empty because it would otherwise read `/etc/containerd`.

A container belongs to `gccontainers` only if it carries its label. Everything else in the engine can be seen but not changed.

## Images

An image is imported from an archive or downloaded. Both end in the same check: every part is stored under its digest, all parts for this kind of computer must be there and unpack, and only then is the name given. A failure at any point leaves earlier images as they were.

The person's own command downloads, because the engine has no way out to the internet. It uses containerd's registry client and [callscreen](https://github.com/containerd/callscreen), which looks at every address just before connecting to it. That covers the registry, redirects, login services and links inside an image. Only encrypted links to public addresses are followed. A proxy set in the environment is ignored, because it would connect in our place, where the address cannot be checked.

A name must end in a digest. A tag can point to something else tomorrow, so with only a tag the command shows today's digest and stops. The lists of parts are read first; the parts follow only if they fit on the disk. A download does not take turns with other commands, so it never keeps anyone from stopping a container.

## Volumes and output

A volume is a private folder that holds one folder for the container and a small record. The container writes under IDs that only exist in the person's reserved range, so that person cannot read or delete the files directly. Creating, removing, backing up and restoring therefore happen in a short-lived step of `gccontainers` that has the same IDs and no network. It needs no engine and no root.

A new or restored volume is built under a temporary name and renamed once it is complete and on disk. An interrupted command never leaves half a volume behind.

### Encrypted backups

The encryption is [age](https://age-encryption.org/v1), used as a library and unchanged; nothing about it is our own design. Only its newest kind of key is taken for making backups, which is meant to withstand quantum computers, because a backup may be kept for decades. No other program is started, and age's add-on programs are not supported.

A backup is encrypted for a public key, so the computer that makes backups cannot open older ones. That computer must still be able to check the finished file. Each backup is therefore also encrypted for a second key that exists only in the memory of that one command and is gone when it ends.

Commands that change something wait for each other, but a restore does not. Nothing is there until it is whole, and it never replaces anything, so it has nothing to protect. This also lets a backup be piped straight into a restore on the same computer: the backup cannot end before the restore has read it. An unfinished volume is marked as being worked on for as long as its command runs, so that other commands only clean up what was really left behind.

A restore decrypts in the same closed-off step that writes the volume. age proves only at the very end that nothing was cut off or added, so the step reads to the end, and the volume gets its name after that. The key reaches the step through a separate anonymous pipe, never in arguments, an environment variable or a file. The backup stays on standard input, so a refused backup from a pipe does not wait for the sender to finish. An ordinary backup is refused when a key was named: someone could have put it in the place of the encrypted one.

Each container has its own small program that writes its output, `gccontainers-log`. It outlives an engine crash, and it never makes a container wait or fail when the disk is full.

## Starting again

Beside the engine runs a small second program, the keeper. It looks at every container and starts those that should be running, when one ends and at least every ten seconds. What it does follows from what it sees, so a lost message only costs seconds. It is a program of its own, so that a fault in it cannot take the engine and every container down.

| `restart` | Starts again |
| --- | --- |
| `no`, or left out | Never |
| `on-failure` | After a failure, and after a restart of the engine or computer. Not once the program has ended well |
| `always` | Whenever it ends |

A container that a person stops stays stopped until that person runs it. This is noted in the container itself, so a restart does not forget it. The first new try comes after a second, and each further one waits twice as long, up to five minutes. A minute of running counts as a success. A problem such as a taken port is shown by `list` and `inspect`.

When the engine ends, for example because the computer shuts down, the keeper first asks every program to end and gives it ten seconds. If the engine itself crashes, systemd starts it again, and the keeper then starts the containers.

`engine autostart on` writes one systemd user unit that only runs `engine start`. The settings of the engine stay in one place. It works at login, or with the computer if the person may linger.

## Networks and ports

A private network is a Linux bridge inside the engine's own network space. It exists while containers use it. `gccontainers-net` connects a container after runc has made its network space and before its program starts. The container gets one address and no route beyond its network, so it cannot reach the internet, the computer or other networks. One that asks for the internet gets a second way out, described below.

Addresses are read from the containers themselves, so no separate list can get out of step. Hardware addresses are derived from them. With Linux's random ones, neighbours kept sending to the old address after a restart: in a test, a restarted container answered the computer 5 times out of 12, and a neighbour never.

The engine switches packet forwarding off, because Linux copies that setting from the computer, where Docker turns it on.

Containers find each other by name through a small name server in the engine. It answers only for running containers of the asking container's own network, and never asks another server. Every other name gets a clear "no" at once, so that programs do not wait. A container is known from its start until its process ends.

Each container gets its own read-only `/etc/hosts` and, on a network, `/etc/resolv.conf`. They are written again at every start.

For a published port, the person's own command opens the listening socket, so a taken port is reported before anything starts. The socket is handed to the engine, which can reach the container and passes connections on. It watches the container's process and closes the port when that ends, whatever ended it. The container sees the engine as the sender, not the original address.

UDP has no connections, so packets from one place are taken for one exchange. Each exchange has a socket of its own towards the container, which is how answers find their way back. It ends after two minutes of silence, the time that [RFC 4787](https://www.rfc-editor.org/rfc/rfc4787) asks for. Anyone can begin one with a single packet and a false address. Therefore a container has at most 1,024 at a time, and beyond that the one silent for longest gives way: a flood can disturb others, but not lock them out. Memory for a packet is only held while it passes through. The system is asked to hold more waiting packets than by default, because many callers at the same moment would otherwise lose some before the engine can read them. An answer leaves from the address that the caller used, also when the port is open on every address; otherwise the caller would not recognise it.

An address opens exactly what it names. `0.0.0.0` is every IPv4 address and not, as Go would have it, every IPv6 address too. At home, IPv6 often has no router in between that keeps others out.

## The internet

A container reaches the internet only if its description says so. It then gets one more network device, and everything that is not for its private network goes there. The packets come out in a small program of its own, outside the engine. That program speaks TCP and UDP with the container and opens an ordinary connection for each one, so it can decide about every single connection:

- Only public addresses are allowed, by the same check as for downloads. Private networks and cloud data services are refused at once.
- An address of this computer is refused too, also its public one. A service here may be kept from the outside by a firewall that does not see what comes from within.
- Names without a dot are containers'. All others go to the name servers that this computer uses, so a filter set up there counts for containers too. Answers that lead to a private address are taken out, and names that only mean something at home are not asked.

The program gives up all rights, and cannot open files or start programs. It serves one container, so a fault in it harms only the container that caused it, and it is started again. A manager that never looks at traffic keeps these programs running. The engine itself still has no way out, and the packets of one container never pass another.

It uses the network code of [gVisor](https://gvisor.dev), a library in Go. The first plan was [pasta](https://passt.top/), a separate program that also carries IPv6. But it has no setting that refuses places, so containers could have reached the home network and this computer's own services. In a test, one connection carried 728 MB per second with 22 MB of memory.

## Decisions so far

**Engines are consumed, not copied.** containerd and runc are built from exact upstream commits. No upstream source is stored here, so updates stay simple and licences stay clear.

**The socket's directory is the security boundary.** containerd creates its socket with mode 0660. The transport therefore requires the directory to be private to its owner (0700). It refuses symlinks, and after connecting it asks the kernel which user is on the other end. Reconnects are checked again. This proves which local user runs the engine. It is not GoreeCloud Identity, and it grants no permissions.

**The daemon runs with umask 022.** containerd creates each container's root directory using its own umask. With 077, `/` becomes unreadable to an image that runs as a normal user. Privacy comes from explicit directory modes instead.

**Unknown is reported as unknown.** The inventory does not guess container state, and it returns nothing at all if any part of a read fails.

**The runtime keeps its hardening.** runc is always built with seccomp and libpathrs. The build fails without them.

## Standalone engine profile

containerd is built without its Kubernetes (CRI), ZFS and device-mapper plugins. A cluster profile will need its own qualification.

## Could Codi replace the engines?

GoreeCloud wants its own code, and engines that can be rewritten, in [Codi](https://github.com/GoreeCloud/codi). These are the answers on 24 December 2026. They are checked again as Codi grows, and an engine stays until its replacement passes the same tests.

| Engine | Answer | Reason |
| --- | --- | --- |
| containerd | Yes, later | Storing images and following processes needs nothing that Codi could not have. It would need Codi to speak containerd's protocol first, so that both can run side by side |
| age, for encrypted backups | Not for now | Encryption is never invented or rewritten here without experts to check it. Its file format is an open standard with several programs, so a backup does not depend on this library |
| runc | Yes, last | It needs direct system calls and full control over threads before a program starts. A mistake here lets a container escape, so it needs the most evidence |
| gVisor's network code | Yes, later | It turns packets into connections and needs nothing special, but it is a lot of code that must stand up to hostile input |
| libseccomp, libpathrs | Yes, with runc | They build system call filters and open paths safely. Neither is cryptography |

Our own code moves in parts. Reading descriptions, volumes and the log writer need no engine protocol, so they can go first.

# Changelogs

Internal document revision: rev.12. Last edited: 2027-01-02T18:39:26Z.

## Unreleased

### 2 January 2027

- Security: containerd is built with OpenTelemetry 1.48.0, which repairs three known weaknesses in sending traces. Compiler, containerd's source and build settings are unchanged.
- The advisory check asks GitHub's own advisory when the copy in OSV does not say where the affected versions end. A missing or unclear answer still counts as affected, and what is set aside is listed.
- A backup can be piped straight into a restore on the same computer, whatever the size. Until now each side waited for the other, and both gave up after a minute unless the volume was tiny. Other commands no longer wait for a restore.
- Many UDP packets at the same moment are no longer lost while the computer is busy. Until now about 240 could wait; now it is about twice as many, or more if the computer allows it.
- The live test can use a private address instead of opening a port on every address.
- UDP ports can be published, with `"protocol": "udp"`. They follow the same rules as TCP ports.
- Security: a TCP port at `0.0.0.0` was also open on every IPv6 address. It is now open over IPv4 only. For IPv6, add an entry with the address `::`.

### 29 December 2026

- Encrypted restore passes its private key through a separate anonymous pipe so that a rejected streaming backup can return without waiting for more input. No change to encryption, validation or isolation.

### 26 December 2026

- Volume backups can be encrypted. `volume key` makes a key, `volume backup --to` encrypts and `volume restore --key` opens. The file is an ordinary age file.
- A backup with something added after its end is now always refused.
- `internet` in a container's description lets it reach the internet over IPv4. This computer, private networks and cloud data services stay out of reach.
- Containers no longer pass packets on between networks, whatever this computer's setting is.
- The live test names what changed in Docker when that check fails.
- `restart` in a container's description starts it again after a crash, and after a restart of the engine or computer. A container that you stop stays stopped.
- `engine autostart on` starts the engine at login, or with the computer.
- Programs are now asked to end when the computer shuts down. Until now they were ended at once.
- The engine is started again by systemd if it crashes as a whole.
- Importing an archive no longer keeps other commands waiting.

### 25 December 2026

- `image pull` downloads an image by digest from a public registry. It follows only encrypted links to public addresses, and a failed or damaged download changes nothing.
- `image remove` deletes an image that no container uses.
- An archive can no longer claim a name with a digest that its content does not have.
- Importing a large archive may take up to 30 minutes instead of 2.
- Containers on one network find each other by name. Every container gets its own `/etc/hosts`, so programs can look up `localhost` and their own name. Containers made before this need to be removed and run again to get it.
- The live test no longer prints addresses of the computer it runs on.
- Private networks and published TCP ports, without root and without an outside helper. The engine folder needs one more program, `gccontainers-net`.
- runc is now the same, byte for byte, on every machine that builds it with the same tools, and its checksum is checked. Until now each build image gave a slightly different file: libseccomp's debug information held the name of a random build folder. No program code differed.
- Every document shows its revision and when it was last edited.

### 24 December 2026

- Restoring a volume also brings back the dates of symbolic links.
- Named volumes, with backup to a checked tar file and restore to a new volume.
- Container output is limited to 16 MiB. The engine folder needs one more program, `gccontainers-log`.
- First `gccontainers`: engine check, start and stop, image import, plan, run, list, inspect, logs, stop and remove, without root.
- Security: containerd 2.4.4, which fixes CVE-2026-53490, CVE-2026-156993 and CVE-2026-156994.
- When a folder can be changed by other users, the message now gives the exact command that fixes it.
- Containers get their own cgroup view, which containerd's default settings leave out.
- Documentation follows GoreeCloud's current file names.

### 22 December 2026

- Read-only containerd inventory adapter.
- Guarded local transport, with owner, permission and peer checks and a reply limit.
- Reproducible qualification of runc 1.6.1 and containerd 2.4.3, including live lifecycle and crash recovery.
- Advisory gate for compiled packages.

This is a fresh project. It shares no source or history with the earlier repository of the same name.

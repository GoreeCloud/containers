# Changelogs

## Unreleased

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

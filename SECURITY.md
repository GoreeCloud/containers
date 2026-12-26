# Security

Internal document revision: rev.1. Last edited: 2026-12-26T01:15:42Z.

## Reporting a problem

Please use [private vulnerability reporting](https://github.com/GoreeCloud/containers/security/advisories/new). Do not open a public issue.

There is no supported release yet, so fixes go to `main` only.

## Checked today

- Known vulnerabilities, on every change and weekly, in the packages that are actually compiled. OSV and the engines' own GitHub advisories are both consulted. The check first has to detect a known-vulnerable runc, or it fails.
- Container confinement as seen from inside the container, both as a normal user and as root.
- Damaged image content is refused.
- Volume backups from an unknown source: names that leave the volume, writing through links, device files and wrong checksums are refused. The checksum finds damage; it does not prove who made the file.

## Not covered yet

- Authorization beyond the Linux user account, and audit. Anyone who can use your account can use your containers.
- Networking, registries and image signatures.
- Encryption of volumes and backups. Encrypt a backup yourself if it leaves your computer.
- Upstream's runc integration tests, and any platform other than Linux on amd64.
- Resistance to a deliberate container escape. The checks confirm that controls are active; they are not a penetration test.

# Security

Internal document revision: rev.10. Last edited: 2027-01-02T18:01:25Z.

## Reporting a problem

Security problems in Containers go to **GoreeCloud Support**, like those of every GoreeCloud product. Please don't open a public issue.

1. Open the [private form](https://github.com/GoreeCloud/support/security/advisories/new). Only GoreeCloud can read what you write there. You need a GitHub account.
2. Write "Containers", and the version or the commit.
3. Say what happens and how to make it happen again. Leave out passwords, keys and personal data, yours and those of other people.

Support has no server of its own yet. Until it has, this form on GitHub takes its place.

There is no supported release yet, so fixes go to `main` only.

## Checked today

- Known vulnerabilities, on every change and weekly, in the packages that are actually compiled. OSV and the engines' own GitHub advisories are both consulted. The check first has to detect a known-vulnerable runc, or it fails. If OSV does not say where the affected versions end, GitHub's own advisory decides, and anything unclear counts as affected.
- Container confinement as seen from inside the container, both as a normal user and as root.
- Damaged image content is refused, from an archive or a registry.
- Where a download may lead: a registry, redirect, login service or link inside an image that points to this computer, a private network or a cloud provider's data service is refused, and so is an unencrypted link. Answers that never end or never arrive are cut off.
- What a container on a network can reach: other networks, the computer and the internet are refused. It cannot learn names from other networks either.
- Where a published port is open: only at the address that is given, and `0.0.0.0` does not open it over IPv6. A flood of UDP packets with false addresses does not lock other callers out, and uses a limited number of files and little memory.
- What a container with internet access can reach: private addresses, cloud data services and this computer are refused, also under this computer's public address, and so are names that lead there. The program that carries its traffic was tested with random packets and questions.
- Starting by itself is refused if other users could replace the program or the engine folder. A start file that somebody else wrote is left alone.
- Volume backups from an unknown source: names that leave the volume, writing through links, device files and wrong checksums are refused. The checksum finds damage; it does not prove who made the file.
- Encrypted backups: with a wrong key, a missing or added byte at the end, any changed bit or an ordinary file in their place, no volume appears. Key files never show up in an error message, an argument or a log.

## Not covered yet

- Authorization beyond the Linux user account, and audit. Anyone who can use your account can use your containers.
- Image signatures. A digest proves that content is unchanged, not who made it. The digest shown for a tag is whatever the registry says at that moment, so compare it with the publisher's.
- The size of an image once unpacked. A small download can grow large, so only use images that you trust.
- Private registries. No login is ever sent.
- Where on the internet a container goes. One that may go out can reach every public address, also to send data there, and it can ask other name servers directly.
- Who uses a published port. Every account on the computer can reach a port on 127.0.0.1, and with another address so can other computers. Connections are not encrypted by `gccontainers`.
- Containers on the same network can pretend to be each other. Put only containers there that trust each other.
- Encryption of volumes on this computer. Encrypt its disk for that.
- Who made an encrypted backup. Everyone with the public key can make one that opens with yours, so keep the public key to yourself too if that matters. The file also shows roughly how large the backup is.
- A key file has no password of its own. Whoever can read the file can open the backups.
- Upstream's runc integration tests, and any platform other than Linux on amd64.
- Resistance to a deliberate container escape. The checks confirm that controls are active; they are not a penetration test.

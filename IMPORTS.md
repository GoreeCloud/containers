# Third-party components

Internal document revision: rev.8. Last edited: 2027-01-02T17:41:02Z.

No third-party source is stored in this repository. Exact versions, commits and checksums are in [`pins.env`](tests/qualification/pins.env), and Go modules are in `go.mod` and `go.sum`.

| Component | Version | Licence | Used for |
| --- | --- | --- | --- |
| [containerd](https://github.com/containerd/containerd) | 2.4.4 | Apache-2.0 | Engine; its client library is part of `gccontainers` |
| [containerd API](https://github.com/containerd/containerd/tree/main/api) | 1.12.0 | Apache-2.0 | Linked by the inventory adapter |
| [runc](https://github.com/opencontainers/runc) | 1.6.1 | Apache-2.0 | Engine under qualification |
| [libseccomp](https://github.com/seccomp/libseccomp) | 2.6.2 | LGPL-2.1 | Statically linked into the runc test build |
| [libpathrs](https://github.com/cyphar/libpathrs) | 0.2.7 | MPL-2.0 or LGPL-3.0-or-later | Statically linked into the runc test build |
| [gRPC-Go](https://github.com/grpc/grpc-go) | 1.86.0 | Apache-2.0 | Local engine connection |
| [callscreen](https://github.com/containerd/callscreen) | 0.1.0 | Apache-2.0 | Decides which addresses a download may reach; part of the containerd project |
| [gVisor](https://github.com/google/gvisor) | 22ccd9e212de, 19 December 2026 | Apache-2.0 | Its network code speaks TCP and UDP with containers that may go out. Only that part is used |
| [btree](https://github.com/google/btree), [Go exp](https://cs.opensource.google/go/x/exp), [Go time](https://cs.opensource.google/go/x/time) | see `go.mod` | Apache-2.0, BSD-3-Clause | Used by gVisor's network code |
| [age](https://github.com/FiloSottile/age) | 1.4.0 | BSD-3-Clause | Encrypts and opens volume backups. Its add-on programs, where its only known vulnerability was, are not used |
| [hpke](https://github.com/FiloSottile/hpke), [Go crypto](https://cs.opensource.google/go/x/crypto) | see `go.mod` | BSD-3-Clause | Used by age |
| [netlink](https://github.com/vishvananda/netlink) | 1.3.1 | Apache-2.0 | Bridges and links for private networks |
| [netns](https://github.com/vishvananda/netns) | 0.0.5 | Apache-2.0 | Used by netlink |
| [Go net](https://cs.opensource.google/go/x/net) | 0.65.0 | BSD-3-Clause | Reads and writes name questions; also used by gRPC |
| [Go protobuf](https://github.com/protocolbuffers/protobuf-go) | 1.36.12 | BSD-3-Clause | Engine messages |

The containerd build uses upstream's source unchanged, with `cilium/ebpf` and several `golang.org/x` modules raised to versions without known advisories. The manifests are in [`tests/qualification/containerd`](tests/qualification/containerd).

OpenTelemetry is raised from 1.47.0 to 1.48.0, which repairs GHSA-g3pw-h497-xqr9, GHSA-49pp-h3pg-v763 and GHSA-fjhj-hvgg-j937 in the trace exporters. Go's module resolver chose the changes that follow from it. The added `backoff/v7` is under MIT, `grpc-gateway` under BSD-3-Clause, OpenTelemetry and `genproto` under Apache-2.0, and YAML v3 under MIT and Apache-2.0.

OSV's copy of [GHSA-fjhj-hvgg-j937](https://github.com/advisories/GHSA-fjhj-hvgg-j937) does not say where the affected versions of the base module `otlptrace` end. The advisory itself does: before 1.3.0. The source agrees. The retry code it is about was in that module up to 1.2.0 and is not in 1.48.0. The advisory check now asks the publisher in such a case, and shows what it sets aside.

## Before anything is distributed

Test builds stay on the machine that made them. Publishing a binary would first need complete licence texts and notices for every linked module, plus the corresponding source that LGPL-2.1 and MPL-2.0 require for a static runc build.

## Updating a pin

1. Read the upstream release notes and security advisories.
2. Change `pins.env`. If a containerd or runc build changes, record its new checksum. runc also depends on the C library and compilers of the build image, which are listed there too.
3. Run `qualify.sh all` and the advisory gate.
4. Describe the result in the pull request.

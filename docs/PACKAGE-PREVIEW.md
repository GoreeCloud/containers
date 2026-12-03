# Local CLI package qualification

Use only a reviewed commit and a clean absolute caller-owned mode-0700 output parent on an authorized Linux amd64 development host. No root, network module resolution, runtime invocation or installation is required.

```sh
bash scripts/package-preview.sh COMMIT_SHA PRIVATE_PARENT
bash scripts/package-preview-smoke.sh
```

The command creates a fresh private directory and packages a static development CLI, exact source LICENSE, BUILD-INFO and payload SHA256SUMS; separate archive.sha256 is alongside the archive. The smoke test compares independently built archive bytes, inspects the fixed member list, unpacks privately, verifies payload hashes and invokes only version/help. Bad commit and public output directory are refused. Failed private artifacts are retained for review. These hashes detect corruption, not malicious replacement or signer identity. Build metadata deliberately denies verified provenance and release authorization. Reproducibility is scoped to the tested toolchain and architecture; signing, verified copyright/redistribution rights, package-manager installation, upgrade/rollback, desktop packages and cross-platform reproducibility remain open. Do not upload or distribute preview artifacts.

## CLI preview bundle with Go notices

For release qualification, the same build emits a sibling
`gcontainers-preview-linux-amd64-with-notices.tar.gz`. It contains the exact
inner preview archive, the pinned Go toolchain's unchanged `LICENSE` and
`PATENTS` files (as `GO-LICENSE` and `GO-PATENTS`), and
`DISTRIBUTION-SHA256SUMS` covering all three. The inner package's MIT license,
four-member schema, stdout path and installer protocol are unchanged. Verify
the outer bundle and the pinned toolchain notices before signing; don't
distribute the inner archive alone. The qualified private installer still
takes the inner archive and its independent hash and source pin, not the outer
bundle. The companion is an unsigned development artifact, not complete
third-party clearance or release authorization.

## Dedicated nonroot installation rehearsal

The Linux amd64 preview package installer accepts an independently retained archive SHA-256 and exact committed source SHA, requires a private mode-0700 installation parent and owner-private regular archive, validates only the four fixed package members and internal checksums, then stages and publishes with Linux atomic no-replace rename and fsync. No arbitrary archive extraction, execution, root privilege, PATH changes, service enablement or runtime data access. The installed binary remains an unsigned 0.1.0-dev preview. Keep the independently retained installationSHA256 for removal. Explicit remove validates the complete installed file set and hashes, refuses changed or extra contents and moves the exact installation to a private retired name before removing only its four known package files. Retain interrupted staging/retirement evidence; never force removal. Cooperative directory locks do not protect against hostile same-UID writers. No upgrade, system package, verified publisher signature, production or Stable authorization.

Actual isolated Linux amd64 laptop and VPS Mesh rehearsal: reproducible package from integrated commit 441f447a722811d22d73d6e15cb8c170a56cc62c, exact archive digest checked before use, installed version 0.1.0-dev, duplicate install refusal, wrong removal digest refusal, unexpected-file refusal and preservation of unrelated sibling data. Laptop fixture additionally checked wrong archive/source pins and modified installed LICENSE refusal. Exact package removal verified on both hosts; incumbent Docker census unchanged. No installation into the actual system PATH or service configuration, no signed distribution or release authorization.

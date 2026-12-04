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

The Linux amd64 preview package installer accepts an independently retained archive SHA-256 and exact committed source SHA, requires a private mode-0700 installation parent and owner-private regular archive, validates only the four fixed package members and internal checksums, then stages and publishes with Linux atomic no-replace rename and fsync. No arbitrary archive extraction, execution, root privilege, PATH changes, service enablement or runtime data access. The installed binary remains an unsigned 0.1.0-dev preview. Keep the independently retained installationSHA256 for removal. Explicit remove validates the complete installed file set and hashes, refuses changed or extra contents and moves the exact installation to a private retired name before removing only its four known package files. Retain interrupted staging/retirement evidence; never force removal. Cooperative directory locks do not protect against hostile same-UID writers. The single-generation path is not an upgrade mechanism. No system package, verified publisher signature, production or Stable authorization.

Actual isolated Linux amd64 laptop and VPS Mesh rehearsal: reproducible package from integrated commit 441f447a722811d22d73d6e15cb8c170a56cc62c, exact archive digest checked before use, installed version 0.1.0-dev, duplicate install refusal, wrong removal digest refusal, unexpected-file refusal and preservation of unrelated sibling data. Laptop fixture additionally checked wrong archive/source pins and modified installed LICENSE refusal. Exact package removal verified on both hosts; incumbent Docker census unchanged. No installation into the actual system PATH or service configuration, no signed distribution or release authorization.

## Offline two-generation atomic package exchange

Only on an isolated, private installation with all package consumers stopped, use two independently retained reviewed source commits and archive/installation digests. The installer never executes packages or manages services. `stage-reserve` verifies the active generation, validates and publishes a distinct reserve generation without replacing the active one. Retain both installation pins outside the installation tree. `exchange` validates both complete generations, acquires the parent lease, uses Linux `renameat2(RENAME_EXCHANGE)` and fsyncs the parent. The exact original directory becomes the reserve; neither generation is deleted. `inspect-generations` checks both supplied pins and reports which is active without exchanging anything.

```sh
python3 -I scripts/install-preview.py install PARENT OLD_ARCHIVE OLD_ARCHIVE_SHA OLD_COMMIT
python3 -I scripts/install-preview.py stage-reserve PARENT NEW_ARCHIVE NEW_ARCHIVE_SHA NEW_COMMIT OLD_COMMIT OLD_INSTALL_PIN
python3 -I scripts/install-preview.py inspect-generations PARENT OLD_COMMIT OLD_INSTALL_PIN NEW_COMMIT NEW_INSTALL_PIN
python3 -I scripts/install-preview.py exchange PARENT OLD_COMMIT OLD_INSTALL_PIN NEW_COMMIT NEW_INSTALL_PIN
# Explicit rollback only after inspecting the active and reserve generations:
python3 -I scripts/install-preview.py exchange PARENT NEW_COMMIT NEW_INSTALL_PIN OLD_COMMIT OLD_INSTALL_PIN
```

Wrong pins, stale direction, tampering, incomplete staging/retirement evidence, concurrent cooperative leases and unsupported atomic exchange refuse. If an exchange reports an error or is interrupted, inspect both generations; do not automatically replay. A process exit immediately after the rename is tested; power-loss durability is not established. Ordinary installation/removal refuses when a reserve exists; explicit retention below vacates the reserve without deleting it; there is no automatic disposal. Do not delete evidence to bypass a refusal. Same-UID hostile changes remain outside the cooperative locking guarantee. No live upgrade, consumer quiescence enforcement, data migration, signing, release authorization or production acceptance.

Local regression suite: `python3 -I -B scripts/test-preview-exchange.py`. Five tests cover exact exchange/rollback, stale direction, wrong pins and duplicate reserve, tampering and incomplete evidence, lock/unsupported exchange, and child exit immediately after actual rename. Actual isolated laptop package exchange and reverse exchange with 9517a48 and bb1632e builds verified both directory inode identities and binary hashes, preserved both archives and an unrelated synthetic sibling, and did not invoke runtime operations. Existing single-generation package smoke also passed. This evidence does not certify filesystem crash recovery or Stable distribution.

## Explicit reserve retention and further upgrades

After verifying and accepting the current active generation, retain the old reserve intact under a fixed name derived from its exact commit and installation SHA-256. Do not mistake a successful exchange for application acceptance. Both generation pins are independently retained and checked before the no-replace rename; the parent is fsynced and both directory identities and contents revalidated afterward. The reserve slot becomes available for another reviewed package.

```sh
python3 -I scripts/install-preview.py retain-reserve PARENT ACTIVE_COMMIT ACTIVE_PIN RESERVE_COMMIT RESERVE_PIN
python3 -I scripts/install-preview.py inspect-retained PARENT ACTIVE_COMMIT ACTIVE_PIN RETAINED_COMMIT RETAINED_PIN
python3 -I scripts/install-preview.py stage-reserve PARENT THIRD_ARCHIVE THIRD_ARCHIVE_SHA THIRD_COMMIT ACTIVE_COMMIT ACTIVE_PIN
python3 -I scripts/install-preview.py exchange PARENT ACTIVE_COMMIT ACTIVE_PIN THIRD_COMMIT THIRD_PIN
```

Retained directories are never overwritten, automatically pruned or treated as a reserve. Keep the original independently verified archives; a retained directory is not an independent backup. To recover an older archived version, explicitly stage its independently pinned archive through the normal procedure. If retention is interrupted, inspect the exact retained generation and active pins before further action; never automatically retry. A process exit after rename is tested, not storage power loss. Wrong pins, occupied retention names, corrupted packages and stale replay refuse. Retention consumes disk space; no automatic garbage collection or production installation is authorized.

Eight inert tests passed locally. Actual isolated three-package rehearsal used 9517a48, bb1632e and 4611418; the last two share identical CLI binary bytes but distinct source commit metadata and installation pins. The original generation was retained intact, third generation exchanged and rolled back to the second, and all archive bytes and unrelated sibling data were preserved. No live upgrade, runtime invocation, signing or release authorization.

## Restricted first-release qualification profile (not Stable)

A separate compile-time profile, `gc_release_candidate`, creates an explicitly
versioned **0.1.0-rc.1** inspection and offline planning candidate. It defaults
to a closed allowlist before public CLI dispatch, including private journal
inspection, host and image verification, volume verification, and offline
stack planning. The help text lists only admitted commands. All container
execution, live network services, data mutations, remote management, and
internal runtime child entrypoints are refused even with preview flags or
environment variables. The existing default development build and private
preview installer are unchanged. This is a restricted qualification artifact,
not a decision to remove native runtime from the eventual supported release.

```sh
bash scripts/release-scope-smoke.sh
bash scripts/package-preview.sh COMMIT_SHA PRIVATE_PARENT --restricted-candidate
```

The explicit package mode adds a restricted profile marker to BUILD-INFO and
uses separate versioned archive names, preserving the companion Go notices.
Both provenanceVerified and releaseAuthorized remain false; the preview
installer must reject this distinct metadata. Do not sign for public release,
install as default, or publish until scope, rights, signatures, supported
native functionality and target acceptance are separately satisfied.

## Signature-ready restricted qualification distribution

The existing companion archive includes Go's LICENSE and PATENTS. The
separate qualification manifest inventories the four linked Go-toolchain
vendor modules (crypto, net, sys, text) and includes their exact pinned
LICENSE/PATENTS bytes. The inventory is deliberately not a complete host
or product SBOM. The scripts reuse the first-party CLI-ADM detached
signature pattern under MIT.

From a reviewed checkout and an empty owner-only mode-0700 output directory:

```sh
python3 -I -B scripts/release-manifest.py prepare --directory PRIVATE_DIST \
  --archive EXACT_COMPANION_ARCHIVE --source-commit EXACT_COMMIT \
  --archive-sha256 INDEPENDENT_ARCHIVE_PIN --goroot REVIEWED_GO_ROOT
```

The resulting manifest is unsigned. The owner must use a separately
provisioned, approved signer and independently recoverable credentials.
Do not reuse a test signer as release trust. Never store signing keys
in the distribution, source tree, or OpenCloud artifact directory.
The owner may sign the reviewed manifest using OpenSSH SSH signatures,
namespace `goreecloud-containers-release-v1`. The verifier does not
generate a key, sign a file, install, or publish.

```sh
python3 -I -B scripts/release-manifest.py verify --directory PRIVATE_DIST \
  --source-commit EXACT_COMMIT --archive-sha256 INDEPENDENT_ARCHIVE_PIN \
  --allowed-signers OWNER_TRUST_FILE --trust-sha256 INDEPENDENT_TRUST_PIN \
  --principal APPROVED_PRINCIPAL
```

The trust file is outside the distribution in a private owner directory.
Verification checks the exact signed canonical manifest, independent source,
trust and archive pins, embedded package profile/commit, both archive
checksums and all vendor notice bytes. It refuses extra members and files,
unsafe filesystem entries, wrong namespace/principal, tampering and false
Stable claims. Inputs are bounded and archive members are inspected in memory,
never extracted or executed. This is a qualification-only verifier; no
Stable channel or official signer acceptance. Trusted owner filesystem and
reviewed verifier/toolchain remain prerequisites. A valid signature does
not authorize execution or substitute for independent source/build evidence.
Do not install from paths after verification without rechecking the exact
bytes; the verification function returns the authenticated payload snapshots.

Regression: `python3 -I -B scripts/test-release-manifest.py` uses only
temporary fixture keys; seven tests cover refusal and successful verification.

# First Stable release — acceptance boundary

Status: **RC2 qualification complete for the tested native scope; publication
blocked.** This is not a release grant, signature, or stable artifact.

## Scope

The first candidate is an owner-local, unprivileged Linux amd64 CLI with
digest-pinned offline static workloads (one to three instances, at most two
dependency waves), strict bounded delegated kernel scope, read-only rootfs,
private temporary scratch, explicit original-pin recovery and no networking.
Exact scope: NATIVE-QUALIFICATION.md. Native Identity integration is DEFERRED
to the following Stable version under the founder's December 4 decision, not
passed or bypassed. No remote management, production migration, live updates,
persistent user data mounts, general Compose compatibility, GUI distribution
or other unqualified capability is included. The current candidate is still
named RC2 and requires exact matching canary scopes and the two admitted hosts.

## Verified checkpoint

Protected review 1bc8948c660d15a358c3f74a230fe682aa84f77b, tested tree
5bf754361d5533096677855126d095ef11b7618e, all nine integrated checks passed.
Packaged source 7ab76e7a730adeb3c553cbbed8bbfa8535bb3f28, identical source tree.
RC2 archive SHA256 5913a7d53fcba580e2bebe3c19461c46092a4e57f089bf12337104d17e24a511;
executable SHA256 5336fcf1748363239ccf33c34cfed4b25c0fe34965d3346d749c8d14514b9565;
unsigned manifest SHA256 155e505d766cbd311318eb34d713b095a1e478615ef15308aff9d88e4b302fa0.
Both authorized hosts passed exact packaged lifecycle/recovery and synthetic
offline workload acceptance. Previous two real RC2 generations passed
test-signed offline installation, exchange, inspection, rollback and removal.
All 48 incumbent VPS Docker IDs remained unchanged. See PRs 214–216.

## Distribution inventory

Run the reviewed native-distribution-sbom.py from an independently verified
source checkout, with the exact original source, archive and unsigned
manifest pins and a separate owner-private output directory. The script
rebuilds the executable from git archive, with the same pinned offline Go
build settings, compares every binary byte, inspects static ELF headers,
validates all archive and notice pins, and generates a CycloneDX 1.5
artifact inventory with declared licenses, file hashes and the conservative
build package graph. This is not a vulnerability scan or full host SBOM.
Keep SBOM alongside the unsigned distribution, not inside its fixed schema.
Final signed release metadata must bind the SBOM digest, final source tree,
artifact hashes and exact supported scope; never substitute an RC2 manifest
for final Stable authorization.

## Owner-only signing custody

Do not use disposable fixture keys, other GoreeCloud product keys, SSH login
keys or server credentials. A new dedicated passphrase-protected OpenSSH
Ed25519 release signing key can be created **only by the owner in a local
terminal**, after checking that the destination does not already exist.
The following is an example of a fresh owner-controlled location:

```sh
umask 077
mkdir -m 700 "$HOME/.local/share/goreecloud/containers-release-signing"
ssh-keygen -t ed25519 -a 100 -C goreecloud-containers-release \
  -f "$HOME/.local/share/goreecloud/containers-release-signing/release-key"
```

Choose a strong passphrase at the hidden prompt. Never put a passphrase in
a command argument, script, chat, GitHub, server, log, or receipt. Do not run
these commands using automation or the remote connector. Keep the key
offline under owner control; do not add it to an SSH authentication agent.
Follow the approved Vaultwarden preference for the passphrase, and owner
approved encrypted private backup storage for the key, with unlocking
secret separately held. Restore the encrypted backup independently to a
new private directory on a trusted device before testing recovery. Do not
treat copying the original file to another directory as backup recovery.

In the same trusted local terminal, the owner can verify both public keys
with `ssh-keygen -y -f ORIGINAL_KEY` and `ssh-keygen -y -f RESTORED_KEY`.
Both must unlock and produce the same Ed25519 public identity. Derive
the allowed-signers line using only the public key and principal
goreecloud-containers-release; retain its independent SHA256 pin, public
fingerprint and recovery receipt. Run scripts/owner-release-custody.py in the owner local terminal with
--original-key, --restored-key and --output (a fresh private 0700 receipt
directory separate from both key directories). It verifies encrypted key
headers, matching public identities and both challenge signatures after
explicit owner recovery attestation. The public receipt is not release authorization. Independently verify the
public-only evidence directory with scripts/verify-owner-custody.py using
--directory, --expected-fingerprint and --expected-trust-sha256. Both
expected pins must be independently retained from the owner public key,
not copied from an untrusted receipt. Verification checks both signatures
and exact receipt bytes; backup independence is an owner attestation,
not something signatures can prove. Keep actual key bytes,
passphrases, backup contents and private paths out of project records.
No official manifest may be signed until the exact final source/rights,
scope and artifact acceptance gates are satisfied.

## Outstanding mandatory gates — no self-approval

1. Owner-controlled signer enrollment and independent encrypted backup
   restore proof; no official key currently established by this workflow.
2. Residual source rights and distribution obligations: founder's existing
   December 3 MIT approval covers owned engine code at 49b1c0f (issue #13,
   comment 7372065758). Preserve it; no broader contributor grant inferred.
   Resolve #13 for the actual entire source admission, including deferred
   client source/artwork, and any copied/generated/specification-derived
   material. A binary-only scope does not erase repository source rights.
3. Freeze exact Stable source, metadata and policy. Qualify actual final
   versioned artifact, including signing, signed SBOM binding, independently
   pinned verifier/trust, install/update/rollback, two-host lifecycle and
   recovery/workload acceptance. Current RC2 tests are evidence but not
   substitutes for the final artifact. Resolve remaining applicable MIPS
   and release acceptance requirements; Identity alone explicitly deferred.
4. Admit exact authorized source via protected PR #38, validate branch
   readback and applicable checks; do not bypass protection or publish
   while rights or acceptance remain pending. Official Stable release and
   owner-local installation only after all applicable gates are verified.

A draft release is not publication. Do not change RC2 build metadata to
claim Stable or releaseAuthorized=true as a shortcut. Preserve all existing
service workloads and the incumbent runtime.

## December 4 dependency security trial — not release authorization

Exact protected review 3bbc58c508ee78cb5513cdb8608d0fdc3f3ca07a passed
all nine integrated admission checks. Owner custody receipt has separately
passed independent public verification (#218). Main's hardened CI pin was
reconciled by #219. The previous RC2 artifact remains unsigned for official
distribution.

The conservative advisory screen of the actual native executable found
GO-2026-5026 (IDNA), GO-2026-5942 (DNS parser), and GO-2026-5970 (normalization).
Do not infer absence from offline scope: an isolated native-only link trial
still retained the relevant vendor package symbols. The installed 1.27.4
vendor source and independently checksum-verified official Linux amd64
archive agreed on all four affected replacement-file hashes. The official
archive SHA256 is 7226736c2339719cda28fbf3a54d71aa63bcefe376e98cef00034268dab24840
(https://go.dev/dl/). The current Unicode version is 17.0.0; the conditional
IDNA ASCII-only label rejection is active, and a bounded regression for
Lookup, Registration and Punycode profiles passed. DNS standard-library
version coverage and the upstream parser bounds check do not establish
complete parser correctness: the fixed-module invalid-record suite exposed
duplicate/out-of-order parameter acceptance on the original vendor source.
Normalization progress on the upstream regression case failed on the
original source. These are isolated library tests, not proof of remote
exploitability of the restricted CLI.

Official module downloads were checksum-database verified: x/net v0.56.0
and v0.57.0, x/text v0.39.0 and v0.37.0. Four exact replacement source files
from fixed x/net v0.56.0 and x/text v0.39.0 passed the same bounded regression
suites in an isolated copy. Unmodified LICENSE/PATENTS matched the base
and upstream module notices. No system Go, incumbent runtime or service
changed. The trial preserves the actual base module identities; it is a
four-file source overlay, not a claim of upgrading the entire modules.

Use prepare-go-security-trial.py with an empty private output directory
and independently acquired exact archive inputs. It authenticates pinned
archive and before/after source bytes, validates member paths/types/bounds,
preserves notices, and writes GC-SECURITY-TRIAL.json in the private
toolchain. It does not install or execute the compiler. The canonical
marker for the actual trial has SHA256
8b6b471529b5ecdc086fb1d897de5a6a50d75fff79edab7ab2199bbc80a7cc0e.
The legacy packager and RC2 SBOM rebuild now refuse this trial and check
the original source pins, to prevent silently labeling a patched binary
as the original toolchain. The marker is not an official signature,
general toolchain certification or authority to ship.

Next: integrate and qualify the exact patched build, record the patch
overlay and all upstream notice/provenance evidence in final artifact
metadata and SBOM, refresh advisory assessment, independently reproduce,
test both supported hosts and obtain owner signature only after final
scope, rights and protected source admission gates. The full source
rights delta remains open (#13): the founder's previous approval covers
owned engine code at 49b1c0f; additional code and deferred clients are
not a blanket grant. No Stable publication or production migration.

### Independent patched native runtime and inventory qualification

The exact patched native trial executable (SHA256
24ed03a95011061b168b799a2f37dc128929e26b9ea608f5f136996f84688ced)
passed the full existing VPS Mesh native-profile crash/recovery and
native-workloads single/parallel/dependency-chain canaries, including
socket policy, receipt refusals, resumed stop, cleanup, and scope exit.
All 48 incumbent Docker IDs and both runtime executable pins were
unchanged. Laptop live tests are pending the conservative 1.5 GiB
available-memory gate; do not infer two-host qualification.

The private VPS rebuild used a fresh pinned Go archive and two pinned
upstream modules, exact git archive of protected review
609964183aff1cb34abc8a08cbb3d5cdc177e289 (source archive SHA256
6acf787fb845e615c071dc34cd1102cd02899d40c08db080a219ec6cb48611f8)
and isolated resource-bounded compilation. Engine/build inputs are
identical to the previously tested 3bbc58c tree. The output binary
matched the independent laptop trial exactly. The new
patched-native-trial-inventory.py verifies these independent source and
binary pins, freshly prepares the private patched toolchain, inspects
the static ELF header, preserves base-module versions and exact
source-overlay identities, and produces a patch-aware CycloneDX 1.5
SBOM plus canonical unsigned trial manifest. Four inert tests cover
source identity/path refusal, static ELF checks, inventory
determinism, and mismatched patch/binary/release claims. An initial
VPS inventory attempt refused because readelf was missing; the
bounded standard-library ELF validator removes that dependency
without installing any system package. Fresh retry succeeded.

Actual SBOM SHA256
377407d1c379bfab35733634cdc0e88367d6fe069e08432e286f8481b3dc4613
passed the independently pinned official CycloneDX 1.5 schema offline.
Unsigned trial manifest SHA256
587761d5a791e3cbfd2384af8a169f5e7501ec427a75f79a3560afd5f6c4a4d5
binds all 14 payload files; exact bytes and sizes independently
validated. This is a qualification directory, not a legacy release
package, official signature, authorization, or final Stable artifact.
Do not distribute or install it as Stable. Still require current
advisory assessment, scoped rights, final versioned build/signature
and both-host acceptance. Preserve current production workloads.

### Authenticated patched-generation installation qualification

The separately versioned 0.1.0 qualification executable from 27ac000
has independent laptop/VPS reproducibility and runtime qualification.
The exact unsigned manifests are 587761d5a791e3cbfd2384af8a169f5e7501ec427a75f79a3560afd5f6c4a4d5
(patched RC2, 6099641) and
a09f95dffd0b43ba37a147eeae4913f245d684de65e305ea64f91975aa1e954b
(final-version qualification, 27ac000). They remain releaseAuthorized=false.

install-patched-qualification.py authenticates the two actual qualification
formats using an independently supplied manifest/source/trust pin, fixed file
schemas, canonical manifest, exact patch receipt, static ELF, notice pins and
deterministically reconstructed SBOM. It uses a separate signature namespace
goreecloud-containers-patched-qualification-v1 and only the disposable
qualification-test-only principal. It cannot authorize the official release
or accept the owner official signer. Existing legacy authentication remains
unchanged; transaction internals are reused for both authenticated schemas.

Both authorized hosts passed install, inspect, stage, inspect-pair, atomic
exchange, reverse exchange, reserve removal and generation removal with the
actual two test-signed distributions. Unrelated fixture data was preserved,
no package executable was launched, no production location touched and the
48 incumbent VPS Docker IDs were unchanged. The test private key was removed
before transferring public trust, signatures and artifacts to the laptop.
Four legacy installer tests and two new signed inert fixture tests passed.
An initial fixture permission refusal was resolved by requiring private
fixture umask; no verifier permission check was weakened.

Still require final source/provenance review, exact official distribution
and signer trust enrollment, owner-only signature, final authenticated
installation acceptance for official trust, protected main admission and
publication/readback. Test signatures are not official release signatures.

### Owner release envelope and source freeze

The qualified binary, SBOM and qualification manifest retain their original
0.1.0 qualification identities and releaseAuthorized=false. Do not edit or
repackage those bytes to relabel them. The distinct RELEASE.json envelope
binds every exact payload and the original manifest, build commit 27ac000,
source archive, final protected review commit/tree, owner rights record,
public signer pin, intended Stable channel and existing narrow scope.
Publication still requires the independently verified owner signature,
protected default-branch admission and final acceptance; production
migration is not authorized. Identity remains deferred.

final-release-envelope.py never signs or reads a private key. Its prepare
operation consumes only the pinned unsigned qualification input and separate
pinned public trust, creates a new private output, and requires the exact
owner rights record and final review commit/tree. Its verify operation
requires an independent envelope SHA256, exact review identity and rights
record, verifies the official detached SSH signature under
goreecloud-containers-stable-envelope-v1, and rechecks all exact bytes.
A qualification signature is not accepted as an official signature.
The official first-generation install/inspect/remove acceptance operations
reuse the reviewed private atomic generation transaction; there is no
previous officially signed Stable release to exchange with. Test-signed
rollback evidence remains separately recorded. Never deploy to production
or add this qualification installation to PATH. Keep the owner private
signing key and unlocking secret under owner control.

Five inert envelope and refusal tests cover exact field binding, bad
source/rights references, wrong trust, unexpected file sets and signature
refusal. Independently reverified the actual 15 payload files, original
manifest and owner public trust in a fresh unsigned laptop directory.
An initial copy made under the caller's permissive umask was refused;
fresh owner-private input passed without weakening validation. No test
signature copied and no official signature produced. Freeze the source
after this release-tooling review; obtain owner confirmation of authority
for the exact final tree, not a new grant for third-party material.

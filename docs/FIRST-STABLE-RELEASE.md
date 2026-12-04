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

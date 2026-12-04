# Authenticated bounded native candidate installation

This is offline qualification, not a Stable installer or production deployment.
The separate `scripts/install-native-candidate.py` reuses the reviewed
release-manifest verifier and private atomic-generation filesystem helpers.
The original development preview installer is unchanged and still refuses RC2.

## Trust and operation

Obtain the exact reviewed installer and both helper scripts from a trusted
source commit and verify their independently retained digests before running.
Use Python isolated mode (`python3 -I -B`), nonroot Linux amd64, a new private
owner-controlled directory named `gc-native-install.XXXXXXXX`. The distribution
and independently held allowed-signers file must be outside that parent.
No archive extraction to caller-selected paths, global PATH change, service
start, Docker operation, or runtime-data mutation occurs. The installer
never executes the installed binary.

For every operation, supply the original signed distribution directory,
source commit, companion archive SHA256, independent allowed-signers SHA256
and principal. The verifier authenticates the canonical manifest, profile,
source, archive and notices, then installation uses only that in-memory
verified snapshot. Installed bytes, fixed file names, ownership and modes
are checked against the original authenticated bytes for every operation.
The exact CLI, first-party and Go toolchain/vendor notices are retained.

Actions: install, inspect, stage, inspect-pair, exchange, remove-reserve,
remove. Stage, inspect-pair, exchange and remove-reserve require the complete
second distribution/source/archive selection. Install refuses an existing
generation; stage requires a distinct authenticated generation and validates
the active one. Exchange uses renameat2 RENAME_EXCHANGE; both complete
generations survive. Rollback is explicit reverse exchange with the two
original authenticated selections in reverse order. If an exchange receipt
is lost, inspect-pair classifies the active generation against both original
selections without changing anything. Never automatically replay an uncertain
exchange. Remove-reserve requires both authentic selections; remove requires
no reserve. Only fixed package files are removed. Incomplete stage/retirement
markers are preserved and block further operations. No recursive cleanup.
The operation lock coordinates cooperating processes; malicious same-UID
modifications, arbitrary interrupted retirement, power-loss durability and
live runtime upgrade are not certified. Use only offline qualification.

## Release signing custody

Official release signing is distinct from the disposable qualification
test signer. Before any official signature, enroll a dedicated Containers
signer under founder control (not SSH login, Android, CLI-ADM or other product
keys). Use an owner-operated offline passphrase-protected key or reviewed
hardware-backed signing workflow. Keep private key material out of GitHub,
VPS, logs, chat and automation. Record only public key/fingerprint, principal,
namespace, independent allowed-signers pin and release policy. Store any
authorized encrypted recovery copy separately from its unlocking secret;
follow the founder's Vaultwarden preference and approved private backup
policy. Demonstrate recovery using an isolated owner-controlled restore,
verify matching public identity, and produce only a nonsecret receipt.
Do not move credentials or enroll official trust without owner authorization.
Test signing is not official trust and cannot authorize release.

Final Stable installer, signed Stable metadata, representative supported
workloads, source rights, owner key recovery and final source admission
remain separate gates. No Stable designation or migration authority.

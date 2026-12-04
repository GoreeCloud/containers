# Protected source admission candidate

**Draft — not an approved merge, release, or deployment.**

The candidate joins the previously separate documentation-only main and integrated development histories without discarding either branch. Both existing MIT copyright notices are retained. This reconciliation is not a determination of rights or an expansion of an existing grant.

## Evidence and outstanding gates

- The preview module currently lists only its own Go module; no third-party runtime source is vendored in the inspected tree. Go and external OCI runtimes have independent licensing and provenance.
- Technical provenance review (2026-11-26): the initial source commit ec5fb29 adds the original Go CLI and policy adapter with its existing MIT notice; PR #1 identifies original GoreeCloud implementation and PR #10 documents its integrated workstreams. Candidate history has one recorded GoreeCloud author identity; the tracked source contains no submodules, vendored third-party modules or runtime binaries, and go.mod has no external module requirements. The first-party C fixture and Go standard library remain distinct from external OCI specification and runtime dependencies; GitHub Actions are external pinned CI dependencies, not redistributed runtime code. This evidence narrows the source-origin question but Git author metadata and absence of notices do not independently establish copyright authority or every copied/generated/specification-derived source right. Preserve both notices; document any actual third-party obligations and rights evidence before marking issue #13 accepted.
- Keep the existing required `source-admission` workflow and preview test workflow intact. Read both checks at the exact candidate commit. Main remains protected; no direct push or bypass is authorized.
- Source admission is distinct from Stable acceptance. All runtime confinement, immutable bundle, registry, rollback, MIPS, and isolated VPS Mesh gates remain open.
- The draft is intended to resolve the technical README/LICENSE conflicts for review while preserving original Git ancestry and notices. Do not merge while source rights remain unverified.

References: [foundation #1](https://github.com/GoreeCloud/containers/pull/1), [integrated preview #10](https://github.com/GoreeCloud/containers/pull/10), [branch protection #11](https://github.com/GoreeCloud/containers/issues/11), [license and provenance #13](https://github.com/GoreeCloud/containers/issues/13).

## Exact-tree third-party provenance review (2026-12-02)

Integrated preview bdedfdfbfd9a1dd6fc719c60c911691a91d77356; source-admission draft 5d036c3312567e66c734a8a8e1122170b1acde0f. Both technical admission and Go/Linux/web/Android checks passed on the latter. All six vendored GoreeCloud UI source/documentation/test blobs match the pinned upstream `GoreeCloud/gc-ui` tree at `cc3e1042dcb13a1c821661ba232c734f230237b6`; its root MIT LICENSE blob `1ca5ac91dfb32202f113f4686d593d127fafde11` matches the copied notice. Local `PROVENANCE.md` documents the upstream pin. The tracked Flutter LICENSE blob `aea51a336a305bd31e4e50af448679ed0c73b95e` matches upstream Flutter 3.27.4 and the installed SDK copy. Dart crypto 3.0.5 LICENSE blob `633672ab360986e44d724c3633d3e032368994e2` matches upstream `v3.0.5` and the local cached package. Direct client dependencies are Flutter, the pinned UI package and crypto 3.0.5, with test/lint dependencies and transitive lockfile entries. Go module listing remains first-party only; no submodules. These are technical byte-equivalence and notice checks, not a complete transitive distribution SBOM or legal opinion.

Keep #13 open: verify first-party owner/contributor authority for the MIT grant and any copied/generated/specification-derived material; complete transitive client redistribution/license obligations and separately qualify artwork and signed runtime artifacts. Do not merge the draft into main solely on green CI. The newly discovered runtime dependency advisory CVE-2026-135844 is separately tracked; source admission cannot waive deployment security.

## Hosted Dart package cache and notice inventory (2026-12-03)

Exact reviewed draft `a82432d8f0623b3c33192897ed25ceaccd38b1cc`, lockfile SHA-256 `565c8b36857eaec6257397d89dedf07b918bb8eb109d0af7b1688e6002bd504f`. All 25 local Pub cache hash **records** matched the locked archive digests, and each cached package contained a LICENSE file. The following digests are of the observed local LICENSE bytes, not independently re-downloaded archives. License labels are text-pattern classifications requiring final review; do not infer complete notice or redistribution obligations from them.

| Package | Locked version | Observed text | LICENSE SHA-256 |
| --- | --- | --- | --- |
| `async` | 2.11.0 | BSD-3-Clause text pattern | `ff15faa32a2e638107b7789592b14426162a75ba620044ee2340a20ec6ce5e73` |
| `boolean_selector` | 2.1.1 | BSD-3-Clause text pattern | `b71519245009a3b8f126196a5408ec031e216e8e0d985085958c6543f82a8a2a` |
| `characters` | 1.3.0 | BSD-3-Clause text pattern | `0371d1da6a57fb791db29d29b95333429205f51f3cb2eb3a0c12d91838a38744` |
| `clock` | 1.1.1 | Apache-2.0 text pattern | `58d1e17ffe5109a7ae296caafcadfdbe6a7d176f0bc4ab01e12a689b0499d8bd` |
| `collection` | 1.19.0 | BSD-3-Clause text pattern | `ff15faa32a2e638107b7789592b14426162a75ba620044ee2340a20ec6ce5e73` |
| `crypto` | 3.0.5 | BSD-3-Clause text pattern | `ad6a71997da90924b2cfb1fb47ec46537f70faf469efe016168794ae45ed6888` |
| `fake_async` | 1.3.1 | Apache-2.0 text pattern | `58d1e17ffe5109a7ae296caafcadfdbe6a7d176f0bc4ab01e12a689b0499d8bd` |
| `flutter_lints` | 5.0.0 | BSD-3-Clause text pattern | `89519eca6f7b9529b35bdddd623a58c3af06a88c458dbd6531ddb4675acf75a9` |
| `leak_tracker` | 10.0.7 | BSD-3-Clause text pattern | `08a004aa8956c3cf3b24f7f69c966247233953e18e6afaa61191ea47b7eb70f6` |
| `leak_tracker_flutter_testing` | 3.0.8 | BSD-3-Clause text pattern | `08a004aa8956c3cf3b24f7f69c966247233953e18e6afaa61191ea47b7eb70f6` |
| `leak_tracker_testing` | 3.0.1 | BSD-3-Clause text pattern | `08a004aa8956c3cf3b24f7f69c966247233953e18e6afaa61191ea47b7eb70f6` |
| `lints` | 5.1.1 | BSD-3-Clause text pattern | `421fe78c3b5df297f8b4ab2c74f2450a274ee6d245a113091f6b9f90570af193` |
| `matcher` | 0.12.16+1 | BSD-3-Clause text pattern | `3c32b53167c7dae9190c38dab5dd9fe1789c53623ebc7d1babcb29914c5b3f16` |
| `material_color_utilities` | 0.11.1 | Apache-2.0 text pattern | `d103f246ef4c18dab8af0c1dcf6a8af884e5cff554da7261a48ac43c17d98f2e` |
| `meta` | 1.15.0 | BSD-3-Clause text pattern | `b71519245009a3b8f126196a5408ec031e216e8e0d985085958c6543f82a8a2a` |
| `path` | 1.9.0 | BSD-3-Clause text pattern | `3c32b53167c7dae9190c38dab5dd9fe1789c53623ebc7d1babcb29914c5b3f16` |
| `source_span` | 1.10.0 | BSD-3-Clause text pattern | `3c32b53167c7dae9190c38dab5dd9fe1789c53623ebc7d1babcb29914c5b3f16` |
| `stack_trace` | 1.12.0 | BSD-3-Clause text pattern | `ff0b91d4f3c32b25cb6ec84985e8da89b0ba2a2b2f7eef353cda5e5423a20390` |
| `stream_channel` | 2.1.2 | BSD-3-Clause text pattern | `ff15faa32a2e638107b7789592b14426162a75ba620044ee2340a20ec6ce5e73` |
| `string_scanner` | 1.3.0 | BSD-3-Clause text pattern | `3c32b53167c7dae9190c38dab5dd9fe1789c53623ebc7d1babcb29914c5b3f16` |
| `term_glyph` | 1.2.1 | BSD-3-Clause text pattern | `ea97a7558a7bd7cee4e2355f7529e3cbebb0dcbb546ddb9a90f10c9eb6b08da5` |
| `test_api` | 0.7.3 | BSD-3-Clause text pattern | `ff1b9f0df9036c04be424b1e3ce12789bea880ad5ffc3a48e069ae2d40a087a4` |
| `typed_data` | 1.4.0 | BSD-3-Clause text pattern | `ff15faa32a2e638107b7789592b14426162a75ba620044ee2340a20ec6ce5e73` |
| `vector_math` | 2.1.4 | BSD-3-Clause text pattern | `b5d856a1e27e9ebea4957fc3526f1c65782a04894b113c6b3b0fb1321dbdec55` |
| `vm_service` | 14.3.0 | BSD-3-Clause text pattern | `ad6a71997da90924b2cfb1fb47ec46537f70faf469efe016168794ae45ed6888` |

This covers hosted Dart source/cache evidence only, including dev/test dependencies; not the exact shipped runtime set, Flutter engine/SDK transitive notices, Android Gradle/Maven/native artifacts, web assets/fonts, Linux platform libraries, or first-party copyright authority. Preserve notices, reconcile each eventual release artifact against its actual dependency inventory and review upstream licenses before distribution. No new dependency, artifact distribution, rights attestation or admission authorization.

### Independent upstream archive verification (2026-12-03)

On exact candidate `dcfebebe1434f68e6c4374d4bd175dfc04d426d5`, all 25 official Pub hosted archives were retrieved over HTTPS in four bounded concurrent workers, with redirects restricted to the official Pub/Google Storage hosts. Every compressed archive SHA-256 matched its exact lockfile pin. Tar members were inspected in memory after digest verification; no archive contents were executed or extracted to the filesystem. All 25 primary LICENSE byte sequences matched the previously recorded cached license digests, with one recognized notice file per archive under the bounded name-pattern scan. This closes the independent archive-integrity and primary-license byte comparison for these hosted Dart packages only. It does not determine legal rights, certify all embedded notices, establish the actual shipped set, or qualify Android native/Gradle, Flutter SDK/engine, web fonts/assets, or Linux system-library redistribution. Keep issue #13 open and source-admission draft.

### Flutter template artwork provenance and notices (2026-12-04)

All ten tracked dashboard PNGs have identified upstream sources: eight match the Flutter SDK 3.27.4 templates, and the two web maskable icons match the separately pinned `flutter_template_images` 4.2.0 official archive. Its SHA-256 matches the SDK tool lockfile; both PNGs and its distinct 2013 copyright/license match the local package byte-for-byte. Preserve both unmodified upstream licenses in `desktop/dashboard/assets/attribution/` alongside a source-specific notice. The existing cross-platform attribution checker now requires their exact hashes and packaged bytes. This is a copyright-notice correction, not a change of app identity or an authorization to use Flutter trademarks as GoreeCloud branding. Review trademark clearance or replace the template icons with verified GoreeCloud artwork before official distribution. Founder authorship and release authorization are recorded separately; residual contributor and distribution obligations remain open under #13.

### Packaged attribution CI regression gate (2026-12-04)

Each existing cross-platform preview CI job now checks the actual output's embedded attribution assets against source and fixed license digests. Linux runs eight regression tests covering valid fixtures, missing or altered files, mismatched source license, missing or duplicate APK entries, modified Maven license and optimized-interpreter refusal. Web release and Linux debug check directory outputs; Android debug checks embedded assets, not the resolved release graph. The existing full private release-graph verifier remains required for official release qualification. No release signing, upload, new dependency or trademark clearance is implied.

### Source license scope and trademark separation (December 4)

Protected review 752aa986a8034904d00bf5b29afa532f38af9eb7 integrates the
patch-aware trial inventory (#221), whose six applicable checks passed.
The CLI-ADM release pattern origin is independently verified at exact
upstream 98cfc8798de42e91978e0e48f1bdbf216db26b62:
qualification/release/package.py SHA256
a636dcc701630edc6d26c5408f9642bc69da680996764d57a62916672fc43d1b;
upstream MIT LICENSE SHA256
cf6d03d1d5b1a0bf28ce369c3df4a9386ca5fe1449014a2f540a8d21181a10f6.
Retain the full upstream license separately. Exact AST comparison identified
the canonical helper match; do not treat adaptation as a new upstream grant.
The pinned Flutter SDK root LICENSE matches the tracked BSD notice.
Conservatively classify retained Android/Linux/web and root scaffold
files as containing upstream portions; generated plugin registrants and
metadata are included. NOTICE.md and SOURCE-LICENSES.json preserve the
component boundaries and pins for 48 upstream/scaffold/notice paths,
11 first-party client candidates, five primary notices, and adapted
CLI-ADM source. No blanket MIT assignment to third-party material.
Ten Flutter placeholder PNGs and active icon references are removed,
with original attribution retained historically. Platform defaults are
used; branded app artwork and web installability remain deferred. The
first scoped CLI distribution excludes client binaries and external runc.
The new source-admission check verifies exact coverage, notice/source
pins, absence of unreviewed artwork/binary suffixes and module boundaries;
technical validation is not legal authority or trademark clearance.
Owner authorization for remaining owned code/docs/scripts/client changes
and disclosure of any other third-party/contributor rights remains needed.
No official distribution or main admission from this inventory alone.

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

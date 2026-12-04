# GoreeCloud Containers — source notices and license boundaries

The root MIT LICENSE retains the GoreeCloud and GoreeCloud contributors notices.
It does not replace third-party terms or establish rights on behalf of other
copyright holders. The December 3, 2026 founder approval applies to owned
first-party engine code at 49b1c0f702ff603f633964db60b9eea0ee36f86b
([issue #13](https://github.com/GoreeCloud/containers/issues/13#issuecomment-7372065758)).
Owner/contributor authority for the remaining source is recorded separately.

## Retained source and notices

| Material | Origin / license | Retained notice |
|---|---|---|
| Release-manifest implementation pattern | GoreeCloud/CLI-ADM, 98cfc8798de42e91978e0e48f1bdbf216db26b62, MIT | [CLI-ADM MIT](licenses/CLI-ADM-MIT.txt) |
| Vendored UI adapter, generated palette and associated files | GoreeCloud/gc-ui cc3e1042dcb13a1c821661ba232c734f230237b6, MIT | [License](desktop/vendor/gc_ui_expressive/LICENSE), [provenance](desktop/vendor/gc_ui_expressive/PROVENANCE.md) |
| Flutter-generated/modified Linux, Android, web and root project scaffold | Flutter SDK 3.27.4, d8a9f9a52e5af486f80d932e838ee93861ffd863, BSD-3-Clause for upstream portions; project modifications subject to their holders' grants | [Flutter LICENSE](desktop/licenses/Flutter-LICENSE), [retained attribution](desktop/dashboard/assets/attribution/FLUTTER-SDK-LICENSE.txt) |
| Former placeholder launcher/favicon PNGs | Flutter SDK and flutter_template_images 4.2.0, BSD-3-Clause; removed from active source, not claimed as GoreeCloud artwork | [Historical provenance](desktop/dashboard/assets/attribution/FLUTTER-TEMPLATE-NOTICE.txt), [package LICENSE](desktop/dashboard/assets/attribution/FLUTTER-TEMPLATE-IMAGES-LICENSE.txt) |
| Dart crypto dependency | crypto 3.0.5, BSD-3-Clause | [License](desktop/licenses/Dart-crypto-LICENSE) |
| MaterialIcons font used in preview builds | Google LLC, CC BY 4.0; subset by Flutter build | [License](desktop/dashboard/assets/attribution/MATERIAL-ICONS-LICENSE.txt), [attribution](desktop/dashboard/assets/attribution/MATERIAL-ICONS-NOTICE.txt) |
| Android preview resolved dependencies | Pinned classpath inventory, primarily Apache-2.0; Flutter engine separately attributed | [Inventory](desktop/dashboard/android/app/src/main/assets/third_party/flutter_dashboard/ANDROID-MAVEN-ATTRIBUTION.txt), [Apache license](desktop/dashboard/android/app/src/main/assets/third_party/flutter_dashboard/APACHE-2.0.txt) |

Exact path coverage and notice digests are in
[docs/SOURCE-LICENSES.json](docs/SOURCE-LICENSES.json).
The CLI-ADM MIT notice was retrieved from its exact upstream commit;
the adapted release-manifest.py identifies that source in its module header.
The SDK root notice matches the retained Flutter license byte-for-byte.
A conservative scaffold classification includes generated registrants,
build metadata and modified template files; it does not assign copyright
ownership of project additions to Flutter. The vendored UI adapter is
independently licensed, not relicensed by the Containers root license.

## Standards and separately obtained components

The engine implements OCI configuration, image and distribution protocols;
the specifications are independently published under Apache-2.0 by the
Open Container Initiative. See https://github.com/opencontainers/runtime-spec,
https://github.com/opencontainers/image-spec and
https://github.com/opencontainers/distribution-spec. Protocol compatibility
does not itself establish that any copied expressive source is licensed.
The native Go module has no external Go module requirement; external runc
1.6.0 is separately acquired, pinned and installed, not shipped here.
Do not claim permission to redistribute runc or its dependencies from the
Containers MIT grant. CI action code, tools and SDKs retain upstream terms.

## First scoped CLI distribution

The planned first release excludes GUI/Android/web binaries, Flutter runtime,
fonts, placeholder artwork, and the separately installed runtime. The
independent security-patched Go trial carries the unchanged repository MIT,
Go LICENSE/PATENTS and the four vendor LICENSE/PATENTS pairs, including
exact source-overlay provenance for the two patched modules. Go's and
vendor licenses remain applicable to the compiled executable. The SBOM
records actual build graph and exact artifact bytes, not a legal opinion.
Final release must retain these notices and bind the exact approved SBOM,
patch identities and manifest to the owner signature. No GUI artifact is
cleared by this CLI-only scope.

No Flutter marks are used as active product launcher or favicon artwork.
See https://docs.flutter.dev/brand and https://docs.flutter.dev/tos for
separate trademark conditions. Preview clients use platform defaults;
approved artwork and full client distribution qualification are deferred.

Source admission still requires owner confirmation of authority for the
remaining first-party material and any undisclosed imported contributions.
This notice is technical provenance evidence, not a new MIT grant,
trademark clearance, legal certification, or release authorization.

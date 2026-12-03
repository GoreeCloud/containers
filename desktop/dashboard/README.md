# GoreeCloud Containers desktop preview

Native Flutter Linux dashboard; read-only, local, explicit refresh. Uses the existing Go CLI's private Unix peer and strict summary validation; no remote network access or credentials. This is a developer preview, not Stable, and not an authorization grant.

## Build and run

Flutter 3.27.4, Dart 3.6.2, standard Linux Flutter toolchain and Go 1.27.4. From repository root:

```sh
go build -o /absolute/reviewed/path/gcontainers ./cmd/gcontainers
cd desktop/dashboard
flutter pub get --enforce-lockfile
flutter analyze
flutter test
flutter build linux --debug --no-pub
```

Start the existing foreground local API against an already prepared private runtime root with the selected trusted runc/crun. Use an owner-private socket and a separately reviewed CLI binary. Pass the absolute CLI path, exact sha256:HEX digest, and absolute private socket path as the three arguments to the built executable. Without all three arguments, it opens disconnected. Do not point it at an unreviewed client.

```sh
build/linux/x64/debug/bundle/goreecloud_containers ABS_CLI SHA256 ABS_SOCKET
```

No startup or unattended refresh, persistence, command shell, workload mutations, or deployment controls. An explicit foreground monitoring session observes up to ten summaries at two-second intervals after each completed request; stops on recovery, unavailable response, operator stop, leaving overview or loss of foreground. An already in-flight read may finish; no new read is scheduled after stopping. No automatic repair or historical persistence. Only aggregate counters are rendered. The dashboard clears stale values before refresh and suppresses raw subprocess errors. Local CLI binary pin checks reduce accidental mismatch; same-user file replacement between verification and launch remains possible. The Go client validates socket peer and response schema; same UID is not GoreeCloud Identity.

## Evidence

On the authorized Linux laptop, Flutter analyze and four widget/schema tests passed, debug executable built, and a separate synthetic empty private runtime fixture verified the actual Dart-to-Go-to-Unix API bridge, wrong CLI digest rejection, and 960 x 680 normal-window startup under isolated Xvfb. Run the repeatable repository-root script after building: `bash scripts/desktop-dashboard-smoke.sh` (requires the already verified local runc, Xvfb and xwininfo). No active-display, physical assistive technology, signed installer, production, or full MIPS acceptance is claimed. Native compositor controls remain intact; in-app rounded surfaces use gc-ui, outer window corner appearance is compositor-dependent.

## Source and licensing

The exact gc-ui Flutter adapter files are in `../vendor/gc_ui_expressive`, from cc3e1042dcb13a1c821661ba232c734f230237b6, with MIT license and provenance. Flutter-generated Linux runner from SDK 3.27.4 and Dart crypto 3.0.5 BSD notices are in `../licenses`; package versions and hashes are locked. Full downstream release dependency/security/license review remains required; preserve original repository license notices.


## Cross-platform management direction

Linux, Windows, web and Android share this Flutter application and existing GoreeCloud UI dependency. Linux alone currently connects to the local read-only Unix summary. Windows, Android and web runners are scaffolding and intentionally disconnected until authenticated remote API and secure platform-specific connection storage are implemented. No fake workload data, shell proxy, insecure direct engine socket or mutating buttons. Generated Flutter launcher artwork is temporary scaffold artwork, not approved branding. macOS is deferred. Windows hosting is proposed via a managed WSL2 environment, not a Windows-native OCI engine. See [platform requirements](../../docs/PLATFORM-REQUIREMENTS.md).

Local preview evidence: Flutter 3.27.4 / Dart 3.6.2 analysis and six widget/model tests passed; actual isolated Linux native window and private Unix bridge smoke passed. Web release and Android debug scaffold compiled before a final explanatory UI text adjustment. Android package com.goreecloud.containers, version 0.1.0, target SDK 35, debug signature verified with META-INF warnings. Web compilation warned about an unused Cupertino font family. Windows runner and build job added; no Windows host test. Flutter/Gradle tooling freshness, approved artwork, release signing, physical Android acceptance and authenticated remote management remain required. No official artifact or deployment.


The shared Recovery page consumes only the existing bounded read-only local journal endpoint via the same pinned CLI adapter. It shows actual pending create/start/stop/delete counts, recovery-required warning, observation time and unavailable state; clears journal data when leaving the page, suppresses raw diagnostics, and never repairs or invokes lifecycle mutations. Other platforms still require authenticated remote transport. The hosted setup now uses official x64 Flutter 3.27.4 Linux/Windows archive digests instead of the unresolved third-party action revision; download is bounded and archive SHA-256 is verified before extraction. This is a CI-only script, not an end-user installer. SDK freshness and full provenance review remain release gates.


The Resources page observes actual host/VM memory and runtime-filesystem capacity plus logical CPUs via the same private local API. It labels the scope explicitly, presents unavailable values when disconnected, uses actual counts only, and clears data when leaving the page or losing foreground. No per-container telemetry or remote access is claimed.

Follow-up candidate evidence: Flutter analyze clean, ten widget/model tests passed and separate real Linux window/Go/Unix bridge passed for runtime, recovery and resource summaries; final Linux, web release and Android debug builds passed. Actual VPS Mesh disposable private API returned valid aggregate host resources and empty runtime/journal, then removed its socket with incumbent workloads unchanged. All 12 Go race packages and vet passed. Web font warning, older Android tooling warnings and temporary debug artwork/signature remain; hosted rerun and real Windows/Android acceptance pending. No remote lifecycle mutations.

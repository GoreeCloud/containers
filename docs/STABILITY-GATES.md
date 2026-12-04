# GoreeCloud Containers — Stable acceptance gates

**Status:** experimental development review; **NOT STABLE, NOT DEPLOYED**. Last reviewed December 2, 2026. This is a release gate register, not an authorization to start workloads or a replacement for GoreeCloud's canonical OpenCloud policies.

## Non-negotiable platform direction

GoreeCloud Containers is the intended **first-priority container platform when independently stable**. Docker, Docker Compose and Podman become optional second-priority alternatives, not dependencies of the native engine. Until each workload passes cutover tests, preserve working deployments and tested rollback. Never install new workloads on retiring VPS-01/VPS-02; stage future VPS changes only on an authorized isolated VPS Mesh target.

## Current evidence (development only)

| Area | Verified in development | Stable gate status |
| --- | --- | --- |
| Go CLI, original code, bounded OCI policy | CI, tests, vet, build, selected fuzz tests | **Incomplete** — security review and OS acceptance missing |
| OCI runtime security | Strict nonroot mapping/profile, patched version gate, minimal state parser, cooperative per-ID locks, private pending-operation journal with double-read incident consistency, fail-closed status reads and post-flock pathname identity recheck, per-operation root-owned low-level runtime version/provenance revalidation and inert laptop user/mount/PID/IPC/UTS/network namespace separation test with pinned self-executable and privacy-minimized pipe-only child comparison | **PARTIAL** — isolated real rootless lifecycle and limited confinement probes passed; broader confinement and recovery unverified |
| OCI images | Bounded hash verification, private opaque blob store, read-only audit (including unresolved import staging and unsafe ownership/permissions and post-hash path identity recheck), private SHA-256 Verify, cooperating 1-GiB committed-blob write quota, cross-process lock test, tar/gzip preflight and same-stream caller-pinned SHA-256 digest, optional exact compressed OCI descriptor byte-count verification and post-read OCI layout blob/index/manifest inode identity checks | **PARTIAL** — pinned single-blob HTTPS retrieval and inert ordered layers verified; authentication, full OCI extraction and signatures outstanding |
| Host resources | Read-only cgroup/userns capability probe; caller-supplied stack capacity math | **PARTIAL** — real isolated cgroup v2 CPU/memory/PID readback passed; saturation, swap, and wider host enforcement outstanding |
| Native stack | JSON validator, dependency stages, fingerprint, read-only transition diff, dependency blast-radius, explicit old-plus-new budget, caller-supplied revision conflict checks, combined single-source preflight and redacted fail-closed secret-reference and OCI image-reference change reviews plus mandatory GoreeCloud Identity review on every actual spec transition and post-read source-declaration inode identity recheck | **PARTIAL** — finite concurrent Stack execution verified; persistent local preview and explicit interrupted-stop recovery in [PR #86](https://github.com/GoreeCloud/containers/pull/86), general apply, readiness, MIPS and rollback not accepted |
| MIPS systems | Boundaries documented; offline sensitive secret/image-change flags for Identity, GoreeShield and Wardveil without granting approvals | **BLOCKED** — no implemented/proven platform integration |
| VPS Mesh staging | Actual single-caller rootless OCI canary with bounded dedicated delegated scope, prestart and live cgroup checks, normal cleanup | **PARTIAL** — restricted delegated three-guest stack and one supervised recovery also tested; native mounts/networking, representative service parity, load and operator acceptance remain open |

### M1 — Runtime security gate

- [ ] A nonroot laptop test confirmed creation of six distinct user/mount/PID/IPC/UTS/network namespaces using an inert first-party Go helper. This **does not** prove OCI process isolation, rootfs containment, seccomp, LSM, delegation, runtime trust, or any deployment readiness.
- [ ] Verified provenance of root-owned, patched low-level `crun`/`runc` binary; review upstream and distribution advisories again at test time. On the development laptop, the previously observed user-local `crun 1.31` is user-owned and not accepted; system `/usr/bin/crun 1.14.1` is below the current reviewed minimum.
- [ ] Unprivileged UID/GID mapping, user/mount/pid/network/IPC/UTS namespaces, seccomp/LSM confinement, mount immutability and cgroup behavior proved using isolated real workloads and adversarial tests. On November 25, 2026, a first-party static test guest completed create/start/stop/delete under upstream runc 1.5.3 on a nonproduction Linux x86-64 laptop. The guest checked PID 1, namespace-root mapping, no-new-privileges, seccomp, empty effective/permitted/inheritable capabilities, read-only rootfs and socket denial; host process status independently confirmed the guest name, caller UID/GID, PID namespace, no-new-privileges, seccomp and all five empty capability sets. The isolated state and journal were clean after deletion. A subsequent isolated test directly compared all six user/mount/PID/network/IPC/UTS namespace device/inode identities against the host observer and verified separation. LSM, resource exhaustion, immutability, crash/rollback and VPS acceptance remain open.
- [ ] Per-operation low-level runtime binary/version revalidation is now tested with a synthetic downgrade and a blocked subsequent OCI call; it reduces stale Engine-construction checks but cannot eliminate privileged post-check replacement or authenticate vendor backports.
- [ ] Eliminate execution-time bundle/rootfs path races through immutable snapshots or equivalent audited mechanisms. Current `os.Root` validation still hands a filesystem pathname to an external runtime.
- [ ] Recover from crashes and leaked processes; prevent conflicting operations by other tooling, not just cooperating GoreeCloud CLI invocations. Per-ID locks and a fail-closed pending marker provide visibility but **not repair or correctness guarantees**; automatic recovery is not implemented.

### M2 — Image provenance, unpacking and storage

- [ ] Read-only OCI layout and source stack loaders now recheck anchored pathname/inode and size after reading. This detects common swaps; it cannot guarantee immutability against malicious same-user in-place mutation.
- [ ] Registry authentication without exposed credentials, pinned manifests and signature/provenance controls reviewed by Wardveil and GoreeShield.
- [ ] Separate safe extraction implementation with OCI whiteout and permissions semantics, link/path/device restrictions, quotas, rollback, and hostile archive tests.
- [ ] Persistent content eviction and hard disk quota/temporary space enforcement tested. Current 1-GiB limit is enforced only across cooperating CLI import writers and can be bypassed by direct filesystem writes. A successful read-only audit verifies only the observed committed bytes; a pending import now forces a failing audit exit and operator review, not automatic deletion. It does not prove provenance, store immutability or real disk quotas.

### M3–M4 — Native operations before compatibility adapters

- [ ] Real rootless network isolation, default-deny service connectivity, private named volumes, cgroup CPU/memory/PID enforcement and restart/recovery testing.
- [ ] Native stack apply, health/readiness ordering, secrets via GoreeCloud Identity and GoreeShield, deployment locks, transactional updates and rollback.
- [ ] Any future secret-reference edit must have a real authenticated GoreeCloud Identity grant, applicable GoreeShield privacy approval and Wardveil cyber policy acceptance; a redacted source-only flag is **not** MIPS enforcement or authorization. Every actual native spec change, including a replica-only change, must receive an authenticated GoreeCloud Identity operator grant from a future executor; a source-valid in-budget preflight cannot grant it.
- [ ] A future native executor must independently compare the authenticated **running** stack generation under its own exclusive lock; an offline source declaration fingerprint match is not live reconciliation or deployment consent.
- [ ] Optional Docker/Compose/Podman import and compatibility adapters after native core stability; no external engine must be required for native operations.

### M5–M8 — Platform and cutover

- [ ] Secure versioned local API and same-UID client are implemented and tested; verified Identity authorization, telemetry privacy, reliable supervision, remote access and maintenance remain outstanding.
- [ ] **GoreeCloud UI:** verified common design system and accessibility.
- [ ] **GoreeCloud Mesh:** verified integration and data-flow contracts.
- [ ] **GoreeCloud Identity:** authenticated, least-privilege operator and service access.
- [ ] **GoreeShield:** consent, data minimization, retention and privacy acceptance.
- [ ] **Wardveil:** cybersecurity policy, scanning, threat and incident response acceptance.
- [ ] Authorized VPS Mesh **staging** canary, documented recovery path, parity, load tests, backup verification, reversible per-workload cutover and operator sign-off. Legacy services must remain safe until validated completion.

## Evidence rules

Only mark a gate **passed** after tested implementation, exact commit, reproducible command/results, reviewer acceptance, and where relevant evidence on the actual target. GitHub CI, fuzzing and dry-run plans are useful evidence **but never substitute for a real isolated Linux test or production approval**. A passing version check does not establish package supply-chain provenance. No unpublished credential, private infrastructure address, or sensitive data belongs in public CI logs or this document.

**Source of implementation evidence:** [draft foundation PR #1](https://github.com/GoreeCloud/containers/pull/1), [runtime PR #7](https://github.com/GoreeCloud/containers/pull/7), [OCI image PR #8](https://github.com/GoreeCloud/containers/pull/8), [native stack PR #9](https://github.com/GoreeCloud/containers/pull/9), and [combined integration PR #10](https://github.com/GoreeCloud/containers/pull/10). The stable gate remains **not accepted** while these are drafts.

## Rootless helper readiness

gcontainers host helpers inspects fixed system helper paths (newuidmap/newgidmap, pasta, slirp4netns, fuse-overlayfs) for root ownership, executable mode, expected setuid status and trusted non-writable ancestors. Checks exact TUN/FUSE character device identities without opening them. Emits no paths, account names or allocations. Never invokes helpers or establishes package provenance, live delegation, connectivity, storage, MIPS or deployment authorization.

## Beta qualification

See [persistent local Stack preview](LOCAL-STACK-PREVIEW.md) for the explicit acceptance checklist and reproducible synthetic local evidence. Beta is not accepted: representative workload and recovery, real service networking, persistent attached storage, MIPS and source/release approval remain open. Do not conflate tested local process persistence with production deployment.

The read-only `gcontainers host delegation` command anchors the current caller's unified cgroup on cgroup v2, checks current PID membership, domain and CPU/memory/PID controller facts, and probes directory/control-file write access without writing or moving processes. Reports no paths or PIDs. Access facts are not delegated child creation, resource enforcement, network access or deployment authorization. A missing or inconsistent membership refuses.

The shared Linux regular-input admission now compares mode, ownership, link count, mtime and ctime as well as inode and size; stack declarations repeat revision checks after reading. Ordinary same-length rewrites with restored mtime are refused. This is not an immutable snapshot or atomic admission against hostile concurrent writers.


## December 2, 2026 — isolated target-host canary (partial evidence)

The protected preview at `8894b12ccc10d2acc993a454f8f6830cb9d0e184` passed the first restricted target-host lifecycle exercise on the authorized VPS Mesh (Debian Linux 6.12, amd64, nonroot). The root-owned runc 1.5.3 executable is supplied by the installed containerd.io package, and its bytes matched the reviewed SHA-256 pin. Package integrity metadata and version are observations, not independently authenticated supply-chain acceptance. No package was installed or upgraded.

The first attempt created and started a fixed synthetic single-caller-mapped guest, but observed a cgroup outside the intended transient scope. That attempt is explicitly **failed**, not accepted. The self-expiring guest was observed stopped, its exact private runtime entry was deleted normally, the pending journal was empty, and an independent user-manager query confirmed the transient scope was inactive.

The corrected staging procedure creates a fresh transient user scope with Delegate=yes and outer limits of 0.5 CPU, 128 MiB and 32 tasks; moves only the launcher shell into a fresh child of that scope, enables cpu/memory/pids controllers only in the empty delegated parent, and supplies explicit guest limits of 0.25 CPU, 64 MiB and 16 PIDs. The exact created init must be inside the intended scope with all three limits and membership verified **before** start; otherwise the exact created entry is removed normally and no guest entrypoint runs. The successful live guest passed all six namespace identity comparisons, caller UID/GID, PID 1, no-new-privileges, seccomp, all five empty capability sets, scoped cgroup membership and resource readback. The static guest checks read-only rootfs and socket denial before waiting. Normal stop/delete, empty pending journal, inactive transient scope and identical pre/post running Docker ID census passed.

Reproduce only after verifying the authorized target, current capacity and host-specific runtime pin. Build the exact reviewed source on the development host (`CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o gcontainers ./cmd/gcontainers` and `gcc -static -O2 -Wall -Wextra -Werror -DGC_GUEST_TICKS=200 scripts/fixtures/oci-smoke-guest.c -o probe`). Copy the reviewed script as canary.sh with those binaries and a SHA256SUMS manifest into a fresh owner-only /tmp/gc-vps-canary.* directory using an already authenticated host-key-verified transport; verify the hashes against the independently recorded build digests. From the exact authorized target and directory, use a unique user scope:

```sh
GC_CANARY_EXPECTED_HOST="<verified staging host>" systemd-run --user --scope \
  --unit="gc-containers-canary-<unique>" -p Delegate=yes \
  -p CPUQuota=50% -p MemoryMax=128M -p TasksMax=32 \
  /usr/bin/bash ./canary.sh --execute
```

Record the exact scope identity and compare existing workload census before/after. Verify `systemctl --user show <unit>.scope -p ActiveState -p LoadState` through the authenticated user-manager session; a bus connection error is not evidence of inactivity. No privileged fallback, arbitrary guest images, externally exposed ports, host mounts, service cutover, or force cleanup. Failed or uncertain operations retain evidence. A runtime create error may leave a pending marker; use the existing recovery review rather than replaying automatically. Single-caller canary only: no general cgroup placement guarantee, delegated nonroot stack, persistent mounted data, network enforcement, active health admission, MIPS, source rights, production deployment or Stable acceptance.


## December 2, 2026 — delegated target-host stack and bounded recovery

The next isolated VPS Mesh canary reuses the pinned synthetic image, admission, mapping lease, receipt, restart preparation and foreground supervisor from `scripts/stack-exercise-smoke.sh`. The native engine now has an explicit `GC_REQUIRE_STAGING_SCOPE=1` preview guard. For actual create/start operations it derives the expected staging parent from the caller's unified kernel cgroup membership (a launcher child of a named dedicated canary scope), requires delegated CPU/memory/PID controllers and finite parent budgets no greater than 2 CPUs, 512 MiB and 128 tasks, and refuses guest membership outside that subtree. It checks the created init before start and repeats membership checks after start; existing post-create resource readback remains required. No general placement mutation or production policy is implied. The option is opt-in and not a privilege boundary against a hostile same-UID caller.

The restricted actual VPS test used a fresh 2-CPU/512-MiB/128-task user scope and three delegated synthetic guests (0.5 CPU, 64 MiB, 32 PIDs each), with three unused observed subordinate identities from the existing allocations. The original two-wave stack passed receipt-bound status, network namespace separation, confinement and liveness review. An exact receipt-selected synthetic guest was terminated; two remaining running and one stopped were observed. Wrong receipt, wrong mapping store, changed config and missing image blob refused restart before any stop intent. The explicitly enabled foreground supervisor observed consecutive failure samples, prepared original pinned bundles and performed one native restart. Fresh generation confinement, stale receipt refusal, cleanup and removal of the active session and mapping leases passed. The scope became inactive and the running Docker ID census remained unchanged. No production workloads were modified.

Reproduce only on the authorized host with an independently reviewed runtime pin, no overlapping subordinate identity use, sufficient capacity and independently verified transfer digests. Build the exact reviewed Go source as in the single-guest canary; compile the same static fixture with `-DGC_GUEST_ID=1000 -DGC_GUEST_TICKS=900`. Transfer the binary, probe, reviewed `scripts/vps-delegated-stack-canary.sh` as canary.sh, reviewed `scripts/stack-exercise-smoke.sh` and SHA256SUMS into a fresh private /tmp/gc-vps-canary.* directory. Run only in a unique bounded delegated user scope:

```sh
GC_CANARY_EXPECTED_HOST="<verified staging host>" systemd-run --user --scope \
  --unit="gc-containers-canary-<unique>" -p Delegate=yes \
  -p CPUQuota=200% -p MemoryMax=512M -p TasksMax=128 \
  /usr/bin/bash ./canary.sh --execute
```

Compare the existing workload census and verify inactive scope via the authenticated user-manager session. Preserve uncertain evidence; no forced cleanup, arbitrary images, privilege fallback, host mounts, exposed ports or service cutover. Process status checks do not reserve subordinate identities against other engines. The test is limited to a dedicated synthetic workload and opt-in scope guard, not native private network connectivity, writable persistent attachment, application-health integration, durable daemon supervision, atomic deployment or Stable acceptance.


## December 2, 2026 — private HTTP target-host qualification

The protected preview at `fcef9ee5bfbf1c81829bde86ea0312d15fd2ab92` passed the fixed first-party OCI HTTP fixture on the authorized VPS Mesh in a fresh dedicated bounded user scope. The native staging guard checked scope membership and resource bounds before create/start and afterward. The fixed static single-caller-mapped guest exposed two listeners only within its private network namespace; the reviewed peer helper used pinned user/network namespace descriptors, confirmed process generation and confinement, created only private peer interfaces and a default-deny input rule permitting the one intended source/port. The unauthorized listening port timed out. The exact existing Go health sampler observed a 503, a wrong-body 200 and a correct-body 200, correctly classifying the first two as negative and the last as ready. The guest exited, exact runtime entry was normally deleted, pending journal was empty, the transient scope was inactive and the pre/post existing Docker census matched.

Reproduce with the same scope and transfer controls as the delegated stack canary, using `scripts/vps-http-canary.sh` as canary.sh, `scripts/oci-network-peer.py`, the exact Go engine binary, a static guest built from `scripts/fixtures/oci-network-guest.c` with `-DGC_HTTP_FIXTURE`, and `CGO_ENABLED=0 go test -c -o http-probe-test ./internal/health`. Independently verify all five hashes before execution. Only the reviewed synthetic fixed endpoints and private namespaces are permitted. No host interface, host firewall, external route, general application endpoint admission, workload networking controller, writable volume or release authorization. This is additional target-host evidence, not Stable acceptance.

The opt-in staging guard additionally double-reads the delegated controller/outer budget evidence and checks the guest process start generation and anchored cgroup directory identity within each observation. Changed observations fail closed. This is still observational and not atomic against external privileged or same-UID changes.


## December 2, 2026 — native active HTTP health admission (partial M3–M4)

The native stack preview now admits an explicit digest-bound isolated HTTP profile, and performs one selected receipt-bound response verification through pinned namespace descriptors and a fixed root-owned digest-pinned namespace helper. The pure-Go child drops all capabilities and applies no-new-privileges before a bounded loopback-only HTTP GET. The existing no-socket profile remains default; only explicitly declared HTTP health profiles admit the limited server syscall subset, not outbound connect or arbitrary networking. Actual three-guest tests on the development laptop and VPS Mesh verified wrong receipt/helper/plan refusal, wrong body rejection and expected response acceptance, then normal cleanup. Source-level health profile changes require separate Identity, GoreeShield and Wardveil reviews, which are not actual service grants. See LOCAL-STACK-PREVIEW.md for exact constraints and commands. The application-health blocker is advanced to partial native integration; health-based dependency readiness, persistent supervision, authenticated application identities, broader network policy, writable storage, authenticated MIPS and Stable acceptance remain open.

## December 2, 2026 — native guest resource saturation and OOM recovery (partial M3–M4)

The optional first-party `--oom-restart` fixture reuses the existing three-guest restricted staging stack, exact admission/receipt, process generation and runtime metadata. It selects the single reverse-wave guest, validates that the process is the sole member of its exact private cgroup beneath the dedicated launcher scope, verifies 0.5 CPU/64 MiB/32 PIDs and zero outer swap, then uses the pinned runtime to deliver a fixture-only SIGUSR1. The fixture runs a bounded 1.5-second CPU loop and touches a single 96 MiB allocation. A successful test requires the exact guest cgroup identity to remain unchanged and both CPU throttling and memory max/OOM-kill counters to increase; normal exit is not accepted. Existing bounded foreground supervision must observe two stopped samples, reject incorrect receipt/mapping/config/blob inputs, prepare the original admitted bundles, replace the generation, validate confinement, reject stale receipts and normally clean up all guests and leases.

Actual VPS Mesh test on Debian Linux 6.12.100 amd64, systemd 257, nonroot pinned runc 1.5.3: CPU throttling, guest OOM kill, two-sample supervisor restart, fresh three-guest generation, cleanup and unchanged 44-running-Docker-ID census passed. Initial attempt failed before signaling because the engine-private XDG_RUNTIME_DIR could not access the user manager; all three original guests were normally removed by their exact receipt, scope inactive, Docker census unchanged. Corrected fixture explicitly queries the actual owner user manager for the temporary scope's OOMPolicy=continue. The host outer resource pressure checks are separately recorded in issue #4. No package/configuration/production policy changes or persistent resource pressure.

Build only the reviewed synthetic binary with `gcc -static -O2 -Wall -Wextra -Werror -DGC_GUEST_ID=1000 -DGC_GUEST_TICKS=900 -DGC_OOM_PROBE scripts/fixtures/oci-smoke-guest.c -o probe`. Use the existing reviewed transfer/independent hash controls and canary script. The fresh dedicated user scope additionally requires `-p MemorySwapMax=0 -p OOMPolicy=continue`; pass `--execute --oom-restart` to canary.sh. Never use the pressure fixture on production, an arbitrary PID, or an unverified cgroup. This evidence does not qualify generic guest PID saturation (the restricted profile denies process creation), application-specific OOM recovery, per-instance restart versus stack replacement, durable daemon supervision, network/storage, MIPS or Stable acceptance. Preserve uncertain evidence; use exact receipt-bound normal cleanup only.


## December 2, 2026 — interrupted storage recovery (partial M3–M4)

`gcontainers volume recover-staged PRIVATE_PARENT STAGE SHA256 NEW_PRIVATE_STORE NEW_ID --experimental` copies a complete interrupted stage into a separate caller-owned store using the existing bounded digest, anchored directory and mount checks, ordered shared/exclusive locks, readback and atomic no-replace publication. The digest must be retained independently from the original source or a prior trusted record. The original stage remains unmodified and inaccessible to ordinary volume operations. Wrong pins, unsafe inventory, active reservations, aliases, nested paths and existing destination IDs fail closed; never infer a pin from an unknown stage to authorize recovery. The actual child-process-death test exercises recovery after a staged copy was interrupted before publication, verifies the recovered bytes against the original source pin, rejects an existing target and preserves the source evidence. Recovery is a new independent copy, not evidence of a mounted guest, application consistency, deletion authority, or permission to resume a failed deployment. Native mounted persistence and service-specific recovery remain release gates.

The separate authorized VPS Mesh CLI exercise used a host-side quiesced SQLite database (100 synthetic rows) and a simulated interrupted publication. Wrong pin and duplicate target refused, independent fingerprint and SQLite integrity check passed, original bytes and interrupted stage were preserved, and all 44 existing running Docker IDs matched before/after. This is not evidence of actual target-host process death or mounted database operation.

## December 2 — release-critical workstream reconciliation

Integrated preview 00e1c51 contains the qualified bounded continuous supervisor, persistent per-parent budgets and cooldown, isolated three-generation recovery, whole-store storage backup and guarded capacity checks. These remain development evidence, not a Stable release. This candidate advances independent checkpoint review, policy-scoped discovery compilation, partial-launch contradiction assessment and whole-store interrupted-stage recovery.

| Workstream | Remaining acceptance, not optional |
| --- | --- |
| Runtime | Qualified immutable execution inputs, supported runtime provenance, confinement and interrupted-launch recovery, no unsafe repair |
| Storage | Engine-managed writable mounts, delegated ownership, live quiescence and restore on real workloads; larger data bounds and hard quota |
| Networking | Actual private inter-service transport and DNS, explicit ingress/egress enforcement and isolation tests; discovery plan alone is not transport |
| Supervision | Exclusive managed supervisor, durable recovery across process interruption, actual signal and reboot tests; no automatic cross-boot adoption |
| Deployment | Persistent health ordering, real config and secret injection, exact-generation transactional rollout and rollback |
| Images and release | Representative OCI workload coverage, registry authentication, verified provenance/signing and distribution, source rights #13 and protected main #11 |
| MIPS | Actual authenticated Identity grant, GoreeShield privacy and Wardveil security enforcement, Mesh integration and UI accessibility |
| Cutover | Per-workload compatibility, restore, performance, rollback, operator approval; retain incumbent deployments until accepted |

Do not close milestone issues or promote the source-admission draft merely because preview CI passed. Partial launch contradictions classify the already validated journal prefix against observed inventory, not live binding proof or cleanup permission. Source rights are not established by git authorship. No public tag, production installation, cross-boot recovery, mount or network authorization follows from this candidate.

## Required platform and client acceptance (founder directive, December 2, 2026)

[Platform and management requirements](PLATFORM-REQUIREMENTS.md) are additional hard release gates: actual Linux host deployment, native Linux desktop management, web and Android management, and functional role-scoped application/service install, uninstall and other management workflows. Windows and macOS are excluded from current and future planned native platform acceptance under the revised founder directive. Do not promote runner scaffolds or CI compilation into operational acceptance. Current local dashboard is read-only; authenticated remote API and all client lifecycle mutation gates remain open.

### Native writable-volume milestone (finite preview)

Reservation-bound native rw attachment and fresh ro reattachment passed actual VPS Mesh for a fixed, independently reviewed single-caller-mapped synthetic OCI fixture; data digest, exact source mount identity/flags, readonly rootfs, confinement, normal runtime cleanup, fsynced data tree and reservation release verified. Ordinary and delegated mount admission remains unchanged. A durable use intent prevents legacy cancellation or copy of active/uncertain storage; incomplete-use recovery is not implemented. General UID/GID 1000 delegated persistent attachment, long-running applications, quotas, live consistency, mount recovery after reboot and application lifecycle integration remain mandatory open gates. The separately reviewed one-guest/peer private OCI HTTP fixture passed again on the laptop, not native multi-container networking or DNS.

Completed finite mounted-use recovery now has a same-boot explicit evidence-bound release path, tested on VPS Mesh after a real writable guest and intentionally incorrect expected final digest. Wrong pins and replay rejected; actual final bytes preserved and ro reattachment verified. Both original markers and new cleanup record are required. No runtime mutation in recovery, no automatic crash/boot or partial-release recovery; delegated writable volumes and native multi-container networking remain open.

Finite native multi-container TCP exchange passed on the authorized laptop using two independently confined single-caller OCI guests and a private fixed-message loopback relay. General per-policy TCP forwarding, delegated nonroot network transport, private service DNS, ingress/egress and production workload acceptance remain open. No ordinary Stack/catalog policy expansion.

Policy-pinned two-guest finite opaque TCP forwarding and in-guest explicit UDP DNS on port 1053 qualified on Linux laptop, with binary request/response, half-close, denied names/port and normal cleanup. Logical multi-instance route compilation tested. General live multi-edge networking, resolver integration, delegated transport and production acceptance remain open; default Stack/catalog isolation unchanged.

Bound-stop journal v2 preserves the original running process binding before signaling, with an additional generation recheck after intent durability. Read-only pinned review verifies stopped metadata and original process absence without clearing the marker. Synthetic seven-case recovery test and actual legacy incident refusal passed; complete durable reconciliation, cgroup-wide absence and live interrupted bound-stop qualification remain required.

### Evidence-bound stop-review receipt (reconciliation foundation)

The experimental owner-local `gcontainers recovery-record-bound-stop runc ID JOURNAL_SHA --experimental` requires the independently retained digest of an original v4 bound-stop journal and the existing same-boot metadata, process-generation and cgroup identity/absence checks. It publishes a canonical private historical receipt under the existing runtime `locks/stop-review-<receipt digest hex>.json` path using an exclusive staged write, sync, no-replace rename, directory sync and exact digest readback. The receipt binds the journal digest, state and marker device/inode, marker change time and complete stopped-evidence classification. A repeated runtime/cgroup and marker check follows publication under the cooperative per-ID lock. The command returns unresolved-mutation status even when receipt publication succeeds. A receipt is not current-state proof, authorization, or journal clearance. Legacy v1/v2/v3, incomplete cgroup evidence, stale pins, canceled context, collisions and tampered staging refuse. An interruption may leave a private stage or historical final receipt; preserve it and inspect current evidence, never replay or delete it to bypass refusal. No overwrite, runtime mutation, signal, automatic repair or production authorization. Same-UID hostile mutation and power-loss durability remain outside this guarantee. The original pending marker is deliberately retained. General runtime reconciliation remains open.

Local evidence: three race-enabled runs of the targeted receipt and recovery regressions passed; `go vet ./internal/engine ./cmd/gcontainers` passed. The disposable native interrupted-stop fixture now records and independently reads back a receipt, refuses duplicate and wrong-pin submissions, and verifies the original journal bytes remain intact. Hosted execution must pass before that live evidence is claimed.

### Scoped completed-stop reconciliation (disposable canary only)

The engine's `ReconcileCanaryStop` function is deliberately restricted to the fixed isolated recovery-canary workspace, matching stop fixture ID, original v4 binding and current bounded staging scope. There is no public repair CLI or production use. Both independently retained journal and receipt digests are required; the receipt must exactly match the newly observed marker device/inode/change time, original state identity and stopped-evidence classification. The original journal is copied to a private content-verified archive with staged exclusive publication, file/directory sync and no replacement. Existing exact archives may be reverified; conflicting archives refuse. A second full runtime/cgroup observation occurs under the same cooperative per-ID lock before clearing only that pending stop marker. The original receipt and archive remain. Ordinary runtime deletion, if separately authorized, continues through the existing bound lifecycle method. No signal replay, start, adoption, unrelated journal clearance, generic stack repair or deployment authorization. An interrupted clearance requires inspection, not automatic replay; power-loss and hostile same-UID guarantees remain unproven.

Local targeted recovery, receipt and reconciliation tests passed three race-enabled runs; vet passed. The new disposable hosted fixture explicitly checks incorrect digests, archive readback, pending-stop absence, replay refusal, unchanged unrelated pending create and separate ordinary bound deletion. This live gate is pending until its exact hosted results are verified.

### Android hosted dependency-rate-limit resilience

Unified 2e35344 all nine hosted checks passed; previous 9dd04de Android failed on Maven Central HTTP 429 downloading javawriter 2.5.0 and ASM 9.1, then succeeded unchanged on failed-job rerun. Preserve the pinned Flutter SDK and locked Pub dependencies. The Android workflow now invokes `python -I -B scripts/ci-android-build.py` on Linux x64 CI only, running the unchanged `flutter build apk --debug --no-pub` command. Only the observed Gradle Maven Central POM HTTP 429 download classification triggers two additional attempts after 30 and 90 seconds. Unrecognized failures, other servers, other HTTP errors, signal termination and exhausted retries fail the job. No mirrors, version changes, cache trust expansion or ignored failure. Seven local policy tests and classification of the captured actual failure log passed. Hosted qualification of this workflow change remains pending; a successful normal build does not prove actual rate-limit retries occurred on CI.

# Persistent local Stack preview — Beta candidate work

The explicit local preview persists an isolated restricted Stack across separate CLI invocations. It reuses the verified CAS, delegated static guest profile, pinned admission, bounded concurrent dependency waves, live kernel evidence and journaled engine. It is not production, Beta acceptance, general apply, authenticated MIPS ownership, networking, persistent volume attachment or restart-after-reboot.

## Commands

```sh
gcontainers stack start-local SPEC ADMISSION ADMISSION_SHA EXISTING_STORE PRIVATE_PARENT PRIVATE_LEASE_STORE --experimental
gcontainers stack status-local SESSION RECEIPT_SHA
gcontainers stack stop-local SESSION RECEIPT_SHA --experimental
gcontainers stack resume-stop SESSION RECEIPT_SHA --experimental
```

Use a dedicated existing owner-private mode-0700 parent for these sessions only. Retain the returned session directory and exact local receipt SHA-256 independently. Never substitute a pin computed from an unreviewed changed receipt. All restrictions of the finite exercise still apply. Start leaves running guests and durable private receipt/log. One active reservation per cooperating parent, with exclusive lock during controller operations; duplicate starts refuse. Use the same separate existing private mode-0700 lease store for every cooperating persistent session. The store serializes reservation changes and refuses any overlapping UID or GID across up to 64 durable records. Non-overlapping sessions can coexist. The operator must still prevent collisions with other stores, finite exercises and unrelated rootless tooling; this is not system-wide identity ownership. Do not use ordinary finite exercises or low-level commands against this session concurrently.

After live delegated checks, the start command records each random runtime ID, bundle path, metadata directory device/inode and boot digest, original PID and boot/PID/start-time process generation digest (private receipt only). Status checks those bindings, repeated inventory, exact pinned receipt and the full recorded startup sequence, including instance IDs, wave order and durable intent/observation pairs. The private startup log is rechecked after inventory and before each stop wave; a changed or incomplete sequence requires review. A naturally stopped process may be observed as stopped only when metadata and bundle binding match; no running identity claim for a stopped process. The report is not application health or MIPS authorization.

Stop requires all expected metadata and no pending operations before recording durable stop intent. Each signal/deletion checks the bound metadata and process generation under the engine's per-ID cooperative lock. Naturally stopped guests need no signal. Reverse waves stop/delete, verify empty inventory, write cleanup marker, then release the parent reservation. A new generation can start after verified cleanup; old receipt/slot cannot stop it. No force delete or unattended recovery/retry. Explicit resume-stop requires the exact prior durable stop intent and receipt pin, the same boot, unchanged bindings and no unresolved engine journal. A missing instance is acceptable only in an already reached reverse wave after independently verifying original process-generation absence. After successful cleanup, independently corroborate all original processes absent before releasing shared mapping and session reservations.

Failures retain the active reservation and session artifacts, including partial startup with no final receipt and interrupted stop. Keep the directory and consult recovery evidence. Do not remove the lease or replay a stop merely because a process is missing. Explicit resume-stop covers only interrupted shutdown with no unresolved engine marker and a complete final receipt. Startup interruption, reboot, unknown metadata, pending markers and partially committed release remain operator review cases. Same-UID filesystem tampering, process/metadata races outside cooperating tooling, power loss, and foreign rootless managers are not fully controlled. A start may leave running guests if the operator or command fails. The existing first-party acceptance guest self-expires; no supervisor restarts it. There is no application readiness probe or automatic boot service.

## Acceptance evidence

November 26, 2026, authorized Linux laptop with Go 1.27.4 and reviewed runc 1.5.3. Actual three delegated guests across two waves persisted after CLI exit; separate status observed all three; duplicate start, wrong receipt and obsolete stop refused; separate stop verified cleanup; second generation with fresh IDs/receipt reused the slot and completed cleanup. Shared-store cross-parent collision rejected before mutation; separate UID/GID collision unit tests and disjoint reservations passed. Three guests self-expired and were cleaned up without a signal. All three remained running and bound across six ten-second observation intervals (60-second synthetic soak). An isolated first-party interruption simulation persisted the exact stop intent, completed the first reverse wave separately and then resumed the remaining waves; ordinary stop refused the prior intent and resume without intent refused. The complete cleanup proved original process generation absence. Unit tests: persistent lock, cancellation, stale lock replacement, exact receipt/path/duplicate wave validation and process generation mismatch. Original finite exercise and repeated race tests, vet and build passed.

```sh
bash scripts/stack-exercise-smoke.sh --execute --persistent
bash scripts/stack-exercise-smoke.sh --execute --natural-exit
bash scripts/stack-exercise-smoke.sh --execute --persistent-soak
bash scripts/stack-exercise-smoke.sh --execute --interrupted-stop
```

## Beta acceptance checklist

- [x] Restricted pinned image and delegated guest execution.
- [x] Separate CLI start/status/stop and new generation in dedicated local slot.
- [x] Durable operation evidence, stale receipt refusal, no automatic destructive repair.
- [x] Synthetic 60-second three-guest soak, natural exit and explicit interrupted-stop recovery.
- [ ] Sustained representative application workload and crash-during-start or unresolved journal acceptance.
- [x] Shared durable identity reservations across cooperating persistent sessions using the same explicit lease store.
- [ ] Coordination with finite exercises, foreign runtimes and other stores.
- [ ] Actual isolated networking and durable attached storage with recovery tests.
- [ ] Workload readiness, controlled restart and recovery policy.
- [ ] Source rights, verified MIPS authorization, install/rollback and release acceptance for the intended Beta scope.

Stable also requires isolated VPS Mesh canary, production rollback and full acceptance. Beta is not accepted until outstanding gates are validated. Do not create a Beta release tag solely from this checklist or CI.

### Explicit prelaunch failure recovery

New persistent sessions write a private versioned prelaunch record before image preparation and a durable launch-intent marker before the first runtime mutation. Retain the prelaunchSHA256 from the start report independently. For a failed preparation with the record available:

```sh
gcontainers stack review-prelaunch SESSION PRELAUNCH_SHA
gcontainers stack cancel-prelaunch SESSION PRELAUNCH_SHA --experimental
```

Review requires the pinned record, matching session/runtime/mapping-store directory identities, an exact pre-mutation event log prefix, absent launch/stop/cleanup records, and two empty inventory observations under cooperating session and mapping-store locks. Cancellation writes terminal evidence before releasing matching unused reservations. It neither starts nor stops guests, clears journals, removes bundle contents or deletes failed-session records. A missing or malformed reference, earlier unsupported session, launch intent, pending operation, changed directory, or interrupted release requires operator review. This is a narrow prelaunch recovery path, not proof against external same-UID modifications, post-launch crash recovery or a power-loss guarantee. No manual marker removal.

November 26, 2026: actual pinned config mismatch, retained reservation, incorrect cancellation pin refused, read-only review, explicit cancellation, corrected fresh deployment of three nonroot guests, launched-session cancellation refused and verified cleanup passed in the isolated first-party fixture.

```sh
bash scripts/stack-exercise-smoke.sh --execute --prelaunch-failure
```

### Interrupted-stop review before mutation

Run `gcontainers stack review-stop SESSION RECEIPT_SHA` to evaluate the same pinned receipt, shared reservation, prior stop intent, bound process generations, reverse-wave absence and stable inventory checks used by explicit resume-stop. Success reports stopResumeChecksPassed=true and recoveryReviewRequired=true; it is neither cleanup nor authorization. No signal, deletion, journal clearing or lease release. Cooperating locks may be acquired. Explicit resume repeats all checks; observations are not a guarantee of future state. The actual interrupted-stop fixture verified no-intent and stale-pin refusal, two still-running bound guests, one verified absent original generation and intact reservation, then separate explicit resume and clean shutdown.

### Stateful database backup acceptance (host-side, not attachment)

The private quiesced volume backup/restore CLI was exercised with an actual SQLite 3.45.1 database via the installed Python standard library on the authorized laptop. A synthetic 100-row database and ten committed transactions, foreign keys, an explicitly rolled-back transaction, WAL checkpoint and close preceded backup. Pinned verification, fresh restore, byte equality, SQLite integrity/foreign-key checks, exact row totals, and independent writable restored-database reopen passed. The original source and retained backup remained unchanged. No guest mount or live database snapshot is claimed: the fixture deliberately quiesces the application and checks semantic state independently, while the generic backup report retains applicationConsistent=false and mountVerified=false.

```sh
bash scripts/sqlite-volume-smoke.sh
```

This advances stateful data recovery acceptance, but does not qualify an application running in a container with durable attached storage, live WAL backups, production database operations, or a general application-aware backup guarantee.

### Explicit startup finalization after complete receipt

```sh
gcontainers stack review-start SESSION RECEIPT_SHA
gcontainers stack finalize-start SESSION RECEIPT_SHA --experimental
```

This narrow path requires the independently retained complete receipt pin and exact startup event prefix through all-running-observed, matching launch intent and prelaunch directory identities, active session and shared mapping reservations, and all original running process bindings without pending operations. Review does not modify the evidence. Explicit finalization appends and synchronizes only the missing final startup event, verifies its exact contents, then rechecks bindings. It does not start or restart guests, release leases, clear journals, or authorize deployment. Complete logs refuse replay. If evidence changes or append/readback fails, preserve the session; the final event may already exist. Recheck status instead of truncating or replaying. This is not general interrupted-start recovery: missing independently retained receipt pins, earlier partial launch, stopped guests, reboot, unresolved journals, power loss, and foreign or same-UID races remain outside the accepted scope. The isolated fixture simulates the missing final event, not an actual process crash.

Private session receipt, startup log and stop intent now compare inode, mode, size, mtime and Linux ctime between observations. Stop checks these records and the reservations before each stop and delete wave and before writing terminal evidence; same-content rewrites with restored mtime require review. This does not provide atomic protection against an adversarial same-UID process or general crash recovery.

### Receipt-bound foreground liveness watch

`gcontainers stack watch-local SESSION RECEIPT_SHA SAMPLES INTERVAL_SECONDS` emits bounded aggregate NDJSON (1–30 samples, 1–10 seconds; six-minute CLI deadline). Every sample repeats exact receipt, process-generation, private evidence and inventory validation. An observation that returns after its 15-second deadline is rejected even if it reports success; invalid counts, pending recovery and non-read-only reports also fail closed. A stopped, uncertain, missing or unbound guest stops the watch with a nonzero result and review-required sample, without exposing guest IDs or restarting anything. Liveness is not application-level health or restart authorization. A canceled caller or failed sample delivery exits unsuccessfully, including on the final sample; a partial stream is not a completed watch.

### Terminal cleanup reservation recovery

`stack review-cleanup SESSION RECEIPT_SHA` and `stack release-cleanup SESSION RECEIPT_SHA --experimental` require both original reservations still present, independently pinned receipt, exact stop and terminal cleanup markers, complete startup evidence, empty repeated runtime inventory and verified absence of every original process generation. Review preserves reservations. Explicit release removes only the verified reservations, never invokes stop/delete or clears a pending marker. A crash after one reservation is released remains manual review; replay, live guests, wrong pins and ambiguous evidence refuse. The isolated fixture simulates this window, not an actual crash or reboot.

### Abrupt synthetic guest interruption

Run the explicitly nonproduction fixture `bash scripts/stack-exercise-smoke.sh --execute --abrupt-guest` only on the qualified laptop with the pinned runtime. It deliberately terminates one receipt-bound synthetic guest through its isolated runtime root, independently checks the remaining two live guests and one stopped guest, rejects a liveness watch without restarting, retains reservations until explicit receipt-bound cleanup, then verifies reservation release. No host PID targeting, production workload, forced deletion, runtime journal removal, automatic restart, daemon crash or power-loss claim.

### Offline explicit service network policy

`gcontainers stack network-review STACK POLICY SHA256` validates an owner-private JSON policy pinned to exact bytes and the canonical stack fingerprint. Required fields: apiVersion goreecloud.containers/v1alpha1, kind ServiceNetworkPolicy, stackSHA256, rules array (including an empty array for no proposed flows). Each rule specifies from, to, protocol tcp, and destination port 1024–65535. Only distinct known services, up to 64 rules and 4096 replica-port pairs; no host addresses, ports, Internet access, wildcard, implicit dependency permissions or protocol extensions. Output is a deterministic sorted proposal with default-deny intent, networkEnforced=false, externalAccessAuthorized=false, mipsAuthorizationVerified=false and deploymentAuthorized=false. The existing isolated runtime profile is unchanged. No helper invocation, namespace mutation, listener, firewall configuration or connection. Actual rootless policy enforcement, authenticated Identity and MIPS acceptance remain release gates.

### Rootless private connectivity kernel qualification

Run `/usr/bin/python3 -I scripts/private-network-smoke.py --execute` only on a qualified nonroot development host. The first-party fixture enters a fresh user and network namespace, checks the exact caller mapping and absence of host interfaces, creates a second private network namespace and a veth pair, and installs an input default-drop nftables chain only in the peer namespace. A synthetic listener accepts an exact TCP allowlisted destination; a second listening port refuses connection by timeout. Fixed documentation-range addresses are never assigned to host interfaces, no gateway/default route, Internet, host port, production listener, helper or external service is used. Parent namespace identity is checked before and after, child lifetime bounded. This is kernel-level proof for one directed connection, not OCI per-instance network integration, comprehensive bidirectional policy or MIPS enforcement. Runtime isolation policy remains unchanged. Failure must not trigger privileged fallback.

### Receipt-bound live network interface observation

`gcontainers stack review-network-local SESSION RECEIPT_SHA` reuses the existing active-session, mapping lease, receipt, journal and inventory checks. For each live receipt-bound process it compares two bounded /proc/PID/net/dev interface sets and rechecks its process generation; interface names and counters remain internal. Reports aggregate interface and loopback-only instance counts only; stopped/missing/unstable bindings refuse completion. Any non-loopback instance requires review. No namespace handle, addresses, routing, firewall or interface mutations; no claim of kernel namespace identity, traffic isolation, full network enforcement, MIPS or deployment authorization. Existing restricted runtime policy unchanged.

`gcontainers stack network-plan STACK POLICY SHA256` compiles the separately pinned policy into a deterministic logical instance allowlist (including otherwise isolated instances). The report binds the canonical stack, existing instance-plan hash, exact policy bytes and hash of the resulting plan with its own hash field empty. No implicit reverse, dependency, or wildcard permission; bounded to 4096 pairs. Logical IDs are not live runtime bindings, process identities, network addresses or authority. No firewall or namespace changes, and networkEnforced/runtimeBindingsVerified/deploymentAuthorized remain false.

`gcontainers stack review-network-policy-local STACK POLICY POLICY_SHA SESSION RECEIPT_SHA` recomputes the independently pinned policy and instance plan, matches the exact logical instance IDs and plan digest in the pinned live receipt, then performs the existing lease/journal/generation/inventory checks and loopback-only network observation. Reports the matched network-plan digest and proposed connection count only after all checks. A mismatch or unexpected existing interface refuses the review. No network mutation, namespace handles, firewall application or deployment authority. Logical receipt compatibility does not establish live policy enforcement or authenticated ownership.

`gcontainers stack review-confinement-local STACK SESSION RECEIPT_SHA` recomputes the exact instance plan, rechecks active receipt and reservations, verifies two live process status and cgroup observations per bound guest, matches unique observed subordinate UID/GID sets to the reserved sets, and compares CPU/memory limits to the plan and PID limit 32. Reports aggregate counts only. This is configuration readback, not per-instance mapping pair authentication, immutable workload provenance, saturation/escape resistance, application readiness, health or deployment authorization. Stopped or changed bindings, unexpected identities or mismatched limits refuse completion. No runtime mutation.

### Actual OCI private TCP qualification (fixture only)

Run `bash scripts/oci-network-smoke.sh --execute` on the qualified nonroot Linux amd64 development laptop. The engine creates and starts a fixed first-party synthetic single-caller-mapped OCI guest with two TCP listeners. The host fixture verifies the exact runtime bundle/state, original process generation, zero capabilities, seccomp and no-new-privileges; it opens exact private user/network namespace descriptors, rejects host namespace equality, and passes those descriptors to a bounded fixture helper. In that guest's private network namespace only, the helper creates a veth to an independent private peer namespace, checks both listeners, installs an input default-drop nftables chain allowing only the fixed peer source/interface/destination port, and verifies a blocked listening port and a successful exact TCP echo. No host interface, default route, external destination, host port, production listener, persistent helper, or runtime policy relaxation. Guest has a bounded self-expiry; explicit normal engine delete only after stopped state. This is one actual OCI guest plus a synthetic peer, not two independently mapped OCI guests, general policy enforcement, authenticated MIPS admission or production support. Failure preserves fixture evidence; no privileged fallback.

### Passive receipt-bound TCP listener observation

Use `gcontainers stack review-listener-local SESSION RECEIPT_SHA INSTANCE_ID PORT` to check a selected live receipt instance for an exact IPv4 loopback listener on an unprivileged TCP port (1024–65535). The observer reuses the existing session, mapping, journal and process-generation checks, verifies loopback-only interfaces, and compares two bounded kernel observations of the same listener inode. An absent listener requires review; foreign instances, stale bindings, wildcard/ambiguous listeners, and unreadable or inconsistent observations fail closed. It does not connect to the socket, identify its owning process, establish namespace identity, verify application response, certify health, enforce network policy, or authorize deployment. The current stack exercise syscall subset remains unchanged and rejects listener-enabled workload configurations. A real delegated OCI fixture (`bash scripts/delegated-guest-smoke.sh --execute --listener`) separately qualifies the positive engine-level observer; the ordinary stack exercise qualifies absent-listener handling. No external network traffic or host listener is created.

### Active synthetic HTTP response qualification

`bash scripts/oci-network-smoke.sh --execute --http` extends the existing engine-launched isolated OCI peer fixture. The peer first confirms the denied listening port remains unreachable, then sends a fixed GET /ready over the single allowed connection policy. It rejects a 503 response and a 200 response with incorrect payload, and accepts only a 200 with the exact expected body digest. Bounded reads, no redirects, DNS, proxies, host listener or external traffic. Exact namespace descriptors and process-generation checks remain unchanged. This is actual application-response evidence in a fixed synthetic fixture, not a general configurable engine health probe, supervisor, restart authorization or full stack network policy.

The reusable Go health probe verifies a configurable bounded request path, body SHA256 and timeout over an already-authorized dedicated stream. It closes the stream, caps response at 4096 bytes, requires exact HTTP/1.1 length/close framing, rejects redirect status, ambiguous headers and incomplete responses, and never logs bodies. The OCI peer fixture exercises the same implementation; it supplies the fixed private connection. This does not authorize any destination or provide a general network controller or automatic restart.

Bounded foreground health windows now sample dedicated authorized streams with explicit consecutive success/failure thresholds, 1–10 samples, 100ms–2s intervals and a 30s aggregate budget. Ready/unready are response observations only; exhausted or canceled windows remain unknown. No automatic restarts, background workers, endpoint admission or deployment authority. The real isolated OCI HTTP fixture exercises the same sampler against its 503, wrong-body 200 and expected 200 sequence.

Receipt network observation now requires stable kernel nsfs network namespace identity distinct from the caller and every other reviewed guest. Kernel inode identities are boot-local, never serialized, not handles and not evidence of firewall enforcement. Permission denial or identity changes fail closed; no privileged fallback.

Health windows distinguish a syntactically verified negative HTTP response from unavailable evidence. Provider denial, missing stream, transport failure, deadline or malformed framing terminate the foreground window as unknown, reset consecutive thresholds, and increment unavailableSamples without incrementing failedResponses. Prior completed response counts are retained; provider details are not exposed. This prevents an access or observation failure from being classified as a confirmed application failure. No restart authority is granted.

Passive listener review additionally requires stable kernel network namespace identity distinct from the observer, checked around each TCP-table sample and after final runtime binding validation. A caller-shared or unreadable namespace fails closed even if its interface inventory looks loopback-only. No namespace handles or identifiers are exposed and no connection is initiated.

### Failed replacement and explicit rollback qualification

`bash scripts/stack-exercise-smoke.sh --execute --replacement-rollback` runs an actual three-guest synthetic old generation, verifies and stops it, constructs a separately pinned changed CPU plan, simulates a corrupted new configuration delivery, and verifies no launch intent or inventory before explicit prelaunch cancellation. It then restarts the untouched old pinned plan as a fresh session, verifies all three guest resource limits and confinement, refuses replay of the old stop receipt, and cleans up normally. This qualifies a bounded explicit rollback workflow for a failed prelaunch replacement; it is not an automatic transactional executor, zero-downtime upgrade, post-launch failure recovery, or production authorization.

`bash scripts/stack-exercise-smoke.sh --execute --running-replacement-rollback` additionally launches the independently pinned changed CPU plan, verifies actual confinement, induces abrupt failure of one exact receipt-bound synthetic replacement guest, observes two live and one stopped, requires explicit review, cleans up the replacement, then restarts the original pinned plan as a new generation and verifies its original limits. Stale receipt replay is refused. This is explicit fixture-only post-launch rollback, not an automated transactional executor, readiness certification or zero-downtime update.

### Explicit native restart after observed guest failure

`gcontainers stack restart-failed-local SPEC ADMISSION ADMISSION_SHA EXISTING_STORE SESSION RECEIPT_SHA PRIVATE_LEASE_STORE --experimental` performs one explicitly requested whole-stack restart. It matches the exact prior plan, admission and mapping store inside the existing session lease, requires at least one verified stopped guest and all original bindings, and rereads admission and pinned config bytes plus existing store availability before any stop intent. It then uses the ordinary durable receipt-bound stop and start lifecycle. Old cleanup and any new session/prelaunch/receipt evidence are reported separately. It refuses healthy-running, wrong-pin, changed-config, mismatched-lease and stale-session inputs. No automatic retries or restart policy. The stop/start gap is not atomic: if another caller wins the vacant slot, the new start refuses; if content preparation fails after cleanup, preserve the new recovery evidence. This is not application-health detection, zero-downtime restart, generic deployment or production authorization. `bash scripts/stack-exercise-smoke.sh --execute --native-restart` qualifies this on three actual synthetic guests.

Native restart now prepares every original pinned bundle in a fresh private scratch directory under the existing session lease before the first stop intent, validates the instance limits and distinct subordinate mappings, and rechecks inventory, receipt, log and mappings afterward. Only successful scratch preparation is removed; failed preparation evidence is retained. Missing blobs and invalid image/entrypoint/config/layout must refuse restart without stopping surviving guests. Preparation is repeated by normal start, so later source changes, capacity loss and the stop/start lease gap still prevent an atomic guarantee.

### Bounded native liveness supervisor

`gcontainers stack supervise-local SPEC ADMISSION ADMISSION_SHA EXISTING_STORE SESSION RECEIPT_SHA PRIVATE_LEASE_STORE SAMPLES THRESHOLD INTERVAL_SECONDS --experimental` explicitly enables one foreground window (2–5 samples, threshold 2–5, interval 1–5s, CLI 90s total). Only complete receipt-bound observations of stopped original guests count; uncertain observations stop the window with no restart. One native restart attempt is permitted, with the original receipt rechecked inside its mutation lease. No retries, daemon, persistent schedule, application-health claim or production deployment authorization.


### Native receipt-bound HTTP response probe

An explicit optional service `httpHealth` object (port 1024–65535, bounded absolute path, expected SHA-256 body digest, timeoutMS 100–5000) participates in the canonical spec and instance-plan digests. The default exercise syscall policy still prohibits sockets. Only an explicitly pinned health profile permits the additional server subset socket, bind, listen and accept4 in the existing isolated network namespace; connect, sendto, socketpair, process creation, setns and mount remain refused. Changes require offline Identity, GoreeShield and Wardveil review; these flags do not supply real authenticated approvals.

```sh
gcontainers stack probe-health-local STACK SESSION RECEIPT_SHA INSTANCE_ID NSENTER_SHA --experimental
```

The native operation recomputes the original plan, matches the target instance and receipt under the existing session and mapping lease, then checks the exact running binding, loopback-only network interface inventory and unique loopback listener. It opens user/network namespace descriptors, rejects caller-shared namespaces, verifies the root-owned fixed /usr/bin/nsenter against the independently reviewed SHA-256 and invokes only the pinned current executable through descriptors. The first-party pure-Go child confirms the joined namespaces and caller mapping, closes inherited namespace/executable descriptors, applies no-new-privileges and drops all five capability sets using all-thread syscalls before dialing only 127.0.0.1 on the admitted port. The existing bounded HTTP verifier accepts only exact status/body evidence, no DNS, redirect, proxy, credentials or response logging. The parent repeats listener, binding, namespace, inventory, mapping, receipt and log checks. A missing/changed observation fails closed; a complete negative response is distinguishable from unavailable evidence. HealthVerified applies to the selected instance and single response, not whole-stack readiness. This explicit GET is a network operation, not a passive read-only review. No health-triggered restart, generic active endpoint authorization, application authentication, host network mutation, MIPS grant or deployment authorization is implied. The helper requires a pure-Go build (CGO_ENABLED=0); unsupported capability dropping fails closed. Listener ownership is observed at namespace level, not cryptographic application identity. Same-UID concurrent mutation and privileged helper/library replacement remain outside the cooperative guarantee.

`bash scripts/stack-exercise-smoke.sh --execute --active-health` passed with three actual delegated synthetic guests on the development laptop; wrong helper pin, wrong receipt, changed plan and first wrong-body response refused; expected body accepted; normal cleanup passed. The first attempt using the old no-socket profile correctly refused before launch, and exact prelaunch review/cancellation verified no workload launched. A separate local test-preparation PATH error also refused before launch. No forced cleanup.

The actual VPS Mesh delegated canary also passed with this same implementation and bounded dedicated user scope. Reuse `scripts/vps-delegated-stack-canary.sh` as canary.sh, build the exact engine with `CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath`, build the same static guest with `-DGC_GUEST_ID=1000 -DGC_GUEST_TICKS=900 -DGC_READINESS_LISTENER -DGC_HTTP_READY`, and transfer the reviewed stack script plus SHA256SUMS. Run the dedicated canary with `--execute --active-health`, using the existing resource scope, pinned helper/runtime and independent transfer digest procedure. Actual wrong pin, modified plan, wrong body and correct response tests passed on VPS; all three guests were cleaned up, transient scope inactive and existing Docker census unchanged. Only reviewed synthetic isolated workloads are qualified.


### Receipt-bound supervisor failure-set continuity

The bounded foreground supervisor now requires consecutive complete observations of the exact same stopped runtime instance set and receipt, not merely a matching aggregate count. A changed receipt or stopped set refuses automatic recovery. The private sorted failure-set digest is not serialized, and the restart path rechecks it under the original session and mapping leases before preparation or stop intent. The existing post-preparation inventory and binding checks remain required. The explicit manual restart remains separate. Unit tests cover changing stopped identities with an identical count, order-independent key computation, generation changes, cancellation, incomplete observations and single-attempt behavior. The same first-party bounded three-guest VPS Mesh OOM canary passed with the changed engine: actual native guest CPU throttling and OOM termination, two complete observations, one restart, fresh confinement, stale receipt refusal, exact cleanup, no active session or leases, inactive scope and unchanged 44 existing Docker IDs. No persistent daemon, health-triggered restart, per-container replacement, MIPS grant or Stable acceptance is claimed.

### Explicit finite dependency health gate

An optional `dependencyHealthHelperSHA256` in the independently pinned exercise admission activates bounded readiness checks before each dependent wave. All required replicas must have pinned HTTP health profiles; every unique dependency must return the expected status and body digest. The root-owned fixed namespace helper is checked before launch, then independently pinned per active probe. Up to three attempts per dependency within 15 seconds: a verified absent listener or complete negative response can be retried; uncertainty or changed runtime identity stops the gate. A final binding check and durable dependency-health-observed journal record precede dependent creation. The phase audit requires the exact gate event. Legacy admission semantics are unchanged. Persistent health-gated starts refuse before mutation until partial-launch recovery is implemented.

The isolated VPS Mesh finite exercise observed two negative responses followed by verified readiness for both dependency replicas, then created the dependent wave and cleaned up all three guests with empty journal, no leases or active session, and unchanged production Docker census. Its original fixture assertion used wave 2 instead of the zero-based plan wave 1 and exited 1 after successful engine cleanup; the assertion now derives the wave number from the plan. Full corrected fixture acceptance and independent final session audit remain pending. Unit tests verify negative/unknown refusal, exact journal phase ordering, bounded attempts and changed binding rejection. This is not persistent startup, arbitrary command health checks or general Docker Compose parity.

### Durable supervised attempt exclusion

An automatically selected exact stopped set now consumes one generation-local supervised restart attempt in a private, fsynced, exclusive-create supervisor-attempt.json record while the original session and mapping leases are held. Receipt and failed-set digests are recorded before restart preparation, and the same record revision is checked before stop intent and during stop/delete waves. An existing, partial, malformed or otherwise uncertain attempt record prevents a second supervised attempt in that generation. A failed preparation also consumes the attempt. Never automatically remove or replay the marker; explicit manual recovery retains existing stop/start journal authority. A fresh successfully admitted generation is distinct and does not inherit a global restart budget; this is not an unbounded daemon, reboot recovery or complete crash-loop prevention.

Actual isolated VPS Mesh delegated OOM canary passed kernel CPU throttling/OOM, exact receipt-bound recovery, durable supervisor attempt record readback, fresh generation, normal cleanup and unchanged incumbent Docker census. Ten focused tests (plus three subtests), all 12 Go race packages and vet passed. Replay after independent reopen, incomplete markers and modified records are covered by synthetic tests; no host reboot or global cross-generation budget claim.

### Cross-generation supervisor budget

The same dedicated session parent has two permanent automatic-restart slots across subsequent admitted generations. Before generation-specific intent or preparation, while the existing session and mapping leases are held, the exact receipt and stopped set consume an exclusive fsynced private supervisor-budget-1.json or supervisor-budget-2.json record. The second record binds the digest of the first. Missing intermediate, malformed, inconsistent, duplicate-generation or exhausted records refuse; a changed history is rejected before stop and during cleanup. The limit is conservative, does not expire and has no automatic reset or deletion command. A failed or interrupted preparation can consume a slot. Explicit manual recovery remains available through existing journal-bound commands. This is a cooperative parent-scoped cap for new supervised attempts after upgrade, not a global host budget, anti-tamper guarantee against the owner, continuous daemon, time-based retry policy or reboot recovery. Preserve the parent and all evidence. A different parent does not share this budget.

Actual isolated VPS Mesh delegated OOM canary verified the first durable parent budget slot and matching per-generation attempt, returned used=1/limit=2, completed recovery and cleanup with unchanged incumbent Docker census and inactive staging scope. Thirteen focused tests plus three subtests, all 12 Go race packages and vet passed. Two-slot exhaustion, reopening and malformed/changed history are covered by synthetic tests; a full three-generation real-workload crash loop has not been qualified.

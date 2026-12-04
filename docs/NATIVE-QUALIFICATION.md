# Bounded native release qualification (0.1.0-rc.2)

**Not Stable.** Separate opt-in compile-time profile. RC1 remains inspection-only
and its package/verifier remain supported for that qualification purpose.
The native profile is an actual owner-local lifecycle controller, not an
unrestricted OCI runtime, general deployment or a Docker replacement yet.

## Scope and non-negotiable restrictions

- Linux amd64; non-root, the two currently qualified GoreeCloud target hosts.
- Fixed reviewed runc 1.6.0 bytes, independently authenticated and installed
  root-owned; VPS uses only the dedicated path outside incumbent Docker lookup.
- Exact private `/tmp/gc-vps-canary.XXXXXXXX` owner workspace, matching live
  `gc-containers-canary-native-XXXXXXXX.scope/launcher` membership and actual
  delegated CPU/memory/PID limits. No environment flag can disable the guard.
- One to three explicitly digest-pinned instances, at most two dependency
  waves, <=500 millicores and <=64 MiB per instance, 32 PIDs per guest; socket-
  free restricted static entrypoint, nonroot delegated identity, read-only
  rootfs, no secrets, health listeners, whiteouts, mounted persistent data,
  supervisor, remote management, arbitrary OCI mutation or general migration.
- Local CAS imports only fixed workspace layer/imageconfig/manifest files
  and exact caller-held SHA-256/size pins, maximum 32 MiB each; underlying
  existing opaque store limits apply. Config paths restricted to workspace
  config-0.json through config-2.json. Before reservation the exact pinned
  config must use the positive offline syscall allowlist, default-deny amd64
  seccomp and no bind mounts. Existing pinned bundle and plan
  validation remains mandatory.

## Command protocol

Build with `go build -trimpath -tags gc_native_qualification ./cmd/gcontainers`.
No general release packaging via that command; the reviewed packager uses
`--native-candidate`, and the detached verifier requires
`--profile bounded-native-qualification` (RC1 remains the default).
Metadata always states releaseAuthorized=false/provenanceVerified=false.

All commands below require the actual matching delegated launcher scope;
W is the exact workspace, SESSION a basename returned by start, and PIN
an independently retained original sha256: value.

```sh
gcontainers native import W layer PIN SIZE --confirm-local
gcontainers native import W imageconfig PIN SIZE --confirm-local
gcontainers native import W manifest PIN SIZE --confirm-local
gcontainers native start W ADMISSION_PIN --confirm-local
gcontainers native status W SESSION RECEIPT_PIN
gcontainers native stop W SESSION RECEIPT_PIN --confirm-local
gcontainers native stop W SESSION RECEIPT_PIN --confirm-local --observe
gcontainers native review-partial W SESSION ADMISSION_PIN PRELAUNCH_PIN WAVE_PIN [WAVE_PIN]
gcontainers native rollback-partial W SESSION ADMISSION_PIN PRELAUNCH_PIN WAVE_PIN [WAVE_PIN] --confirm-local
```

Start is **not** a plain terminal invocation: a separate owner-controlled
observer must supply input/output pipes. Each NDJSON evidence line contains
type=evidence, phase, session, pin and (for completed-wave) wave. Retain
the exact original line independently, durably, before acknowledging by
writing the exact pin followed by a newline. The controller waits before
proceeding. A wrong, incomplete or absent acknowledgement fails closed;
the deadline is bounded by the 90-second invocation. After the final
receipt acknowledgement, a type=result record contains the existing
operation report, and the exit status is authoritative. No recovery pin
may be inferred from later mutable filesystem state. Never acknowledge
before actually retaining evidence. The reviewed synthetic canary includes
a separate process observer and real controller-death test.

Optional explicit stop observation uses the same separate pipe protocol:
`--observe` emits durable stop-intent, completed-stop-wave and terminal-cleanup
events, all bound to the original receipt pin. Retain each line before
acknowledging that exact receipt pin. A completed wave is emitted only
after bound stop/delete and absence checks, and terminal-cleanup only
after durable terminal evidence and absence of all original guests.
Acknowledgement failure leaves evidence and reservations for review; it
does not permit forced repair. The ordinary non-observed stop remains
available with the independently retained original receipt.

Other exact receipt-bound review/recovery entrypoints: review-stop,
resume-stop, review-prelaunch, cancel-prelaunch, review-start,
finalize-start, review-cleanup, release-cleanup (all W SESSION PIN;
mutations require --confirm-local). They reuse the existing original-bound
recovery controllers. Qualification covers the exact completed-boundary cases below.
Only use on exact original evidence. There is no forced cleanup,
automatic replay, or recovery from arbitrary interrupted runtime mutations,
power loss, foreign same-UID tampering or scope destruction.

## Qualification and release boundaries

The reviewed canary mode --native-profile performs pinned import, invalid
acknowledgement refusal and prelaunch cancellation, actual SIGKILL of the
public controller at the first completed wave, independently retained
pin review/rollback with wrong-pin and replay refusal, then normal
three-guest lifecycle and duplicate/wrong receipt refusal. It also kills
the actual public start controller at the persisted original receipt
boundary and the actual stop controller after the first reverse wave and
after the terminal-cleanup marker, then exercises original-pin review,
finalization, resume, release and replay refusal without editing recovery
records. It verifies
unchanged CAS bytes, vacant reservations and exact cleanup; externally
verify inactive scope and incumbent Docker census. The same test must pass
on both authorized targets using the exact packaged binary. Prior preview
tests are not substitutes. Inert CI checks never run a guest.

This is intentionally narrow qualification, not final release acceptance.
The separate --native-workloads mode qualifies a first-party fixed 64 KiB
offline record transformation: read immutable input, verify expected records,
transform and read back private bounded tmpfs scratch, then remain live only
after self-check. Single instance, two parallel instances, and three across
two dependency waves are exercised, with repeated original-binding status
observations, verified stop, vacant reservations and unchanged CAS. A
socket-enabled config must be refused before reservation. This is synthetic
representative processing, not a general batch result/exit-code interface,
production workload, persistent data workflow or service replacement.

Remaining gates include independent
owner signing custody, source/redistribution rights, installation/update/
rollback of authenticated final artifacts, protected main admission,
explicit Stable scope.
Unfinished capabilities remain excluded. No production migration approval.

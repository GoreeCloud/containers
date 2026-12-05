# Remote management: two-host acceptance contract

Status: proposed next-release design; not implemented, authorized, or
deployed. Tracks issue #6 and the founder's deployment gap remediation
directive. Stable v0.1.0 remains an owner-local CLI, with no remote API.
Android and web scaffolds intentionally disconnect. The existing local
API and mTLS preview are development-only, not a management service for
the installed Stable executable. Reuse reviewed components; do not
replace or widen the published executable.

## First increment: read-only two-host management

Authorize the personal laptop and VPS Mesh as distinct targets, each
with a stable enrolled host identifier. Present separate connection,
version, capacity, aggregate runtime and recovery status in the shared
Flutter client using the GoreeCloud UI design system. Use explicit host
selection and clear stale values on disconnect, host switch, identity
change or expired session. Never substitute Docker inventory or local
device statistics for Containers state. Distinguish unavailable,
unsupported, unobserved, empty and recovery-required results.

Proposed topology: Android and browser -> authenticated management
gateway -> authorized private Mesh connection -> reviewed per-host
read-only adapter. The gateway should expose typed, versioned bounded
responses, not raw runtime access. Web uses an approved same-origin
HTTPS gateway and server-side session; Android uses platform-backed
credential storage and an approved Identity client flow. Verify actual
Identity and Mesh contracts, privacy retention and Wardveil policies
before enabling transport. Do not equate existing TLS preview or
same-UID Unix access with those integrations. No network listener on
the Stable engine, shared administrator token, arbitrary shell,
credential in URL, direct engine/Docker socket, TLS bypass, or public
unauthenticated endpoint. Browser origin/CSRF and session controls and
Android certificate verification are acceptance requirements. Minimize
and redact audit records, including denied actions; no secret values.

The initial adapter must obtain the correct scope and real data from
each separately qualified engine interface. A successful preview
response from a separate empty runtime is not evidence of installed
Stable state. Review an explicit read-only engine adapter contract
first; unsupported endpoints refuse rather than manufacture data.
Existing typed summary models are useful, but their preview policy
flags are not permission to claim authenticated remote operation.

## Acceptance tests (all required before enabling read-only access)

| Case | Required result |
| --- | --- |
| Two enrolled targets | Correct independently verified version, host and scope for each; no cross-target data mix |
| Unauthorized or expired session | No observations; bounded redacted error |
| Valid identity, unauthorized host | Denied independently of client-side selection |
| Missing/revoked policy integration | Fail closed; no fallback to unauthenticated preview |
| Wrong TLS identity, origin or response schema | Refusal; no certificate bypass or stale state |
| Host offline, timeout, incompatible version | Honest unavailable/unsupported status; bounded requests |
| Host switch during pending request | Old response cannot overwrite new target |
| Empty vs uncertain inventory | Distinct accurate states, no fabricated counts |
| Mutation or unexpected endpoint | Rejected by server regardless of client |
| Real Android and browser | Signed test APK on physical device and approved HTTPS test deployment; both targets verified |
| Production preservation | No incumbent workload, runtime pin, or Stable install changes |

Only after read-only acceptance, separately design typed plan and
revision-bound lifecycle operations, least privilege and explicit
confirmation, original receipt handling and recovery. Test denial,
fault injection and rollback for each action before release. No
remote mutation, general deployment support, or production migration
is granted by this proposal. Use supported fallback deployment methods
until the relevant capability is qualified.

## Implementation sequence

1. Verify Identity/Mesh/GoreeShield/Wardveil integration contracts and
   define a reviewed host-scoped adapter interface and mock denial tests.
2. Implement an isolated read-only development gateway and validate it
   with two independent nonproduction engine fixtures; no published
   Stable changes.
3. Add typed Android/web transport and host selection, session expiry,
   stale-response rejection and accessibility tests using shared UI.
4. Qualify real laptop and VPS adapters against exact reviewed builds,
   independently validate security, then perform physical Android and
   browser acceptance. Record actual evidence in issue #6 and linked
   work items. Release through normal signed acceptance gates.

This contract is a proposed design change, not evidence that any
remote access or deployment has been implemented.

## December 4 development checkpoint

Reviewed current source-owner main revisions (source evidence only):
Identity 192abc25a093700a8e8b00b51342298ecf6570fe lacks token issuance/login;
Mesh bbc9838d16e2f0bdd5ab92080166a0f4ff4515f1 has no deployed fabric;
GoreeShield 1d882d9148d0211281e2e1cb47d6e66478f51f7b has no released policy
service; Wardveil 2c48fed8c91e1166ee5eb2b4f2f7b7b806fa895d remains a
development prototype, not a verified live admission authority. These
are real dependency gates. Do not substitute another provider or infer
authorization from synthetic policy fixtures.

internal/managementcontract adds a transport-free in-process contract.
Trusted callers must supply exact session/host/request binding and all
four independently reviewed policy gates; missing/denied/error/expired
gates refuse before observation, and policy is rechecked before returning
data. Reject mismatched target/request, stale or malformed counters,
unknown/unavailable observations and cancellation. Cooperative context
deadline is not a process sandbox or a hard timeout for a non-cooperative
adapter. Real adapter isolation and authorization-to-disclosure race
handling require separate integration review. No listener, CLI wiring,
engine adapter or real gate is provided.

The shared Dart RemoteObservationState is an inert request-generation
guard, not an authenticated transport or a rendered host selector. Clears
old observations, rejects stale host/request responses, and invalidates
in-flight results on explicit invalidation. Request identifiers are local
correlation values, not secrets or authorization. Future UI/session
wiring must call invalidation on expiry, disconnect, identity changes
and backgrounding. No production connection enabled.

Five focused Go tests passed offline in a bounded VPS scope against the
exact copied sources; standalone Dart smoke passed in a bounded laptop
scope against the formatted client module. Full Flutter test/build and
hosted CI remain to be verified. All 48 incumbent VPS Docker IDs unchanged.
Both installed Stable engines remain untouched. Next integrate real
owner contracts, not a mock-based production authentication path.

## Shared client planned-target selection

The Android and web overview now includes an explicit planned-target
selector, using the existing shared UI theme. Laptop and VPS Mesh are
separate planned choices, not discovered or enrolled host identities.
Selection does not connect, authenticate, fetch or display invented
engine metrics. Both are labeled Not connected, with version, capacity
and workloads unobserved. Selection is cleared on foreground loss,
navigation away from the component, explicit clear and disposal.

The new component uses RemoteObservationState for selection and
invalidation. Authenticated transport and refresh wiring remain
blocked by the independently verified MIPS dependencies; no listener,
permission, credential store, endpoint or runtime change is added.
The source-license inventory explicitly classifies the four new
first-party Dart source/test files as candidates, preserving upstream
pins and the owner-authority gate. Fixed relative-library import lint
without changing analyzer settings. Local full Flutter analyze and
test suite passed, including selection, foreground invalidation,
cross-host rejection and existing local dashboard regressions.
Hosted exact-head acceptance remains required.

## December 5 — local observation adapter and upstream dependencies

All nine hosted checks passed for dff7c1b (Go, source admission, desktop,
Android and web). The first Stable executable still has no general
management-summary API. Native status requires its independently pinned
session receipt, workspace and launcher scope; do not present a separate
preview runtime census as installed Stable status.

internal/localapi.ObservePreview is a typed private-local-development-
preview adapter. Reuses same-UID Unix peer and exact schema checks,
bounded response size and redacted errors. Explicitly distinguishes an
empty available fixture from unavailable or recovery-required observations.
It does not implement managementcontract.Reader and carries neither an
enrolled host identifier nor verified engine version. There is no
remote transport or new engine authority. New tests cover malformed,
duplicate, null and extra fields, policy flag refusal, status mismatch,
socket alias and cancellation refusal, plus the actual existing local
server using a disposable synthetic runtime runner and recovery journal.
All ten localapi tests and five managementcontract tests passed on the
laptop with the reviewed pinned toolchain. The independent VPS run is
tracked separately; these are not live Stable engine observations.

Reused existing owner issues rather than creating duplicate work:
Identity #2 (revocable host-scoped session), Mesh #62 (private exact
target route), GoreeShield #3 (purpose/retention/withdrawal controls),
Wardveil #1 (live scoped admission). Each owner issue now records the
specific Containers consumer requirement and links #6/#226. Owner main
revisions unchanged from previous review; no provider substitution or
authorization inferred. Work on the actual pinned native session adapter
and verified owner integration remains outstanding.

## December 5 — native receipt-bound observation profile

A separate exclusive build tag gc_native_observation_preview identifies
0.2.0-dev and enables native observe WORKSPACE SESSION ORIGINAL_PIN.
The ordinary final/RC/development profiles refuse observe. This command
uses the exact existing owner-local scope, runtime, lease, mapping,
original receipt, journal and live binding checks of native status. It
returns only the expected/running/stopped counts and explicit read-only,
non-atomic, non-authorizing policy flags for one admitted session. No
receipt digest, path, identifier, process information or raw error is
projected. Uncertain, partial, failed or mismatched status yields no
observation; absence of a session is not an empty host census. This is
not a remote adapter or a host enrollment authority. Original CLI
commands, published binaries and release tag remain unchanged.

Six focused tests passed under each of the observation and final
qualification profiles on the laptop; the new tag has an explicit CI
regression step. The native canary adds exact projection and wrong
receipt refusals after a successful original launch, plus refusal of an
unfinished receipt before finalization. Run only with the reviewed
isolated delegated scope and pinned runtime, no production services.
Full live canary and new-head hosted CI evidence are recorded separately.

## December 5 — scoped native-session response boundary

A shared internal/nativeobservation.Report schema now backs the CLI
projection and a strict bounded decoder. Refuse missing, duplicated,
unknown or case-aliased keys, null, invalid types, inconsistent counts,
oversized data, trailing values, unqualified scope and incorrect policy
flags. No host identity, version or original receipt is inferred from
decoded bytes. The new NativeSessionContract is separate from the host
inventory contract: trusted binding carries an explicit observation kind
and opaque session resource, and every gate receives the same binding.
Host inventory cannot authorize native-session reads or vice versa.
The response must match exact host, resource and request, have a fresh
in-process observation time and satisfy the minimized schema. Shared
pre/post policy checks refuse missing or revoked gates. No real gateway,
enrollment or reader implementation is supplied. A trusted future
adapter must establish authenticated source and resource identity,
not attach caller-selected labels to a decoded report. Existing
cooperative deadline and authorization/disclosure race caveats remain.

Exact staged source tree b439a92758038a8dcbfa3e47b191cf9df19bb29d
tested on VPS with the previously reviewed patched toolchain: 32
passing tests (two schema tests, eight management-contract tests, ten
local API tests, six each for development and final native profiles).
An independent historical readback also passed decoding the previous
successful VPS canary observation (3 expected, 3 running, 0 stopped).
That readback is not fresh runtime state or remote authentication
evidence. Laptop live canary remains deferred due insufficient RAM.
Previous head 34b56dc all nine hosted checks passed; new head CI
remains to be verified. Existing 0.1.0 installations are unchanged.

## December 5 — both-host native canary and shared client session guard

Laptop live canary now passed with the exact previously qualified
34b56dc development binary (SHA256
ddd103734432364229dc94df31196a907fd7f70f46a683fc3b408dc6a3f656ae).
Reused the pinned fixture in a new private bounded launcher scope.
Verified observation of three running synthetic instances, wrong and
unfinished receipt refusal, all lifecycle/recovery checks and cleanup
with no active session/lease or canary scope. Both hosts have passed
this exact earlier binary; this is not a new binary qualification
for cf993ec or subsequent source. Stable v0.1.0 remains untouched.

The shared Dart NativeSessionReport decoder accepts the native encoder's
bounded unescaped ASCII JSON subset and rejects duplicate, unknown,
missing, null, malformed and inconsistent data and unsupported flags.
NativeSessionState separately binds host, opaque resource and request
generation; invalidation clears state, wrong or stale response refuses,
and response bytes are bounded before immutable copy. No authentication
or authority follows from these correlation values. Neither component
is wired to a live transport or displayed in the production UI.
Standalone Dart test against actual saved laptop canary report passed
with malformed-data, wrong-host/resource/request and stale-result
refusals. This is historical decoding, not a live remote observation.
Five Flutter regression cases are included. Initial analyzer reported
two style lints, corrected; full analyzer/test rerun deferred on local
memory threshold. Hosted verification remains required. Source inventory
passed after classifying the two new Dart files as first-party
candidates; no upstream notice or dependency change. Previous cf993ec
all nine hosted checks passed; supporting platform revisions unchanged.

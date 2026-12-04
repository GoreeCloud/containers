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

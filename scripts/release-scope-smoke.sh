#!/usr/bin/env bash
# Restricted binary and package checks, no runtime execution or production changes.
set -euo pipefail
umask 077
cd "$(dirname -- "${BASH_SOURCE[0]}")/.."
d="$(mktemp -d)"
echo "Private qualification evidence: $d"
export GOENV=off GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off
go test -race -tags gc_release_candidate ./cmd/gcontainers -run '^TestQualification'
CGO_ENABLED=0 go build -trimpath -tags gc_release_candidate -o "$d/gcontainers" ./cmd/gcontainers
bin="$d/gcontainers"
test "$("$bin" version)" = 0.1.0-rc.1
"$bin" help > "$d/help"
grep -Fq 'NOT Stable' "$d/help"
"$bin" host inspect > "$d/host.json"
grep -Fq '"deploymentAuthorized": false' "$d/host.json"
"$bin" stack validate examples/native-stack.json
"$bin" stack plan examples/native-stack.json > "$d/plan.json"
grep -Fq '"dryRun": true' "$d/plan.json"
printf '%s\n' 'synthetic fixture' > "$d/blob"
tar --format=ustar -cf "$d/layer.tar" -C "$d" blob
sha="sha256:$(sha256sum "$d/layer.tar" | cut -d' ' -f1)"
"$bin" image verify-layer "$d/layer.tar" tar "$sha" "$(wc -c < "$d/layer.tar")" > "$d/layer.json"
grep -Fq '"digestMatches": true' "$d/layer.json"
mkdir -m700 "$d/xdg" "$d/xdg/goreecloud-containers" "$d/xdg/goreecloud-containers/journal"
export XDG_RUNTIME_DIR="$d/xdg"
"$bin" oci pending-summary > "$d/pending.json"
grep -Fq '"pendingCount": 0' "$d/pending.json"
reject() {
    if "$bin" "$@" > "$d/refusal.out" 2> "$d/refusal.err"; then
        echo 'unqualified command unexpectedly accepted' >&2; exit 1
    fi
    test ! -s "$d/refusal.out"
    grep -Fq 'outside the restricted qualification profile' "$d/refusal.err"
}
reject image import --store "$d/no-store" --file "$d/blob" --experimental
reject oci create --runtime runc --id synthetic --bundle "$d" --experimental
reject oci start --id synthetic --experimental
reject oci stop --id synthetic --experimental
reject oci delete --id synthetic --experimental
reject stack start-local
reject stack rollback-partial-launch
reject volume create "$d/no-volume" synthetic --experimental
reject volume restore
reject serve-local
reject serve-tls-preview
reject application
reject __relay-pair-child
reject __active-health-child
reject __kernel-probe-child
test ! -e "$d/no-store" && test ! -e "$d/no-volume"
test -z "$(find "$d/xdg/goreecloud-containers/journal" -mindepth 1 -print)"
echo RESTRICTED_CANDIDATE_SCOPE_PASS

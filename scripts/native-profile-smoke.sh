#!/usr/bin/env bash
# Inert qualification; never create a cgroup, guest, or production workload.
set -euo pipefail
umask 077
cd "$(dirname -- "${BASH_SOURCE[0]}")/.."
w="$(mktemp -d /tmp/gc-vps-canary.XXXXXXXX)"
echo "Private native scope evidence: $w"
export GOENV=off GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off CGO_ENABLED=0
case "${1:-rc2}" in
 rc2) tag=gc_native_qualification; expected=0.1.0-rc.2 ;;
 final) tag=gc_native_final_qualification; expected=0.1.0 ;;
 *) exit 1 ;;
esac
[[ "$#" -le 1 ]]
# Race instrumentation needs CGO; only the compiled release binary disables it.
CGO_ENABLED=1 go test -race -tags "$tag" ./cmd/gcontainers -run '^Test(Qualification|NativeQualification)'
go build -trimpath -tags "$tag" -o "$w/gcontainers" ./cmd/gcontainers
go build -trimpath -tags gc_release_candidate -o "$w/rc1" ./cmd/gcontainers
test "$("$w/gcontainers" version)" = "$expected"
test "$("$w/rc1" version)" = 0.1.0-rc.1
"$w/gcontainers" help > "$w/help"
grep -Fq 'NOT Stable' "$w/help"
grep -Fq 'Native commands:' "$w/help"
pin="sha256:$(printf '%064d' 0)"
reject() {
 if "$w/gcontainers" "$@" > "$w/out" 2> "$w/err"; then
  echo 'unsupported invocation unexpectedly accepted' >&2; exit 1
 fi
 test ! -s "$w/out"
}
reject native start "$w" "$pin" --confirm-local
grep -Fq 'matching live launcher scope' "$w/err"
reject native import "$w" layer "$pin" 1 --confirm-local
reject stack start-local
reject stack rollback-partial-launch
reject oci create
reject image import
reject volume create
reject serve-local
reject __active-health-child
if "$w/rc1" native start "$w" "$pin" --confirm-local; then exit 1; fi
test ! -e "$w/store" && test ! -e "$w/sessions" && test ! -e "$w/leases"
echo BOUNDED_NATIVE_PROFILE_INERT_PASS

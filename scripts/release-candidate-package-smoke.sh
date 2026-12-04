#!/usr/bin/env bash
# Exact committed source, offline two-build reproducibility and scope verification.
set -euo pipefail
umask 077
cd "$(dirname -- "${BASH_SOURCE[0]}")/.."
d="$(mktemp -d)"
echo "Private candidate package evidence: $d"
commit="$(git rev-parse HEAD)"
a="$(bash scripts/package-preview.sh "$commit" "$d" --restricted-candidate)"
b="$(bash scripts/package-preview.sh "$commit" "$d" --restricted-candidate)"
cmp "$a" "$b"
archive=gcontainers-0.1.0-rc.1-linux-amd64.tar.gz
notice=gcontainers-0.1.0-rc.1-linux-amd64-with-notices.tar.gz
na="${a%/*}/$notice"
nb="${b%/*}/$notice"
cmp "$na" "$nb"
tar -tzf "$na" | diff -u - <(printf '%s\n' DISTRIBUTION-SHA256SUMS GO-LICENSE GO-PATENTS "$archive")
mkdir -m700 "$d/notices" "$d/unpacked" "$d/preview-install"
tar -xzf "$na" --no-same-owner -C "$d/notices"
(cd "$d/notices"; sha256sum --strict -c DISTRIBUTION-SHA256SUMS)
goroot="$(GOENV=off GOTOOLCHAIN=local go env GOROOT)"
cmp "$d/notices/GO-LICENSE" "$goroot/LICENSE"
cmp "$d/notices/GO-PATENTS" "$goroot/PATENTS"
cmp "$d/notices/$archive" "$a"
tar -tzf "$a" | diff -u - <(printf '%s\n' BUILD-INFO LICENSE SHA256SUMS gcontainers)
tar -xzf "$a" --no-same-owner -C "$d/unpacked"
(cd "$d/unpacked"; sha256sum --strict -c SHA256SUMS)
grep -Fx "sourceCommit=$commit" "$d/unpacked/BUILD-INFO"
grep -Fx 'version=0.1.0-rc.1' "$d/unpacked/BUILD-INFO"
grep -Fx 'profile=restricted-qualification' "$d/unpacked/BUILD-INFO"
grep -Fx 'releaseAuthorized=false' "$d/unpacked/BUILD-INFO"
grep -Fx 'provenanceVerified=false' "$d/unpacked/BUILD-INFO"
test "$("$d/unpacked/gcontainers" version)" = 0.1.0-rc.1
"$d/unpacked/gcontainers" help > "$d/help"
grep -Fq 'NOT Stable' "$d/help"
if "$d/unpacked/gcontainers" oci create --experimental > "$d/refusal.out" 2> "$d/refusal.err"; then exit 1; fi
test ! -s "$d/refusal.out"
grep -Fq 'outside the restricted qualification profile' "$d/refusal.err"
pin="$(sha256sum "$a" | cut -d' ' -f1)"
if python3 -I scripts/install-preview.py install "$d/preview-install" "$a" "$pin" "$commit"; then exit 1; fi
test -z "$(find "$d/preview-install" -mindepth 1 -print)"
sha256sum "$a" "$na" "$d/unpacked/gcontainers"
echo REPRODUCIBLE_RESTRICTED_CANDIDATE_PACKAGE_PASS

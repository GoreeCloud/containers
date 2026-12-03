#!/usr/bin/env bash
# Two isolated builds from committed source, no runtime or external distribution.
set -euo pipefail
umask 077
cd "$(dirname -- "${BASH_SOURCE[0]}")/.."
workspace="$(mktemp -d)"
commit="$(git rev-parse HEAD)"
a="$(bash scripts/package-preview.sh "$commit" "$workspace")"
b="$(bash scripts/package-preview.sh "$commit" "$workspace")"
cmp "$a" "$b"
na="${a%/*}/gcontainers-preview-linux-amd64-with-notices.tar.gz"
nb="${b%/*}/gcontainers-preview-linux-amd64-with-notices.tar.gz"
cmp "$na" "$nb"
tar -tzf "$na" | diff -u - <(printf '%s\n' DISTRIBUTION-SHA256SUMS GO-LICENSE GO-PATENTS gcontainers-preview-linux-amd64.tar.gz)
mkdir -m 700 "$workspace/notices"
tar -xzf "$na" -C "$workspace/notices" --no-same-owner
goroot="$(GOENV=off GOTOOLCHAIN=local go env GOROOT)"
(cd "$workspace/notices"; sha256sum --strict -c DISTRIBUTION-SHA256SUMS)
cmp "$workspace/notices/GO-LICENSE" "$goroot/LICENSE"
cmp "$workspace/notices/GO-PATENTS" "$goroot/PATENTS"
cmp "$workspace/notices/gcontainers-preview-linux-amd64.tar.gz" "$a"
echo REPRODUCIBLE_GO_NOTICE_BUNDLE_PASS
mkdir -m 700 "$workspace/unpacked"
tar -tzf "$a" | diff -u - <(printf '%s\n' BUILD-INFO LICENSE SHA256SUMS gcontainers)
tar -xzf "$a" -C "$workspace/unpacked" --no-same-owner
(cd "$workspace/unpacked"; sha256sum -c SHA256SUMS; test "$(./gcontainers version)" = 0.1.0-dev; grep -Fx 'releaseAuthorized=false' BUILD-INFO; grep -Fx "sourceCommit=$commit" BUILD-INFO; ./gcontainers help >/dev/null)
if bash scripts/package-preview.sh "$(printf '%040d' 0)" "$workspace"; then exit 1; fi
mkdir -m 755 "$workspace/public"
if bash scripts/package-preview.sh "$commit" "$workspace/public"; then exit 1; fi
# Exercise the exact committed package with the reviewed installer.
mkdir -m700 "$workspace/installation"
archive_pin="$(sha256sum "$a" | cut -d' ' -f1)"
installer="$PWD/scripts/install-preview.py"
installed="$workspace/installation/gcontainers-preview"
reject() { if "$@" >/dev/null 2>&1; then echo "Unexpected preview installer acceptance" >&2; exit 1; fi; }
reject python3 -I "$installer" install "$workspace/installation" "$a" "$(printf '%064d' 0)" "$commit"
reject python3 -I "$installer" install "$workspace/installation" "$a" "$archive_pin" "$(printf '%040d' 0)"
test ! -e "$installed"
result="$(python3 -I "$installer" install "$workspace/installation" "$a" "$archive_pin" "$commit")"
pin="$(printf '%s\n' "$result" | sed -n 's/^installationSHA256=//p')"
[[ "$pin" =~ ^[a-f0-9]{64}$ ]]
test "$("$installed/gcontainers" version)" = 0.1.0-dev
reject python3 -I "$installer" install "$workspace/installation" "$a" "$archive_pin" "$commit"
reject python3 -I "$installer" remove "$workspace/installation" "$commit" "$(printf '%064d' 0)"
printf 'unrelated synthetic data' > "$workspace/installation/sibling"
printf 'unexpected file' > "$installed/extra"
reject python3 -I "$installer" remove "$workspace/installation" "$commit" "$pin"
test -f "$installed/extra"
rm -- "$installed/extra"
cp -- "$installed/LICENSE" "$workspace/license-copy"
printf 'changed' >> "$installed/LICENSE"
reject python3 -I "$installer" remove "$workspace/installation" "$commit" "$pin"
cat "$workspace/license-copy" > "$installed/LICENSE"
python3 -I "$installer" remove "$workspace/installation" "$commit" "$pin"
test ! -e "$installed"
test "$(cat "$workspace/installation/sibling")" = 'unrelated synthetic data'
test "$(find "$workspace/installation" -mindepth 1 -maxdepth 1 -printf '%f\n')" = sibling
reject python3 -I "$installer" remove "$workspace/installation" "$commit" "$pin"
echo PRIVATE_PREVIEW_INSTALL_REMOVE_PASS
echo REPRODUCIBLE_PREVIEW_PACKAGE_PASS

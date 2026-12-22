# Upstream runc unit tests for the pinned source. Upstream's integration suites
# need a fuller host environment and are not run here.
set -uo pipefail
export CGO_ENABLED=1 GOPROXY=off GOFLAGS=-mod=vendor GOCACHE=/tmp/cache
PKG_CONFIG_PATH=$(find /opt/native -name '*.pc' -printf '%h\n' | sort -u | paste -sd:); export PKG_CONFIG_PATH
git config --global --add safe.directory '*'
cp -a /w/work/src/runc /tmp/runc && cd /tmp/runc || exit 1
mapfile -t pkgs < <(go list ./... | grep -v -E 'libcontainer/integration|/tests/')
go test -timeout 8m -tags 'seccomp libpathrs urfave_cli_no_template godbus_no_tcp' -json "${pkgs[@]}" > /tmp/t.json; rc=$?
jq -r 'select(.Test and (.Action|IN("pass","fail","skip")))|[.Action,.Package,.Test]|@tsv' /tmp/t.json | sort > /w/evidence/runc-unit.tsv
cut -f1 /w/evidence/runc-unit.tsv | sort | uniq -c
grep '^fail' /w/evidence/runc-unit.tsv
# Packages that failed to build or crashed have no failing test to list.
jq -r 'select(.Test==null and .Action=="fail")|"package failed: "+.Package' /tmp/t.json
for t in $(grep '^fail' /w/evidence/runc-unit.tsv | cut -f3 | head -5); do
	jq -r --arg t "$t" 'select(.Test==$t and .Action=="output")|.Output' /tmp/t.json | tail -12
done
jq -r 'select(.Action=="build-output" or (.Test==null and .Action=="output"))|.Output' /tmp/t.json | grep -v -E '^(PASS|ok |\?|FAIL|$)' | tail -20
# CVE-2026-151720: tmpcopyup must not follow symlinks out of the mountpoint.
for t in TestCopyDir TestCopyDirDestinationSymlink; do
	grep -qP "^pass\t.*\t$t\$" /w/evidence/runc-unit.tsv || { echo "missing or failing regression test: $t"; rc=1; }
done
exit $rc

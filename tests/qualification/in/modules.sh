# Download modules only. go.sum is enforced whatever the source.
set -euo pipefail
source /w/repo/tests/qualification/in/profile.sh
git config --global --add safe.directory '*'
rm -rf "$ctd"; cp -a /w/work/src/containerd "$ctd"; cd "$ctd"
cp /w/repo/tests/qualification/containerd/go.mod.pinned go.mod
cp /w/repo/tests/qualification/containerd/go.sum.pinned go.sum
rm -rf vendor
export CGO_ENABLED=0
packages "$ctd_tags" "${ctd_cmds[@]}" > /w/work/evidence/packages-containerd.tsv
cd /w/repo && packages "" ./... > /w/work/evidence/packages-first-party.tsv
wc -l /w/work/evidence/packages-*.tsv

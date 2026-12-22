# Offline build of runc, the containerd daemon and shim, and first-party tools.
set -euo pipefail
source /w/repo/tests/qualification/in/profile.sh
git config --global --add safe.directory '*'
out=/w/work/out

PKG_CONFIG_PATH=$(find /opt/native -name '*.pc' -printf '%h\n' | sort -u | paste -sd:); export PKG_CONFIG_PATH
for n in 1 2; do
	cp -a /w/work/src/runc /tmp/runc$n; cd /tmp/runc$n
	test -z "$(git status --porcelain)"
	GOCACHE=/tmp/cache$n make static COMMIT="$RUNC_VERSION-0-g${RUNC_COMMIT:0:8}" >/tmp/make$n.log 2>&1 || { tail -40 /tmp/make$n.log; exit 1; }
	strip --strip-unneeded runc
done
cmp /tmp/runc1/runc /tmp/runc2/runc; echo "runc: two clean builds are identical"
install -m0755 /tmp/runc1/runc $out/runc
$out/runc features | jq -e '.linux.seccomp.enabled and .annotations["com.cyphar.pathrs.libpathrs.version"]==env.LIBPATHRS_VERSION and .annotations["io.github.seccomp.libseccomp.version"]==env.LIBSECCOMP_VERSION' >/dev/null
echo "runc: seccomp and libpathrs hardening are compiled in"
cd /tmp/runc1; CGO_ENABLED=1 packages "$runc_tags" . > /w/work/evidence/packages-runc.tsv

export CGO_ENABLED=0
cd "$ctd"; go build -mod=readonly -trimpath -buildvcs=false -tags="$ctd_tags" -o $out/ "${ctd_cmds[@]}"
echo "$CONTAINERD_SHA256  $out/containerd
$SHIM_SHA256  $out/containerd-shim-runc-v2" | sha256sum -c -
cd /w/repo; go build -mod=readonly -trimpath -buildvcs=false -o $out/ ./cmd/... ./tests/qualification/...
cp /packages.txt /w/work/evidence/image-packages.txt
(cd $out && sha256sum *) | tee /w/work/evidence/binaries.sha256

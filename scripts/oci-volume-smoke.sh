#!/usr/bin/env bash
# Pinned external OCI runtime fixture only. Never modifies engine mount policy.
set -euo pipefail
umask 077
[[ ( "$#" == 1 || ( "$#" == 2 && "$2" == --delegated ) ) && "$1" == --execute && "$(id -u)" != 0 && "$(uname -m)" == x86_64 ]]
cd "$(dirname -- "${BASH_SOURCE[0]}")/.."
runc=/usr/local/bin/runc
[[ "$(stat -c %u "$runc")" == 0 ]]
printf '%s  %s\n' 50dcc0b257d724fe07f3852c2dda52340223f038227c7572644eec870741223e "$runc" | sha256sum -c -
prepare="$(bash scripts/oci-smoke.sh --prepare-only)"
w="$(printf '%s\n' "$prepare" | sed -n 's/^Private fixture directory: //p')"
[[ "$w" =~ ^/tmp/gcontainers-smoke\.[A-Za-z0-9]+$ && -d "$w" && ! -L "$w" && "$(stat -c %u "$w")" == "$(id -u)" && "$(stat -c %a "$w")" == 700 ]]
echo "Private OCI volume fixture: $w"
trap 'echo "Fixture incomplete; preserve $w; no forced removal" >&2' ERR
export PATH=/usr/local/bin:/usr/bin:/bin
export XDG_RUNTIME_DIR="$w/runtime"
mkdir -m700 "$w/volumes" "$w/state"
"$w/gcontainers" volume create "$w/volumes" fixture --experimental >/dev/null
mkdir "$w/bundle/rootfs/data"
flags=()
if [[ "${2:-}" == --delegated ]];then
 flags=(-DGC_VOLUME_UID=1000)
 /usr/bin/python3 -I scripts/oci-volume-mapping.py "$w" prepare
fi
gcc -static -O2 -Wall -Wextra -Werror "${flags[@]}" scripts/fixtures/oci-volume-guest.c -o "$w/bundle/rootfs/bin/probe"
chmod 0555 "$w/bundle/rootfs/bin/probe"
cp "$w/bundle/config.json" "$w/template.json"
for phase in write verify; do
 python3 - "$w" "$phase" <<'PY'
import json,pathlib,sys
p=pathlib.Path(sys.argv[1]);phase=sys.argv[2];s=json.loads((p/"template.json").read_text())
source=p/"volumes/fixture"
assert source.is_dir() and not source.is_symlink() and source.resolve()==source
s["process"]["args"]=["/bin/probe",phase]
s["mounts"].append(dict(destination="/data",type="bind",source=str(source),options=["bind","nosuid","nodev","noexec","rw" if phase=="write" else "ro"]))
s["linux"]["seccomp"]["syscalls"][0]["names"].extend(["fsync","statfs"])
(p/"bundle/config.json").write_text(json.dumps(s))
PY
 # The standard engine MUST reject the experimental bind-mount config.
 if "$w/gcontainers" preflight "$w/bundle";then echo 'unexpected engine policy acceptance' >&2;exit 1;fi
 timeout 20s "$runc" --root "$w/state" run --bundle "$w/bundle" "gc-volume-$phase"
 test ! -e "$w/state/gc-volume-$phase"
 if [[ "${2:-}" != --delegated ]];then test ! -e "$w/volumes/fixture/denied";fi
 echo "OCI_VOLUME_${phase^^}_PASS"
done
if [[ "${2:-}" == --delegated ]];then
 /usr/bin/python3 -I scripts/oci-volume-mapping.py "$w" restore
 echo DELEGATED_OCI_VOLUME_ACCESS_PASS
fi
python3 - "$w" <<'PY'
import pathlib,sys
p=pathlib.Path(sys.argv[1]);assert (p/"volumes/fixture/payload").read_bytes()==b"goreecloud-oci-persistent-fixture\0"
assert not list((p/"bundle/rootfs/data").iterdir())
PY
"$w/gcontainers" volume fingerprint "$w/volumes" fixture >/dev/null
echo OCI_VOLUME_REATTACH_PASS

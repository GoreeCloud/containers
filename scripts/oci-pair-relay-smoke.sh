#!/usr/bin/env bash
# Fixed two-OCI-guest finite proof; no host network configuration.
set -euo pipefail
umask 077
[[ "$#" == 1 && "$1" == --execute && "$(id -u)" != 0 && "$(uname -m)" == x86_64 ]]
cd "$(dirname -- "${BASH_SOURCE[0]}")/.."
runc=/usr/local/bin/runc
printf '%s  %s\n' 50dcc0b257d724fe07f3852c2dda52340223f038227c7572644eec870741223e "$runc" | sha256sum -c -
[[ "$(stat -c %u "$runc")" == 0 ]]
prepare="$(bash scripts/oci-smoke.sh --prepare-only)"
w="$(printf '%s\n' "$prepare" | sed -n 's/^Private fixture directory: //p')"
[[ "$w" =~ ^/tmp/gcontainers-smoke\.[A-Za-z0-9]+$ && "$(stat -c %u:%a "$w")" == "$(id -u):700" ]]
trap 'echo "Incomplete pair fixture: retain private evidence; no forced cleanup" >&2' ERR
export PATH=/usr/local/bin:/usr/bin:/bin XDG_RUNTIME_DIR="$w/runtime"
gc="$w/gcontainers"
cp -a "$w/bundle" "$w/client"
gcc -static -O2 -Wall -Wextra -Werror scripts/fixtures/oci-pair-guest.c -o "$w/bundle/rootfs/bin/probe"
cp "$w/bundle/rootfs/bin/probe" "$w/client/rootfs/bin/probe"
python3 -I - "$w" <<'PYPAIR'
import json,pathlib,sys
w=pathlib.Path(sys.argv[1])
for name,role,allow in (("bundle","server",["socket","bind","listen","accept4","alarm"]),("client","client",["socket","connect","alarm"])):
 p=w/name/"config.json";s=json.loads(p.read_text());s["process"]["args"]=["/bin/probe",role];s["linux"]["seccomp"]["syscalls"][0]["names"].extend(allow);p.write_text(json.dumps(s))
PYPAIR
for pair in server:bundle client:client;do
 role="${pair%%:*}";dir="${pair#*:}"
 "$gc" preflight "$w/$dir"
 "$gc" oci create --runtime runc --id "gc-pair-$role" --bundle "$w/$dir" --experimental
 "$gc" oci start --runtime runc --id "gc-pair-$role" --experimental
done
sleep .3
helper=sha256:3354ee6a84a0c7b0a7d99fbe33333bc8e22749a29301fe5ffbfb99cc660271f2
printf '%s  %s\n' "${helper#sha256:}" /usr/bin/nsenter | sha256sum -c -
if "$gc" relay-pair-preview gc-pair-client "$w/client" gc-pair-server "$w/bundle" "sha256:$(printf '%064d' 0)" --experimental;then exit 1;fi
"$gc" relay-pair-preview gc-pair-client "$w/client" gc-pair-server "$w/bundle" "$helper" --experimental > "$w/relay.json"
python3 -I - "$w/relay.json" <<'PYREPORT'
import json,sys
r=json.load(open(sys.argv[1]));assert r==dict(requestDelivered=True,responseDelivered=True,clientAcknowledged=True,separateNamespacesVerified=True,deploymentAuthorized=False)
print("TWO_NATIVE_OCI_GUEST_RELAY_PASS")
PYREPORT
for role in client server;do
 for _attempt in {1..50};do
  if "$gc" oci state --runtime runc --id "gc-pair-$role" | python3 -c 'import json,sys;assert json.load(sys.stdin)["status"]=="stopped"' 2>/dev/null;then break;fi
  sleep .2
 done
 "$gc" oci state --runtime runc --id "gc-pair-$role" | python3 -c 'import json,sys;assert json.load(sys.stdin)["status"]=="stopped"'
 "$gc" oci delete --runtime runc --id "gc-pair-$role" --experimental
 test ! -e "$w/runtime/goreecloud-containers/gc-pair-$role"
done
echo TWO_NATIVE_OCI_GUEST_CLEANUP_PASS

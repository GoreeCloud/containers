#!/usr/bin/env bash
# Fixed two-OCI-guest finite proof; no host network configuration.
set -euo pipefail
umask 077
[[ ( "$#" == 1 || ( "$#" == 2 && "$2" == --two-connections ) ) && ( "$1" == --execute || "$1" == --prepare-only ) && "$(id -u)" != 0 && "$(uname -m)" == x86_64 ]]
cd "$(dirname -- "${BASH_SOURCE[0]}")/.."
prepare="$(bash scripts/oci-smoke.sh --prepare-only)"
w="$(printf '%s\n' "$prepare" | sed -n 's/^Private fixture directory: //p')"
[[ "$w" =~ ^/tmp/gcontainers-smoke\.[A-Za-z0-9]+$ && "$(stat -c %u:%a "$w")" == "$(id -u):700" ]]
trap 'echo "Incomplete pair fixture: retain private evidence; no forced cleanup" >&2' ERR
export PATH=/usr/local/bin:/usr/bin:/bin XDG_RUNTIME_DIR="$w/runtime"
gc="$w/gcontainers"
suffix="$(printf %s "${w##*.}" | LC_ALL=C tr '[:upper:]' '[:lower:]')"
[[ "$suffix" =~ ^[a-z0-9]{8}$ ]]
server_id="gc-pair-server-$suffix"; client_id="gc-pair-client-$suffix"
cp -a "$w/bundle" "$w/client"
flags=(); extra=(); count=1
if [[ "$#" == 2 ]];then flags=(-DGC_TWO_CONNECTIONS);extra=(--two-connections);count=2;fi
gcc -static -O2 -Wall -Wextra -Werror "${flags[@]}" scripts/fixtures/oci-policy-relay-guest.c -o "$w/bundle/rootfs/bin/probe"
cp "$w/bundle/rootfs/bin/probe" "$w/client/rootfs/bin/probe"
python3 -I - "$w" <<'PYPAIR'
import json,pathlib,sys
w=pathlib.Path(sys.argv[1])
for name,role,allow in (("bundle","server",["socket","bind","listen","accept4","alarm","shutdown"]),("client","client",["socket","connect","alarm","setsockopt","shutdown"])):
 p=w/name/"config.json";s=json.loads(p.read_text());s["process"]["args"]=["/bin/probe",role];s["linux"]["seccomp"]["syscalls"][0]["names"].extend(allow);p.write_text(json.dumps(s))
PYPAIR
python3 -I - "$w" <<'PYSTACK'
import json,pathlib,sys
w=pathlib.Path(sys.argv[1])
services=[dict(name=n,image="sha256:"+"a"*64,replicas=1,dependsOn=[],secretRefs=[],resources=dict(cpuMilli=500,memoryBytes=67108864),security=dict(runAsNonRoot=True,readOnlyRootFilesystem=True,network="isolated")) for n in ("client","server")]
(w/"stack.json").write_text(json.dumps(dict(apiVersion="goreecloud.containers/v1alpha1",kind="Stack",metadata=dict(name="relay-fixture"),services=services)))
PYSTACK
specpin="$("$gc" stack instance-plan "$w/stack.json" | python3 -c 'import json,sys;print(json.load(sys.stdin)["specSHA256"])')"
python3 -I - "$w" "$specpin" <<'PYPOLICY'
import json,pathlib,sys
w=pathlib.Path(sys.argv[1]);p=dict(apiVersion="goreecloud.containers/v1alpha1",kind="ServiceNetworkPolicy",stackSHA256=sys.argv[2],rules=[{"from":"client","to":"server","protocol":"tcp","port":15435}])
(w/"policy.json").write_text(json.dumps(p))
PYPOLICY
pin="sha256:$(sha256sum "$w/policy.json" | cut -d' ' -f1)"
network="$("$gc" stack network-plan "$w/stack.json" "$w/policy.json" "$pin" | python3 -c 'import json,sys;print(json.load(sys.stdin)["networkPlanSHA256"])')"
discovery="$("$gc" stack discovery-plan "$w/stack.json" "$w/policy.json" "$pin" "$network" | python3 -c 'import json,sys;print(json.load(sys.stdin)["discoverySHA256"])')"
relay="$("$gc" stack relay-plan "$w/stack.json" "$w/policy.json" "$pin" "$network" "$discovery" | python3 -c 'import json,sys;r=json.load(sys.stdin);assert len(r["routes"])==1 and r["routes"][0]["port"]==15435;print(r["relayPlanSHA256"])')"
echo "Private relay fixture: $w"
"$gc" preflight "$w/bundle"
"$gc" preflight "$w/client"
if [[ "$1" == --prepare-only ]]; then
 test ! -e "$w/runtime/goreecloud-containers/$server_id"
 test ! -e "$w/runtime/goreecloud-containers/$client_id"
 echo "RELAY_PREPARE_ONLY_PASS: $server_id $client_id; no OCI runtime called"
 exit 0
fi
runc=/usr/local/bin/runc
printf '%s  %s\n' 84da88622bbfa6dcccf52262ef52e81847ff5831190be71fdc7db1358bd199a4 "$runc" | sha256sum -c -
[[ "$(stat -c %u "$runc")" == 0 ]]
helper=sha256:3354ee6a84a0c7b0a7d99fbe33333bc8e22749a29301fe5ffbfb99cc660271f2
printf '%s  %s\n' "${helper#sha256:}" /usr/bin/nsenter | sha256sum -c -
test "$(stat -c '%u:%g:%a' /usr/bin/nsenter)" = 0:0:755
for pair in server:bundle client:client;do
 role="${pair%%:*}";dir="${pair#*:}"
 "$gc" oci create --runtime runc --id "gc-pair-$role-$suffix" --bundle "$w/$dir" --experimental
 "$gc" oci start --runtime runc --id "gc-pair-$role-$suffix" --experimental
done
sleep .3
if "$gc" relay-policy-pair-preview "$client_id" "$w/client" "$server_id" "$w/bundle" "$helper" "$w/stack.json" "$w/policy.json" "$pin" "$network" "$discovery" "sha256:$(printf '%064d' 0)" --experimental;then exit 1;fi
"$gc" relay-policy-pair-preview "$client_id" "$w/client" "$server_id" "$w/bundle" "$helper" "$w/stack.json" "$w/policy.json" "$pin" "$network" "$discovery" "$relay" "${extra[@]}" --experimental > "$w/relay.json"
python3 -I - "$w/relay.json" "$count" <<'PYREPORT'
import json,sys
r=json.load(open(sys.argv[1]));assert r["policyRouteVerified"] and r["requestDelivered"] and r["responseDelivered"] and r["separateNamespacesVerified"] and not r["deploymentAuthorized"] and not r["clientAcknowledged"]
assert r["connectionsCompleted"]==int(sys.argv[2])
print("POLICY_NATIVE_TCP_DNS_PASS",r["connectionsCompleted"])
PYREPORT
for role in client server;do
 for _attempt in {1..50};do
  if "$gc" oci state --runtime runc --id "gc-pair-$role-$suffix" | python3 -c 'import json,sys;assert json.load(sys.stdin)["status"]=="stopped"' 2>/dev/null;then break;fi
  sleep .2
 done
 "$gc" oci state --runtime runc --id "gc-pair-$role-$suffix" | python3 -c 'import json,sys;assert json.load(sys.stdin)["status"]=="stopped"'
 "$gc" oci delete --runtime runc --id "gc-pair-$role-$suffix" --experimental
 test ! -e "$w/runtime/goreecloud-containers/gc-pair-$role-$suffix"
done
"$gc" oci pending-summary | python3 -c 'import json,sys;assert json.load(sys.stdin)["pendingCount"]==0'
echo POLICY_NATIVE_TCP_DNS_CLEANUP_PASS

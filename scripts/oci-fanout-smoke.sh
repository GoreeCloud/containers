#!/usr/bin/env bash
# Fixed three-OCI-guest finite proof; no host network configuration.
set -euo pipefail
umask 077
[[ "$#" == 1 && ( "$1" == --prepare-only || "$1" == --execute ) && "$(id -u)" != 0 && "$(uname -m)" == x86_64 ]]
# A disabled public entrypoint must not cause the test harness to launch
# workloads it cannot service. This guard precedes all preparation.
if [[ "$1" == --execute ]];then
 echo "Native fanout live qualification disabled; no runtime action" >&2
 exit 2
fi
cd "$(dirname -- "${BASH_SOURCE[0]}")/.."
runc=/usr/local/bin/runc
printf '%s  %s\n' 50dcc0b257d724fe07f3852c2dda52340223f038227c7572644eec870741223e "$runc" | sha256sum -c -
[[ "$(stat -c %u "$runc")" == 0 ]]
prepare="$(bash scripts/oci-smoke.sh --prepare-only)"
w="$(printf '%s\n' "$prepare" | sed -n 's/^Private fixture directory: //p')"
[[ "$w" =~ ^/tmp/gcontainers-smoke\.[A-Za-z0-9]+$ && "$(stat -c %u:%a "$w")" == "$(id -u):700" ]]
trap 'echo "Incomplete fanout preparation: retain private evidence" >&2' ERR
export PATH=/usr/local/bin:/usr/bin:/bin XDG_RUNTIME_DIR="$w/runtime"
gc="$w/gcontainers"
cp -a "$w/bundle" "$w/client"
cp -a "$w/bundle" "$w/peer"
gcc -static -O2 -Wall -Wextra -Werror scripts/fixtures/oci-fanout-guest.c -o "$w/bundle/rootfs/bin/probe"
cp "$w/bundle/rootfs/bin/probe" "$w/client/rootfs/bin/probe"
cp "$w/bundle/rootfs/bin/probe" "$w/peer/rootfs/bin/probe"
python3 -I - "$w" <<'PYPAIR'
import json,pathlib,sys
w=pathlib.Path(sys.argv[1])
for name,role,allow in (("bundle","server",["socket","bind","listen","accept4","alarm","shutdown"]),("peer","peer",["socket","bind","listen","accept4","alarm","shutdown"]),("client","client",["socket","connect","alarm","setsockopt","shutdown"])):
 p=w/name/"config.json";s=json.loads(p.read_text());s["process"]["args"]=["/bin/probe",role];s["linux"]["seccomp"]["syscalls"][0]["names"].extend(allow);p.write_text(json.dumps(s))
PYPAIR
python3 -I - "$w" <<'PYSTACK'
import json,pathlib,sys
w=pathlib.Path(sys.argv[1])
services=[dict(name=n,image="sha256:"+"a"*64,replicas=1,dependsOn=[],secretRefs=[],resources=dict(cpuMilli=500,memoryBytes=67108864),security=dict(runAsNonRoot=True,readOnlyRootFilesystem=True,network="isolated")) for n in ("client","server","peer")]
(w/"stack.json").write_text(json.dumps(dict(apiVersion="goreecloud.containers/v1alpha1",kind="Stack",metadata=dict(name="relay-fixture"),services=services)))
PYSTACK
specpin="$("$gc" stack instance-plan "$w/stack.json" | python3 -c 'import json,sys;print(json.load(sys.stdin)["specSHA256"])')"
python3 -I - "$w" "$specpin" <<'PYPOLICY'
import json,pathlib,sys
w=pathlib.Path(sys.argv[1]);p=dict(apiVersion="goreecloud.containers/v1alpha1",kind="ServiceNetworkPolicy",stackSHA256=sys.argv[2],rules=[{"from":"client","to":n,"protocol":"tcp","port":15435} for n in ("server","peer")])
(w/"policy.json").write_text(json.dumps(p))
PYPOLICY
pin="sha256:$(sha256sum "$w/policy.json" | cut -d' ' -f1)"
network="$("$gc" stack network-plan "$w/stack.json" "$w/policy.json" "$pin" | python3 -c 'import json,sys;print(json.load(sys.stdin)["networkPlanSHA256"])')"
discovery="$("$gc" stack discovery-plan "$w/stack.json" "$w/policy.json" "$pin" "$network" | python3 -c 'import json,sys;print(json.load(sys.stdin)["discoverySHA256"])')"
relay="$("$gc" stack relay-plan "$w/stack.json" "$w/policy.json" "$pin" "$network" "$discovery" | python3 -c 'import json,sys;r=json.load(sys.stdin);assert len(r["routes"])==2 and all(x["port"]==15435 for x in r["routes"]);print(r["relayPlanSHA256"])')"
suffix="$(printf '%s' "$w" | sha256sum | cut -c1-16)"
[[ "$suffix" =~ ^[a-f0-9]{16}$ ]]
for pair in server:bundle peer:peer client:client;do
 role="${pair%%:*}";dir="${pair#*:}"
 "$gc" preflight "$w/$dir"
 id="gc-fanout-$suffix-$role"
 [[ "$id" =~ ^gc-fanout-[a-f0-9]{16}-(client|server|peer)$ ]]
 printf 'Prepared isolated role: %s\n' "$role"
done
printf 'Private fixture directory: %s\n' "$w"
echo FANOUT_PREPARE_ONLY_PASS_NO_RUNTIME_ACTION

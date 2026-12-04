#!/usr/bin/env bash
# Two first-party, bounded, isolated synthetic guests sharing only the private
# runtime metadata root. Explicit nonproduction execution; no host changes.
set -euo pipefail
umask 077
[[ "$#" -eq 1 && "$1" == --execute ]] || { echo "usage: scripts/oci-concurrency-smoke.sh --execute" >&2; exit 2; }
[[ "$(id -u)" != 0 && "$(id -g)" != 0 && "$(uname -s)" == Linux && "$(uname -m)" == x86_64 ]]
cd "$(dirname -- "${BASH_SOURCE[0]}")/.."
[[ -x /usr/local/bin/runc && "$(stat -c %u /usr/local/bin/runc)" == 0 ]]
printf '%s  %s\n' 84da88622bbfa6dcccf52262ef52e81847ff5831190be71fdc7db1358bd199a4 /usr/local/bin/runc | sha256sum -c -
# Reuse the dedicated staging-scope pattern. Never enable controllers in
# the caller's normal login scope or move another process.
scope="$(python3 -I - <<'PYSCOPE'
import os,pathlib,re
raw=pathlib.Path('/proc/self/cgroup').read_text().strip()
assert raw.startswith('0::/') and '\n' not in raw
base=pathlib.Path('/sys/fs/cgroup')
p=base/raw[4:]
assert p.resolve(strict=True)==p and p.is_relative_to(base)
assert re.fullmatch(r'gc-containers-canary-[A-Za-z0-9-]{1,80}[.]scope',p.name)
assert (p/'cpu.max').read_text().split()==['200000','100000']
assert (p/'memory.max').read_text().strip()==str(512*1024*1024)
assert (p/'pids.max').read_text().strip()=='128'
assert os.access(p,os.W_OK)
print(p)
PYSCOPE
)"
[[ "$scope" == /sys/fs/cgroup/*/gc-containers-canary-*.scope && -d "$scope" && ! -L "$scope" ]]
test ! -e "$scope/launcher"
mkdir -- "$scope/launcher"
printf '%s\n' "$$" > "$scope/launcher/cgroup.procs"
test -z "$(cat "$scope/cgroup.procs")"
printf '+cpu +memory +pids\n' > "$scope/cgroup.subtree_control"
python3 -I - "$scope" <<'PYDELEGATE'
import pathlib,sys
p=pathlib.Path(sys.argv[1])
assert set((p/'cgroup.subtree_control').read_text().split()) >= {'cpu','memory','pids'}
assert pathlib.Path('/proc/self/cgroup').read_text().strip()[3:]==str(p).removeprefix('/sys/fs/cgroup')+'/launcher'
print('CONCURRENCY_SCOPE_DELEGATION_PASS')
PYDELEGATE
export GC_REQUIRE_STAGING_SCOPE=1
prepare="$(GC_SMOKE_RESOURCES=1 bash scripts/oci-smoke.sh --prepare-only)"
workspace="$(printf '%s\n' "$prepare" | sed -n 's/^Private fixture directory: //p')"
[[ "$workspace" =~ ^/tmp/gcontainers-smoke\.[A-Za-z0-9]+$ && -d "$workspace" && ! -L "$workspace" && "$(stat -c %u "$workspace")" == "$(id -u)" && "$(stat -c %a "$workspace")" == 700 ]]
printf 'Private parallel fixture: %s\n' "$workspace"
trap 'echo "Parallel fixture incomplete: review private evidence at $workspace; no forced cleanup" >&2' ERR
export XDG_RUNTIME_DIR="$workspace/runtime"
export PATH=/usr/local/bin:/usr/bin:/bin
export GC_SMOKE_RESOURCES=1
gc="$workspace/gcontainers"
mkdir -m 700 "$workspace/snapshots"
for id in worker-a worker-b; do
  "$gc" snapshot "$workspace/bundle" "$workspace/snapshots" --experimental > "$workspace/$id-snapshot.json"
done
a="$(python3 -c 'import json,sys;print(json.load(sys.stdin)["directory"])' < "$workspace/worker-a-snapshot.json")"
b="$(python3 -c 'import json,sys;print(json.load(sys.stdin)["directory"])' < "$workspace/worker-b-snapshot.json")"
[[ "$a" != "$b" ]]
# Wait for both distinct operations, even when one fails.
join_two() {
  local failed=0
  wait "$1" || failed=1
  wait "$2" || failed=1
  return "$failed"
}
"$gc" oci create --runtime runc --id worker-a --bundle "$a" --experimental & p1=$!
"$gc" oci create --runtime runc --id worker-b --bundle "$b" --experimental & p2=$!
join_two "$p1" "$p2"
"$gc" oci start --runtime runc --id worker-a --experimental & p1=$!
"$gc" oci start --runtime runc --id worker-b --experimental & p2=$!
join_two "$p1" "$p2"
sleep 1
for id in worker-a worker-b; do
  "$gc" oci state --runtime runc --id "$id" > "$workspace/$id-running.json"
done
python3 -I - "$workspace" "$scope" <<'PY'
import json,os,pathlib,sys
p=pathlib.Path(sys.argv[1]);states=[json.load(open(p/f"worker-{x}-running.json")) for x in ("a","b")]
assert all(s["status"]=="running" and s["pid"]>0 for s in states)
assert states[0]["pid"]!=states[1]["pid"]
for n in ("user","mnt","pid","net","ipc","uts"):
    f=[os.stat(f"/proc/{pid}/ns/{n}") for pid in ("self",states[0]["pid"],states[1]["pid"])]
    assert len({(x.st_dev,x.st_ino) for x in f})==3,n
for s in states:
    pid=s["pid"]
    status=dict(line.rstrip().split(":",1) for line in open(f"/proc/{pid}/status") if ":" in line)
    assert status["Name"].strip()=="probe" and status["NoNewPrivs"].strip()=="1" and status["Seccomp"].strip()=="2"
    assert status["Uid"].split()==[str(os.getuid())]*4 and status["Gid"].split()==[str(os.getgid())]*4
    assert all(int(status[k].strip(),16)==0 for k in ("CapInh","CapPrm","CapEff","CapBnd","CapAmb"))
    rows=pathlib.Path(f"/proc/{pid}/cgroup").read_text().splitlines()
    paths=[line[3:] for line in rows if line.startswith("0::")]
    assert len(paths)==1
    cg=pathlib.Path("/sys/fs/cgroup").joinpath(paths[0].lstrip("/")).resolve(strict=True)
    assert cg.is_relative_to(pathlib.Path(sys.argv[2])) and cg.name==s["id"]
    assert (cg/"cpu.max").read_text().split()==["50000","100000"]
    assert (cg/"memory.max").read_text().strip()=="67108864"
    assert (cg/"pids.max").read_text().strip()=="32" and str(pid) in (cg/"cgroup.procs").read_text().split()
print("TWO_GUEST_SIX_NAMESPACE_AND_CGROUP_PASS")
PY
 "$gc" inventory runc | python3 -c 'import json,sys;s=json.load(sys.stdin);assert s["running"]==2 and s["uncertain"]==0 and len(s["entries"])==2 and not s["atomicSnapshot"]'
echo LIVE_RUNTIME_INVENTORY_PASS
"$gc" watch runc 2 1 | python3 -c 'import json,sys;s=[json.loads(l) for l in sys.stdin];assert len(s)==2 and all(x["running"]==2 and x["total"]==2 and not x["recoveryRequired"] and not x["autoRepair"] for x in s)'
echo LIVE_RUNTIME_WATCH_PASS
# Observers run concurrently with graceful termination; no forced signals.
"$gc" wait runc worker-a 15 > "$workspace/worker-a-wait.json" & w1=$!
"$gc" wait runc worker-b 15 > "$workspace/worker-b-wait.json" & w2=$!
"$gc" oci stop --runtime runc --id worker-a --experimental & p1=$!
"$gc" oci stop --runtime runc --id worker-b --experimental & p2=$!
join_two "$p1" "$p2"
join_two "$w1" "$w2"
python3 - "$workspace" <<'PY'
import json,pathlib,sys
p=pathlib.Path(sys.argv[1])
for id in ("worker-a","worker-b"):
    r=json.load(open(p/f"{id}-wait.json"))
    assert r["id"]==id and r["stopped"] and r["readOnly"] and not r["exitCodeVerified"] and not r["instanceIdentityVerified"]
print("CONCURRENT_WAIT_STOP_PASS")
PY
"$gc" oci delete --runtime runc --id worker-a --experimental & p1=$!
"$gc" oci delete --runtime runc --id worker-b --experimental & p2=$!
join_two "$p1" "$p2"
state="$XDG_RUNTIME_DIR/goreecloud-containers"
for id in worker-a worker-b; do
  test ! -e "$state/$id" && test ! -L "$state/$id"
done
"$gc" oci pending-summary | python3 -c 'import json,sys;assert json.load(sys.stdin)["pendingCount"]==0'
trap - ERR
"$gc" inventory runc | python3 -c 'import json,sys;s=json.load(sys.stdin);assert len(s["entries"])==0 and not s["recoveryRequired"]'
echo EMPTY_RUNTIME_INVENTORY_PASS
echo OCI_CONCURRENT_LIFECYCLE_PASS

#!/usr/bin/env bash
# Explicit first-party synthetic image, never production; no host allocation edits.
set -euo pipefail
umask 077
oom_restart=false
policy_restart=false
catalog_lifecycle=false
catalog_auth=false
partial_rollback=false
native_profile=false
native_workloads=false
if [[ "${2:-}" == --native-workloads ]];then
 native_workloads=true
 set -- "$1" --native-profile
fi
if [[ "${2:-}" == --native-profile ]];then
 [[ "$#" == 2 && "${GC_REQUIRE_STAGING_SCOPE:-}" == 1 && -n "${GC_VPS_STACK_WORKSPACE:-}" ]]
 native_profile=true
 set -- "$1" --persistent
fi
if [[ "${2:-}" == --partial-crash ]];then
 [[ "$#" == 2 && "${GC_REQUIRE_STAGING_SCOPE:-}" == 1 && -n "${GC_VPS_STACK_WORKSPACE:-}" ]]
 export GC_TEST_CONTROLLER_CRASH=1
 set -- "$1" --partial-rollback
fi
persistent_health=false
if [[ "${2:-}" == --persistent-health ]];then
 [[ "$#" == 2 && "${GC_REQUIRE_STAGING_SCOPE:-}" == 1 && -n "${GC_VPS_STACK_WORKSPACE:-}" ]]
 persistent_health=true
 set -- "$1" --health-order
fi
if [[ "${2:-}" == --partial-rollback ]];then
 [[ "$#" == 2 && "${GC_REQUIRE_STAGING_SCOPE:-}" == 1 && -n "${GC_VPS_STACK_WORKSPACE:-}" ]]
 partial_rollback=true
 set -- "$1" --catalog-lifecycle
fi
if [[ "${2:-}" == --catalog-auth-lifecycle ]];then
 catalog_auth=true
 set -- "$1" --catalog-lifecycle
fi
if [[ "${2:-}" == --catalog-lifecycle ]];then
 [[ "$#" == 2 && "${GC_REQUIRE_STAGING_SCOPE:-}" == 1 && -n "${GC_VPS_STACK_WORKSPACE:-}" ]]
 catalog_lifecycle=true
 set -- "$1" --persistent
fi
if [[ "${2:-}" == --policy-restart ]];then
 [[ "$#" == 2 && "${GC_REQUIRE_STAGING_SCOPE:-}" == 1 && -n "${GC_VPS_STACK_WORKSPACE:-}" ]]
 policy_restart=true
 set -- "$1" --supervised-restart
fi
if [[ "${2:-}" == --oom-restart ]];then
 [[ "$#" == 2 && "${GC_OOM_CANARY:-}" == 1 && -n "${GC_VPS_STACK_WORKSPACE:-}" ]]
 oom_restart=true
 set -- "$1" --supervised-restart
fi
[[ ( "$#" == 1 || ( "$#" == 2 && ( "$2" == --persistent || "$2" == --persistent-soak || "$2" == --natural-exit || "$2" == --interrupted-stop || "$2" == --prelaunch-failure || "$2" == --terminal-cleanup || "$2" == --abrupt-guest || "$2" == --replacement-rollback || "$2" == --running-replacement-rollback || "$2" == --native-restart || "$2" == --supervised-restart || "$2" == --active-health || "$2" == --health-order ) ) ) && "$1" == --execute && "$(id -u)" != 0 && "$(uname -m)" == x86_64 ]]
if [[ -n "${GC_VPS_STACK_WORKSPACE:-}" ]];then
 [[ "${GC_REQUIRE_STAGING_SCOPE:-}" == 1 && ( "$native_profile" == true || "$catalog_lifecycle" == true || "${2:-}" == --supervised-restart || "${2:-}" == --active-health || "${2:-}" == --health-order ) && -n "${GC_CANARY_EXPECTED_HOST:-}" && "$(hostname)" == "$GC_CANARY_EXPECTED_HOST" ]]
 workspace="$GC_VPS_STACK_WORKSPACE"
 [[ "$workspace" =~ ^/tmp/gc-vps-canary\.[A-Za-z0-9]+$ && -d "$workspace" && ! -L "$workspace" && "$(stat -c %u "$workspace")" == "$(id -u)" && "$(stat -c %a "$workspace")" == 700 ]]
 if [[ "$GC_CANARY_EXPECTED_HOST" == goreecloud-vps-mesh ]]; then
  runtime=/usr/local/libexec/goreecloud-containers/runc
 elif [[ "$GC_CANARY_EXPECTED_HOST" == personal-laptop-ideapad3-01 || "${RUNNER_ENVIRONMENT:-}" == github-hosted || "${GC_LIVE_RECOVERY_TARGET:-}" == github-disposable ]]; then
  runtime=/usr/local/bin/runc
 else
  echo "No reviewed runtime for this fixture target" >&2; exit 1
 fi
 [[ "${GC_CANARY_RUNC:-}" == "$runtime" && "$(stat -c '%u:%g:%a' "$runtime")" == 0:0:755 && ! -L "$runtime" ]]
 printf '%s  %s\n' 84da88622bbfa6dcccf52262ef52e81847ff5831190be71fdc7db1358bd199a4 "$runtime" | sha256sum -c -
 cd "$workspace"
 sha256sum -c SHA256SUMS
 export PATH="${runtime%/*}:/usr/bin:/bin"
 export XDG_RUNTIME_DIR="$workspace/runtime"
 gc="$workspace/gcontainers"
 trap 'echo "Incomplete isolated stack: preserve private evidence; no forced cleanup" >&2' ERR
else
cd "$(dirname -- "${BASH_SOURCE[0]}")/.."
printf '%s  %s\n' 50dcc0b257d724fe07f3852c2dda52340223f038227c7572644eec870741223e /usr/local/bin/runc | sha256sum -c -
prepare="$(GC_SMOKE_RESOURCES=1 bash scripts/oci-smoke.sh --prepare-only)"
workspace="$(printf '%s\n' "$prepare" | sed -n 's/^Private fixture directory: //p')"
[[ "$workspace" =~ ^/tmp/gcontainers-smoke\.[A-Za-z0-9]+$ && -d "$workspace" && ! -L "$workspace" && "$(stat -c %u "$workspace")" == "$(id -u)" && "$(stat -c %a "$workspace")" == 700 ]]
echo "Private stack fixture: $workspace"
trap 'echo "Incomplete exercise: inspect $workspace; no forced cleanup" >&2' ERR
go_cmd="$(command -v go)"
export PATH=/usr/local/bin:/usr/bin:/bin
export XDG_RUNTIME_DIR="$workspace/runtime"
gc="$workspace/gcontainers"
ticks=300
case "${2:-}" in --persistent-soak|--abrupt-guest|--replacement-rollback|--running-replacement-rollback|--native-restart|--supervised-restart|--active-health|--health-order) ticks=900;; --natural-exit) ticks=120;; esac
flags=()
if [[ "${2:-}" == --active-health || "${2:-}" == --health-order ]];then
 flags=(-DGC_READINESS_LISTENER -DGC_HTTP_READY)
 CGO_ENABLED=0 "$go_cmd" build -o "$gc" ./cmd/gcontainers
 python3 - "$workspace/bundle/config.json" <<'PYHTTP'
import json,pathlib,sys
p=pathlib.Path(sys.argv[1]);s=json.loads(p.read_text())
s["linux"]["seccomp"]["syscalls"][0]["names"].extend(["socket","bind","listen","accept4"])
p.write_text(json.dumps(s))
PYHTTP
fi
gcc -static -O2 -Wall -Wextra -Werror "${flags[@]}" -DGC_GUEST_ID=1000 -DGC_GUEST_TICKS="$ticks" scripts/fixtures/oci-smoke-guest.c -o "$workspace/bundle/rootfs/bin/probe"

 runtime=/usr/local/bin/runc
fi
mkdir -m 700 "$workspace/sessions" "$workspace/leases" "$workspace/other-sessions"
python3 - "$workspace" "${2:-}" "$native_workloads" <<'PY'
import io,tarfile,json,hashlib,pathlib,sys
p=pathlib.Path(sys.argv[1]);exe=(p/"bundle/rootfs/bin/probe").read_bytes()
def pin(b):return "sha256:"+hashlib.sha256(b).hexdigest()
def desc(m,b):return {"mediaType":m,"digest":pin(b),"size":len(b)}
out=io.BytesIO()
with tarfile.open(fileobj=out,mode="w",format=tarfile.USTAR_FORMAT) as t:
 i=tarfile.TarInfo("bin/probe");i.size=len(exe);i.mode=0o755;t.addfile(i,io.BytesIO(exe))
 if sys.argv[3]=="true":
  records=bytes(range(256))*256
  i=tarfile.TarInfo("records.bin");i.size=len(records);i.mode=0o644;t.addfile(i,io.BytesIO(records))
  i=tarfile.TarInfo("tmp");i.type=tarfile.DIRTYPE;i.mode=0o755;t.addfile(i)

layer=out.getvalue()
c=json.dumps({"os":"linux","architecture":"amd64","rootfs":{"type":"layers","diff_ids":[pin(layer)]}}).encode()
m=json.dumps({"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":desc("application/vnd.oci.image.config.v1+json",c),"layers":[desc("application/vnd.oci.image.layer.v1.tar",layer)]}).encode()
for n,b in (("layer",layer),("imageconfig",c),("manifest",m)):(p/n).write_bytes(b)
def service(n,replicas,dep):
 r=dict(name=n,image=pin(m),replicas=replicas,dependsOn=dep,resources=dict(cpuMilli=500,memoryBytes=67108864),security=dict(runAsNonRoot=True,readOnlyRootFilesystem=True,network="isolated"))
 if sys.argv[2] in ("--active-health","--health-order"):r["httpHealth"]=dict(port=15432,path="/ready",bodySHA256=pin(b"ready"),timeoutMS=2000)
 return r
json.dump(dict(apiVersion="goreecloud.containers/v1alpha1",kind="Stack",metadata=dict(name="synthetic"),services=[service("db",2,[]),service("api",1,["db"])]),open(p/"stack.json","w"))
PY
if "$native_profile"; then
 expected_native_version="${GC_NATIVE_EXPECTED_VERSION:-0.1.0-rc.2}"
 [[ "$expected_native_version" == 0.1.0-rc.2 || "$expected_native_version" == 0.1.0 || "$expected_native_version" == 0.2.0-dev ]]
 test "$("$gc" version)" = "$expected_native_version"
 for n in layer imageconfig manifest; do
  blobpin="sha256:$(sha256sum "$workspace/$n" | cut -d' ' -f1)"
  "$gc" native import "$workspace" "$n" "$blobpin" "$(stat -c %s "$workspace/$n")" --confirm-local >/dev/null
 done
else
 for n in layer imageconfig manifest;do "$gc" image import --store "$workspace/store" --file "$workspace/$n" --experimental >/dev/null;done
fi
"$gc" stack instance-plan "$workspace/stack.json" > "$workspace/plan.json"
python3 - "$workspace" "${2:-}" "$policy_restart" <<'PY'
import json,os,pwd,sys,pathlib,hashlib,copy
p=pathlib.Path(sys.argv[1]);plan=json.load(open(p/"plan.json"));config=json.load(open(p/"bundle/config.json"))
name=pwd.getpwuid(os.getuid()).pw_name
def allocation(f):
 r=[(int(start),int(count)) for owner,start,count in (l.split(":") for l in pathlib.Path(f).read_text().splitlines()) if owner in (name,str(os.getuid())) and int(count)>=3]
 assert len(r)==1 and r[0][0]>=65536
 if os.environ.get("GC_VPS_STACK_WORKSPACE"):
  # Reserve the final three IDs only for this dedicated synthetic run.
  return r[0][0]+r[0][1]-3
 return r[0][0]
u,g=allocation("/etc/subuid"),allocation("/etc/subgid")
if os.environ.get("GC_VPS_STACK_WORKSPACE"):
 for f in pathlib.Path("/proc").glob("[0-9]*/status"):
  try: rows=dict(l.split(":",1) for l in f.read_text().splitlines() if ":" in l)
  except FileNotFoundError:continue
  except ProcessLookupError:continue
  assert not set(map(int,rows["Uid"].split()))&set(range(u,u+3))
  assert not set(map(int,rows["Gid"].split()))&set(range(g,g+3))

def pin(b):return "sha256:"+hashlib.sha256(b).hexdigest()
entry=pin((p/"bundle/rootfs/bin/probe").read_bytes());size=(p/"manifest").stat().st_size
instances=[]
for n,i in enumerate(x for w in plan["startWaves"] for x in w["instances"]):
 c=copy.deepcopy(config);c["process"]["user"]={"uid":1000,"gid":1000}
 c["linux"]["uidMappings"].append(dict(containerID=1000,hostID=u+n,size=1))
 c["linux"]["gidMappings"].append(dict(containerID=1000,hostID=g+n,size=1))
 f=p/("config-"+str(n)+".json");raw=json.dumps(c).encode();f.write_bytes(raw)
 instances.append(dict(id=i["id"],manifestSize=size,configFile=str(f),configSHA256=pin(raw),entrypointSHA256=entry,whiteouts=False))
admission=dict(planSHA256=plan["planSHA256"],instances=instances)
if sys.argv[3]=="true":
 admission["supervisorPolicy"]=dict(maxAttempts=2,cooldownSeconds=20)
if sys.argv[2]=="--health-order":
 admission["dependencyHealthHelperSHA256"]="sha256:09ea3a612a16b59c04aa55d894a1e868deaddb8a6a9927c4f1993827a3554de1" if os.environ.get("GC_VPS_STACK_WORKSPACE") else "sha256:3354ee6a84a0c7b0a7d99fbe33333bc8e22749a29301fe5ffbfb99cc660271f2"
raw=json.dumps(admission).encode();(p/"admission.json").write_bytes(raw);(p/"admission.pin").write_text(pin(raw))
PY
pin="$(cat "$workspace/admission.pin")"
if "$native_workloads"; then
 python3 -I -B "$workspace/native-batch-workloads.py" "$gc" "$workspace"
 exit 0
fi
if "$native_profile"; then
 python3 -I - "$gc" "$workspace" "$pin" <<'PYNATIVE'
import hashlib,json,os,pathlib,select,subprocess,sys
gc,w,pin=sys.argv[1:];w=pathlib.Path(w)
bad="sha256:"+"0"*64
def run(*args,success=True):
    r=subprocess.run([gc,*map(str,args)],capture_output=True,timeout=95)
    assert (r.returncode==0)==success,(args,r.stderr.decode(errors="replace"))
    return json.loads(r.stdout) if r.stdout else None
def start(label,success=True,crash=False,wrong_ack=False,crash_receipt=False):
    obs=[]
    with open(w/("observer-"+label+".ndjson"),"xb") as evidence:
        with subprocess.Popen([gc,"native","start",str(w),pin,"--confirm-local"],
                              stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE) as child:
            final=None
            try:
                while True:
                    assert select.select([child.stdout],[],[],95)[0], "observer deadline"
                    line=child.stdout.readline(4096)
                    if not line:break
                    event=json.loads(line)
                    if event["type"]=="result":final=event["report"];break
                    assert event["type"]=="evidence" and event["pin"].startswith("sha256:")
                    assert pathlib.Path(event["session"]).parent==w/"sessions"
                    obs.append(event)
                    evidence.write(line);evidence.flush();os.fsync(evidence.fileno())
                    if crash and event["phase"]=="completed-wave":
                        assert event["wave"]==1 and len(obs)==2
                        child.kill();assert child.wait(timeout=10)==-9
                        return obs
                    if crash_receipt and event["phase"]=="receipt":
                        assert len(obs)==4
                        child.kill();assert child.wait(timeout=10)==-9
                        return obs
                    child.stdin.write(((bad if wrong_ack else event["pin"])+"\n").encode())
                    child.stdin.flush()
                child.stdin.close()
                code=child.wait(timeout=10)
                assert (code==0)==success,(label,child.stderr.read().decode(errors="replace"))
                return final,obs
            finally:
                if child.poll() is None:child.kill();child.wait(timeout=10)
def vacant():
    assert not (w/"sessions/active-session").exists()
    assert not list((w/"leases").glob("lease-*.json"))
def census():
    return {str(p.relative_to(w)):hashlib.sha256(p.read_bytes()).hexdigest()
            for p in (w/"store").rglob("*") if p.is_file()}
before=census()
run("native","import",w,"layer",bad,(w/"layer").stat().st_size,"--confirm-local",success=False)
assert census()==before
run("native","start",w,bad,"--confirm-local",success=False);vacant()
run("stack","start-local",success=False)
run("oci","create",success=False)
# A wrong acknowledgement prevents launch and retains only prelaunch evidence.
_,obs=start("wrong-ack",success=False,wrong_ack=True)
assert len(obs)==1 and obs[0]["phase"]=="prelaunch"
s=pathlib.Path(obs[0]["session"]).name
run("native","cancel-prelaunch",w,s,bad,"--confirm-local",success=False)
run("native","review-prelaunch",w,s,obs[0]["pin"])
run("native","cancel-prelaunch",w,s,obs[0]["pin"],"--confirm-local");vacant()
# Actual public entrypoint controller kill while blocked on first completed wave.
obs=start("crash",crash=True)
s=pathlib.Path(obs[0]["session"]).name
pre,wave=obs[0]["pin"],obs[1]["pin"]
r=run("native","review-partial",w,s,pin,pre,wave)
assert r["evidenceVerified"] and r["boundRunning"]==2 and r["completedWaves"]==1
run("native","rollback-partial",w,s,pin,pre,bad,"--confirm-local",success=False)
r=run("native","rollback-partial",w,s,pin,pre,wave,"--confirm-local")
assert r["cleanupVerified"] and r["reservationReleased"] and not r["recoveryReviewRequired"]
vacant();assert census()==before
run("native","rollback-partial",w,s,pin,pre,wave,"--confirm-local",success=False)
print("NATIVE_PROFILE_PUBLIC_CONTROLLER_CRASH_RECOVERY_PASS")
r,obs=start("normal")
(w/"native-start.json").write_text(json.dumps(r))
assert [o["phase"] for o in obs]==["prelaunch","completed-wave","completed-wave","receipt"]
assert r["allRunningObserved"] and r["allDelegatedEvidenceObserved"] and r["prepared"]==3
assert r["persistent"] and not r["deploymentAuthorized"] and not r["mipsAuthorizationVerified"]
s=pathlib.Path(r["sessionDirectory"]);receipt=r["receiptSHA256"]
assert s.parent==w/"sessions" and receipt==obs[-1]["pin"]
_,dup=start("duplicate",success=False);assert not dup
run("native","stop",w,s.name,bad,"--confirm-local",success=False)
r=run("native","status",w,s.name,receipt)
assert r["running"]==3 and r["bindingsObserved"] and not r["recoveryReviewRequired"]
if os.environ.get("GC_NATIVE_EXPECTED_VERSION")=="0.2.0-dev":
    expected={"scope":"native-receipt-bound-development-preview","readOnly":True,
              "expected":3,"running":3,"stopped":0,"bindingsObserved":True,
              "atomicSnapshot":False,"identityIntegrationVerified":False,"deploymentAuthorized":False}
    assert run("native","observe",w,s.name,receipt)==expected
    assert run("native","observe",w,s.name,bad,success=False) is None
    (w/"native-observation.json").write_text(json.dumps(expected))
    print("NATIVE_RECEIPT_BOUND_OBSERVATION_PASS")
r=run("native","stop",w,s.name,receipt,"--confirm-local")
(w/"native-stop.json").write_text(json.dumps(r))
assert r["cleanupVerified"] and not r["recoveryReviewRequired"]
vacant();assert census()==before
run("native","stop",w,s.name,receipt,"--confirm-local",success=False)
print("NATIVE_PROFILE_LIFECYCLE_AND_REFUSALS_PASS")
# Kill the real public start controller after the original final receipt is
# durable, before it records the final running event. Do not edit evidence.
obs=start("receipt-crash",crash_receipt=True)
s=pathlib.Path(obs[-1]["session"]).name;receipt=obs[-1]["pin"]
run("native","status",w,s,receipt,success=False)
if os.environ.get("GC_NATIVE_EXPECTED_VERSION")=="0.2.0-dev":
    assert run("native","observe",w,s,receipt,success=False) is None
    print("NATIVE_UNFINISHED_RECEIPT_OBSERVATION_REFUSED")
run("native","review-start",w,s,bad,success=False)
r=run("native","review-start",w,s,receipt)
assert r["startFinalizationChecksPassed"] and r["running"]==3 and r["recoveryReviewRequired"] and r["readOnly"]
r=run("native","finalize-start",w,s,receipt,"--confirm-local")
assert r["startFinalized"] and r["running"]==3 and not r["recoveryReviewRequired"]
run("native","finalize-start",w,s,receipt,"--confirm-local",success=False)
print("NATIVE_PROFILE_ORIGINAL_RECEIPT_FINALIZATION_PASS")

def stop_crash(label,phase,s,receipt):
    events=[]
    with open(w/("observer-"+label+".ndjson"),"xb") as evidence:
        with subprocess.Popen([gc,"native","stop",str(w),s,receipt,"--confirm-local","--observe"],
                              stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE) as child:
            try:
                while True:
                    assert select.select([child.stdout],[],[],95)[0],"stop observer deadline"
                    line=child.stdout.readline(4096);assert line,child.stderr.read().decode(errors="replace")
                    event=json.loads(line)
                    assert event["type"]=="evidence" and event["pin"]==receipt
                    assert pathlib.Path(event["session"])==w/"sessions"/s
                    events.append(event["phase"])
                    evidence.write(line);evidence.flush();os.fsync(evidence.fileno())
                    if event["phase"]==phase:
                        child.kill();assert child.wait(timeout=10)==-9
                        return events
                    child.stdin.write((receipt+"\n").encode());child.stdin.flush()
            finally:
                if child.poll() is None:child.kill();child.wait(timeout=10)
run("native","review-stop",w,s,receipt,success=False)
assert stop_crash("stop-wave-crash","completed-stop-wave",s,receipt)==["stop-intent","completed-stop-wave"]
run("native","stop",w,s,receipt,"--confirm-local",success=False)
run("native","review-stop",w,s,bad,success=False)
r=run("native","review-stop",w,s,receipt)
assert r["readOnly"] and r["stopResumeChecksPassed"] and r["running"]==2 and r["missingProcessAbsent"]==1 and r["recoveryReviewRequired"]
r=run("native","resume-stop",w,s,receipt,"--confirm-local")
assert r["cleanupVerified"] and not r["recoveryReviewRequired"] and r["missingProcessAbsent"]==1
vacant();assert census()==before
run("native","resume-stop",w,s,receipt,"--confirm-local",success=False)
print("NATIVE_PROFILE_INTERRUPTED_STOP_RESUME_PASS")
r,obs=start("terminal-start");s=pathlib.Path(r["sessionDirectory"]).name;receipt=obs[-1]["pin"]
run("native","review-cleanup",w,s,receipt,success=False)
assert stop_crash("terminal-crash","terminal-cleanup",s,receipt)==["stop-intent","completed-stop-wave","completed-stop-wave","terminal-cleanup"]
run("native","review-cleanup",w,s,bad,success=False)
r=run("native","review-cleanup",w,s,receipt)
assert r["readOnly"] and r["terminalCleanupChecksPassed"] and r["missingProcessAbsent"]==3 and r["recoveryReviewRequired"]
assert (w/"sessions/active-session").exists() and list((w/"leases").glob("lease-*.json"))
r=run("native","release-cleanup",w,s,receipt,"--confirm-local")
assert r["cleanupVerified"] and not r["recoveryReviewRequired"]
vacant();assert census()==before
run("native","release-cleanup",w,s,receipt,"--confirm-local",success=False)
print("NATIVE_PROFILE_TERMINAL_CLEANUP_RECOVERY_PASS")
PYNATIVE
 exit 0
fi
if [[ "$partial_rollback" == true ]];then
 sha256sum -c SHA256SUMS
 find "$workspace/store" -type f -print0 | sort -z | xargs -0 sha256sum > "$workspace/store-before.sha"
 GC_LIVE_PARTIAL_ROLLBACK="$workspace" "$workspace/partial-test" -test.run '^TestLivePartialLaunchRollback$' -test.v -test.timeout=65s
 test ! -e "$workspace/sessions/active-session"
 test -z "$(find "$workspace/leases" -name 'lease-*.json' -print -quit)"
 find "$workspace/store" -type f -print0 | sort -z | xargs -0 sha256sum > "$workspace/store-after.sha"
 cmp "$workspace/store-before.sha" "$workspace/store-after.sha"
 echo NATIVE_PARTIAL_ROLLBACK_CANARY_PASS
 exit 0
fi
if [[ "$catalog_lifecycle" == true ]];then
 python3 -I - "$workspace" <<'PYCATALOG'
import json,pathlib,sys,hashlib
p=pathlib.Path(sys.argv[1]);s=json.loads((p/"stack.json").read_text())
raw=json.dumps(dict(apiVersion=s["apiVersion"],kind="ApplicationCatalog",applications=[s])).encode()
(p/"catalog.json").write_bytes(raw)
(p/"catalog.pin").write_text("sha256:"+hashlib.sha256(raw).hexdigest())
PYCATALOG
 catpin="$(cat "$workspace/catalog.pin")"
 app="$(python3 -c 'import json,sys;print(json.load(sys.stdin)["metadata"]["name"])' < "$workspace/stack.json")"
 "$gc" application catalog "$workspace/catalog.json" "$catpin" | python3 -c 'import json,sys;r=json.load(sys.stdin);assert len(r["applications"])==1 and r["applications"][0]["instances"]==3 and not r["deploymentAuthorized"]'
 installpin="$("$gc" application install-plan "$workspace/catalog.json" "$catpin" "$app" | python3 -c 'import json,sys;print(json.load(sys.stdin)["operationSHA256"])')"
 removepin="$("$gc" application uninstall-plan "$workspace/catalog.json" "$catpin" "$app" | python3 -c 'import json,sys;r=json.load(sys.stdin);assert not r["deletesPersistentData"];print(r["operationSHA256"])')"
 # Whole regular file image store byte census; no persistent mount asserted.
 find "$workspace/store" -type f -print0 | sort -z | xargs -0 sha256sum > "$workspace/store-before.sha"
 if "$gc" application install-local "$workspace/catalog.json" "$catpin" "$app" "$removepin" "$workspace/admission.json" "$pin" "$workspace/store" "$workspace/sessions" "$workspace/leases" --experimental;then exit 1;fi
 test ! -e "$workspace/sessions/active-session"
 if [[ "$catalog_auth" == true ]];then
 python3 -I - "$gc" "$workspace" "$catpin" "$app" "$installpin" "$removepin" "$pin" <<'PYAUTH'
import hashlib,http.client,json,os,pathlib,select,ssl,subprocess,sys
gc,w,catpin,app,installpin,removepin,admissionpin=sys.argv[1:]
w=pathlib.Path(w);keys=w/"grant-credentials";keys.mkdir(mode=0o700)
openssl="/usr/bin/openssl"
assert pathlib.Path(openssl).stat().st_uid==0
def run(*a):return subprocess.check_output([openssl,*a],cwd=keys,stderr=subprocess.DEVNULL,timeout=10)
run("req","-new","-x509","-newkey","ec","-pkeyopt","ec_paramgen_curve:prime256v1","-nodes","-keyout","ca.key","-out","ca.pem","-days","1","-subj","/CN=GC isolated lifecycle CA","-addext","basicConstraints=critical,CA:TRUE","-addext","keyUsage=critical,keyCertSign,cRLSign")
for i,kind in enumerate(("server","client","other")):
 run("req","-new","-newkey","ec","-pkeyopt","ec_paramgen_curve:prime256v1","-nodes","-keyout",kind+".key","-out",kind+".csr","-subj","/CN="+kind)
 ext=keys/(kind+".ext")
 ext.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage="+("serverAuth\nsubjectAltName=IP:127.0.0.1\n" if kind=="server" else "clientAuth\n"))
 run("x509","-req","-in",kind+".csr","-CA","ca.pem","-CAkey","ca.key","-set_serial",str(i+10),"-days","1","-extfile",ext.name,"-out",kind+".pem")
def digest(b):return "sha256:"+hashlib.sha256(b).hexdigest()
clientpin=digest(run("x509","-in","client.pem","-outform","DER"))
def execute(action,op,source,target):
 g=dict(version=1,action=action,catalog=str(w/"catalog.json"),catalogSHA256=catpin,application=app,operationSHA256=op,admission=str(w/"admission.json"),admissionSHA256=admissionpin,storeOrSession=source,parentOrReceipt=target,mapping=str(w/"leases"),clientSHA256=clientpin,bootSHA256=digest(pathlib.Path("/proc/sys/kernel/random/boot_id").read_bytes()),cgroupSHA256=digest(pathlib.Path("/proc/self/cgroup").read_bytes()))
 path=w/("grant-"+action+".json");raw=json.dumps(g,separators=(",",":")).encode();path.write_bytes(raw)
 pin=digest(raw);intent=w/("grant-"+pin[7:]+"-intent");result=w/("grant-"+pin[7:]+"-result.json")
 cmd=[gc,"serve-catalog-tls-preview",str(keys/"server.pem"),str(keys/"server.key"),str(keys/"ca.pem"),clientpin,str(path),pin,"0","--experimental"]
 def invoke(replay=False):
  with subprocess.Popen(cmd,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True) as p:
   try:
    assert select.select([p.stdout],[],[],8)[0]
    ready=json.loads(p.stdout.readline());host,port=ready["listen"].split(":");assert host=="127.0.0.1" and ready["stagingOnly"] and not ready["deploymentAuthorized"]
    def request(cert,grant=pin,method="POST",origin=False):
     ctx=ssl.create_default_context(cafile=str(keys/"ca.pem"));ctx.minimum_version=ssl.TLSVersion.TLSv1_3
     if cert:ctx.load_cert_chain(str(keys/(cert+".pem")),str(keys/(cert+".key")))
     conn=http.client.HTTPSConnection(host,int(port),context=ctx,timeout=95)
     try:
      h={"X-GoreeCloud-Grant":grant}
      if origin:h["Origin"]="https://other.invalid"
      conn.request(method,"/v1/catalog-operation",headers=h)
      r=conn.getresponse();return r.status,r.read(2048)
     finally:conn.close()
    if not replay:
     for cert in (None,"other"):
      try:request(cert)
      except (ssl.SSLError,ConnectionResetError,BrokenPipeError,http.client.RemoteDisconnected):pass
      else:raise AssertionError("unadmitted certificate")
     assert request("client","sha256:"+"0"*64)[0]==403
     assert request("client",method="GET")[0]==403
     assert request("client",origin=True)[0]==403
     assert not intent.exists() and not result.exists()
     status,b=request("client");assert status==200 and json.loads(b)==dict(completed=True,recoveryReviewRequired=False,deploymentAuthorized=False)
     assert request("client")[0]==409
    else:
     assert request("client")[0]==409
   finally:
    if p.poll() is None:p.terminate();p.wait(timeout=10)
   assert p.returncode==0
 def review():
  return json.loads(subprocess.check_output([gc,"application","review-grant",str(path),pin],timeout=8))
 assert review()==dict(readOnly=True,intentPresent=False,resultPresent=False,recordedCompleted=False,recoveryReviewRequired=False,liveStateVerified=False,replayAuthorized=False)
 invoke()
 assert review()==dict(readOnly=True,intentPresent=True,resultPresent=True,recordedCompleted=True,recoveryReviewRequired=False,liveStateVerified=False,replayAuthorized=False)
 before=(intent.read_bytes(),result.read_bytes())
 assert before[0]==(pin+"\n").encode()
 assert all(f.stat().st_mode&0o777==0o600 for f in (intent,result))
 invoke(True)
 assert before==(intent.read_bytes(),result.read_bytes())
 # Simulate a lost result in this synthetic fixture only; retain the exact
 # original separately. Intent alone must refuse replay and demand review.
 saved=result.with_name(result.name+".fixture-saved")
 result.rename(saved)
 assert review()==dict(readOnly=True,intentPresent=True,resultPresent=False,recordedCompleted=False,recoveryReviewRequired=True,liveStateVerified=False,replayAuthorized=False)
 invoke(True)
 assert not result.exists() and intent.read_bytes()==before[0]
 saved.rename(result)
 assert before==(intent.read_bytes(),result.read_bytes())
 print("CATALOG_GRANT_INTENT_ONLY_REVIEW_PASS")
 record=json.loads(before[1]);assert record["grantSHA256"]==pin and record["outcome"]["completed"]
 return record["report"]
r=execute("install",installpin,str(w/"store"),str(w/"sessions"))
assert r["allRunningObserved"] and r["allDelegatedEvidenceObserved"]
status=json.loads(subprocess.check_output([gc,"stack","status-local",r["sessionDirectory"],r["receiptSHA256"]]))
assert status["running"]==3 and status["bindingsObserved"]
z=execute("uninstall",removepin,r["sessionDirectory"],r["receiptSHA256"])
assert z["cleanupVerified"] and not z["recoveryReviewRequired"]
print("AUTHENTICATED_CATALOG_INSTALL_UNINSTALL_REPLAY_PASS")
# Remove only disposable, exact generated test credential files.
for f in keys.iterdir():
 assert f.is_file() and not f.is_symlink() and f.parent==keys
 f.unlink()
keys.rmdir()
PYAUTH
 test ! -e "$workspace/sessions/active-session"
 test -z "$(find "$workspace/leases" -name 'lease-*.json' -print -quit)"
 find "$workspace/store" -type f -print0 | sort -z | xargs -0 sha256sum > "$workspace/store-after.sha"
 cmp "$workspace/store-before.sha" "$workspace/store-after.sha"
 echo CATALOG_LOCAL_INSTALL_UNINSTALL_PASS
 exit 0

 fi
 "$gc" application install-local "$workspace/catalog.json" "$catpin" "$app" "$installpin" "$workspace/admission.json" "$pin" "$workspace/store" "$workspace/sessions" "$workspace/leases" --experimental > "$workspace/catalog-installed.json"
 mapfile -t result < <(python3 -c 'import json,sys;r=json.load(sys.stdin);assert r["allRunningObserved"] and r["allDelegatedEvidenceObserved"] and not r["deploymentAuthorized"];print(r["sessionDirectory"]);print(r["receiptSHA256"])' < "$workspace/catalog-installed.json")
 session="${result[0]}";receipt="${result[1]}"
 python3 -I - "$workspace/catalog-installed.json" "$session" <<'PYCHECKPOINT'
import hashlib,json,pathlib,sys,stat
report=json.loads(pathlib.Path(sys.argv[1]).read_text());session=pathlib.Path(sys.argv[2]);pins=report["launchCheckpointSHA256"]
def pin(data):return "sha256:"+hashlib.sha256(data).hexdigest()
assert len(pins)==report["completedWaves"]==2
initial=pin((session/"receipt.json").read_bytes());prelaunch=pin((session/"prelaunch.json").read_bytes());assert prelaunch==report["prelaunchSHA256"]
bindings={};previous=None
for i,expected in enumerate(pins,1):
 f=session/f"launch-wave-{i}.json";assert stat.S_IMODE(f.stat().st_mode)==0o600 and not f.is_symlink();raw=f.read_bytes();r=json.loads(raw)
 assert pin(raw)==expected and r["version"]==1 and r["wave"]==i-1 and r["prelaunchSHA256"]==prelaunch and r["initialReceiptSHA256"]==initial and r.get("previousSHA256")==previous
 assert not set(bindings)&set(r["bindings"]);bindings.update(r["bindings"]);previous=expected
final=(session/"local-receipt.json").read_bytes();assert pin(final)==report["receiptSHA256"] and json.loads(final)["bindings"]==bindings and len(bindings)==3
print("DURABLE_LAUNCH_WAVE_BINDINGS_PASS")
PYCHECKPOINT
 if "$gc" application install-local "$workspace/catalog.json" "$catpin" "$app" "$installpin" "$workspace/admission.json" "$pin" "$workspace/store" "$workspace/sessions" "$workspace/leases" --experimental;then exit 1;fi
 if "$gc" application uninstall-local "$workspace/catalog.json" "$catpin" "$app" "$installpin" "$workspace/admission.json" "$pin" "$session" "$receipt" "$workspace/leases" --experimental;then exit 1;fi
 if "$gc" application uninstall-local "$workspace/catalog.json" "$catpin" "$app" "$removepin" "$workspace/admission.json" "$pin" "$session" "$receipt" "$workspace/other-sessions" --experimental;then exit 1;fi
 test ! -e "$session/stop-intent"
 "$gc" stack status-local "$session" "$receipt" | python3 -c 'import json,sys;r=json.load(sys.stdin);assert r["running"]==3 and r["bindingsObserved"]'
 "$gc" application uninstall-local "$workspace/catalog.json" "$catpin" "$app" "$removepin" "$workspace/admission.json" "$pin" "$session" "$receipt" "$workspace/leases" --experimental | python3 -c 'import json,sys;r=json.load(sys.stdin);assert r["cleanupVerified"] and not r["recoveryReviewRequired"]'
 test ! -e "$workspace/sessions/active-session"
 test -z "$(find "$workspace/leases" -name 'lease-*.json' -print -quit)"
 find "$workspace/store" -type f -print0 | sort -z | xargs -0 sha256sum > "$workspace/store-after.sha"
 cmp "$workspace/store-before.sha" "$workspace/store-after.sha"
 echo CATALOG_LOCAL_INSTALL_UNINSTALL_PASS
 exit 0
fi

"$gc" stack review-exercise "$workspace/stack.json" "$workspace/admission.json" "$pin" | python3 -c 'import json,sys;r=json.load(sys.stdin);assert r["instances"]==3 and r["waves"]==2 and r["readOnly"] and not r["deploymentAuthorized"]'
if "$gc" stack exercise "$workspace/stack.json" "$workspace/admission.json" "sha256:$(printf '%064d' 0)" "$workspace/store" "$workspace/sessions" --experimental;then exit 1;fi
test -z "$(find "$workspace/sessions" -mindepth 1 -maxdepth 1 -print -quit)"
if [[ "${2:-}" == --health-order ]];then
 python3 - "$workspace" <<'PYBADHELPER'
import pathlib,json,hashlib,sys
p=pathlib.Path(sys.argv[1]);a=json.loads((p/"admission.json").read_text());a["dependencyHealthHelperSHA256"]="sha256:"+"0"*64
raw=json.dumps(a).encode();(p/"bad-helper.json").write_bytes(raw);(p/"bad-helper.pin").write_text("sha256:"+hashlib.sha256(raw).hexdigest())
PYBADHELPER
 if "$gc" stack exercise "$workspace/stack.json" "$workspace/bad-helper.json" "$(cat "$workspace/bad-helper.pin")" "$workspace/store" "$workspace/sessions" --experimental;then exit 1;fi
 if "$gc" stack start-local "$workspace/stack.json" "$workspace/bad-helper.json" "$(cat "$workspace/bad-helper.pin")" "$workspace/store" "$workspace/sessions" "$workspace/leases" --experimental;then exit 1;fi
 test -z "$(find "$workspace/sessions" -mindepth 1 -maxdepth 1 -print -quit)"
fi
if [[ "$persistent_health" == true ]];then
 python3 -I - "$gc" "$workspace" "$pin" <<'PYHEALTH'
import hashlib,json,pathlib,subprocess,sys
exe,w,pin=sys.argv[1:];w=pathlib.Path(w)
def run(*a,success=True):
 r=subprocess.run([exe,*map(str,a)],capture_output=True,text=True,timeout=45)
 assert (r.returncode==0)==success,(a,r.returncode,r.stderr)
 return json.loads(r.stdout) if r.stdout else None
def sha(b):return "sha256:"+hashlib.sha256(b).hexdigest()
def census():return {str(f.relative_to(w/'store')):sha(f.read_bytes()) for f in (w/'store').rglob('*') if f.is_file()}
def vacant():
 assert not (w/'sessions/active-session').exists() and not list((w/'leases').glob('lease-*.json'))
start=['stack','start-local',w/'stack.json',w/'admission.json',pin,w/'store',w/'sessions',w/'leases','--experimental']
before=census();r=run(*start);(w/'health-start.json').write_text(json.dumps(r));assert r['allRunningObserved'] and r['dependencyHealthVerified'] and r['dependencyHealthChecks']==2 and r['dependencyHealthNegativeResponses']==2 and r['completedWaves']==2 and not r['deploymentAuthorized']
session=pathlib.Path(r['sessionDirectory']);receipt=r['receiptSHA256'];raw=(session/'local-receipt.json').read_bytes();rec=json.loads(raw);assert sha(raw)==receipt and len(rec['healthWaves'])==2 and len(rec['healthWaves'][1])==2
log=[json.loads(x) for x in (session/'events.ndjson').read_text().splitlines()];assert next(i for i,x in enumerate(log) if x['phase']=='dependency-health-observed')<next(i for i,x in enumerate(log) if x['phase']=='create-intent' and x.get('wave',0)==1)
r=run('stack','status-local',session,receipt);assert r['running']==3 and r['bindingsObserved']
r=run('stack','stop-local',session,receipt,'--experimental');assert r['cleanupVerified'] and not r['recoveryReviewRequired'];vacant();assert census()==before
print('PERSISTENT_BOUND_HEALTH_START_STOP_PASS',flush=True)
# Wrong expected body must not create the dependent; use a new pinned plan.
s=json.loads((w/'stack.json').read_bytes());s['services'][0]['httpHealth']['bodySHA256']=sha(b'never returned');bad=w/'bad-health-stack.json';bad.write_text(json.dumps(s));plan=run('stack','instance-plan',bad);a=json.loads((w/'admission.json').read_bytes());a['planSHA256']=plan['planSHA256'];ad=w/'bad-health-admission.json';ad.write_text(json.dumps(a));ap=sha(ad.read_bytes())
r=run('stack','start-local',bad,ad,ap,w/'store',w/'sessions',w/'leases','--experimental',success=False);(w/'health-failed.json').write_text(json.dumps(r));assert r['completedWaves']==1 and r['dependencyHealthNegativeResponses']==3 and not r['dependencyHealthVerified'] and r['recoveryReviewRequired'] and not r.get('receiptSHA256')
session=pathlib.Path(r['sessionDirectory']);pre=r['prelaunchSHA256'];pins=r['launchCheckpointSHA256'];assert len(pins)==1
args=[bad,ad,ap,session,pre,*pins];r=run('stack','review-partial-launch',*args);assert r['boundRunning']==2 and r['completedWaves']==1 and r['evidenceVerified'] and r['readOnly']
r=run('stack','rollback-partial-launch',*args,'--experimental');assert r['cleanupVerified'] and r['reservationReleased'] and not r['recoveryReviewRequired'];vacant();assert census()==before
print('PERSISTENT_HEALTH_REFUSAL_ROLLBACK_PASS',flush=True)
PYHEALTH
 exit 0
fi
if [[ "${2:-}" == --prelaunch-failure ]];then
 # Induce a genuine pinned configuration preparation failure, before launch.
 cp "$workspace/config-0.json" "$workspace/config-0.saved"
 printf '\n' >> "$workspace/config-0.json"
 if "$gc" stack start-local "$workspace/stack.json" "$workspace/admission.json" "$pin" "$workspace/store" "$workspace/sessions" "$workspace/leases" --experimental > "$workspace/failed.json";then exit 1;fi
 mapfile -t failed < <(python3 - "$workspace/failed.json" <<'PYFAIL'
import json,sys
r=json.load(open(sys.argv[1]));assert r["persistent"] and r["recoveryReviewRequired"] and r["completedWaves"]==0
print(r["sessionDirectory"]);print(r["prelaunchSHA256"])
PYFAIL
 )
 session="${failed[0]}";prepin="${failed[1]}"
 test -f "$workspace/sessions/active-session"
 if "$gc" stack cancel-prelaunch "$session" "sha256:$(printf '%064d' 0)" --experimental;then exit 1;fi
 "$gc" stack review-prelaunch "$session" "$prepin" | python3 -c 'import json,sys;r=json.load(sys.stdin);assert r["readOnly"] and r["emptyInventoryObserved"] and r["noLaunchIntentObserved"] and not r["reservationReleased"]'
 "$gc" stack cancel-prelaunch "$session" "$prepin" --experimental | python3 -c 'import json,sys;r=json.load(sys.stdin);assert r["reservationReleased"] and not r["recoveryReviewRequired"]'
 test -f "$session/prelaunch-cancelled";test ! -e "$workspace/sessions/active-session"
 mv "$workspace/config-0.saved" "$workspace/config-0.json"
 "$gc" stack start-local "$workspace/stack.json" "$workspace/admission.json" "$pin" "$workspace/store" "$workspace/sessions" "$workspace/leases" --experimental > "$workspace/restarted.json"
 mapfile -t restarted < <(python3 - "$workspace/restarted.json" <<'PYRESTART'
import json,sys
r=json.load(open(sys.argv[1]));assert r["allRunningObserved"];print(r["sessionDirectory"]);print(r["receiptSHA256"]);print(r["prelaunchSHA256"])
PYRESTART
 )
 if "$gc" stack cancel-prelaunch "${restarted[0]}" "${restarted[2]}" --experimental;then exit 1;fi
 "$gc" stack stop-local "${restarted[0]}" "${restarted[1]}" --experimental | python3 -c 'import json,sys;assert json.load(sys.stdin)["cleanupVerified"]'
 echo PRELAUNCH_FAILURE_RECOVERY_PASS
 exit 0
fi
if [[ "${2:-}" == --persistent || "${2:-}" == --persistent-soak || "${2:-}" == --natural-exit || "${2:-}" == --interrupted-stop || "${2:-}" == --terminal-cleanup || "${2:-}" == --abrupt-guest || "${2:-}" == --replacement-rollback || "${2:-}" == --running-replacement-rollback || "${2:-}" == --native-restart || "${2:-}" == --supervised-restart || "${2:-}" == --active-health ]];then
 "$gc" stack start-local "$workspace/stack.json" "$workspace/admission.json" "$pin" "$workspace/store" "$workspace/sessions" "$workspace/leases" --experimental > "$workspace/local.json"
 mapfile -t values < <(python3 - "$workspace/local.json" <<'PYLOCAL'
import json,sys
r=json.load(open(sys.argv[1]));assert r["persistent"] and r["allDelegatedEvidenceObserved"] and r["completedWaves"]==2 and not r["cleanupVerified"] and not r["deploymentAuthorized"]
print(r["sessionDirectory"]);print(r["receiptSHA256"])
PYLOCAL
 )
 session="${values[0]}";receipt="${values[1]}"
 "$gc" stack status-local "$session" "$receipt" | python3 -c 'import json,sys;r=json.load(sys.stdin);assert r["running"]==3 and r["bindingsObserved"] and not r["recoveryReviewRequired"]'
 "$gc" stack watch-local "$session" "$receipt" 2 1 | python3 -c 'import json,sys;r=[json.loads(l) for l in sys.stdin];assert len(r)==2 and all(s["allRunningObserved"] and s["bindingsObserved"] and not s["healthVerified"] and not s["autoRestart"] for s in r)'
 if "$gc" stack watch-local "$session" "$receipt" 31 1;then exit 1;fi
 echo RECEIPT_BOUND_WATCH_PASS
 "$gc" stack review-network-local "$session" "$receipt" | python3 -c 'import json,sys;r=json.load(sys.stdin);assert r["readOnly"] and r["networkObservationComplete"] and r["distinctNetworkNamespacesObserved"]==3 and r["networkInterfacesObserved"]==3 and r["loopbackOnlyInstances"]==3 and r["bindingsObserved"] and not r["networkEnforced"] and not r["deploymentAuthorized"]'
 echo RECEIPT_BOUND_NETWORK_OBSERVATION_PASS
 python3 - "$workspace" <<'PYPOLICY'
import json,pathlib,sys
p=pathlib.Path(sys.argv[1]);plan=json.loads((p/"plan.json").read_text())
(p/"network-policy.json").write_text(json.dumps(dict(apiVersion="goreecloud.containers/v1alpha1",kind="ServiceNetworkPolicy",stackSHA256=plan["specSHA256"],rules=[{"from":"api","to":"db","protocol":"tcp","port":5432}])))
PYPOLICY
 policy_pin="sha256:$(sha256sum "$workspace/network-policy.json" | cut -d' ' -f1)"
 "$gc" stack review-network-policy-local "$workspace/stack.json" "$workspace/network-policy.json" "$policy_pin" "$session" "$receipt" | python3 -c 'import json,sys;r=json.load(sys.stdin);assert r["networkPolicyMatched"] and r["proposedConnections"]==2 and r["networkObservationComplete"] and not r["networkEnforced"] and not r["deploymentAuthorized"]'
 if "$gc" stack review-network-policy-local "$workspace/stack.json" "$workspace/network-policy.json" "sha256:$(printf '%064d' 0)" "$session" "$receipt";then exit 1;fi
 echo RECEIPT_BOUND_POLICY_MATCH_PASS
 netpin="$("$gc" stack network-plan "$workspace/stack.json" "$workspace/network-policy.json" "$policy_pin" | python3 -c 'import json,sys;print(json.load(sys.stdin)["networkPlanSHA256"])')"
 if "$gc" stack review-endpoints-local "$workspace/stack.json" "$workspace/network-policy.json" "$policy_pin" "$netpin" "$session" "$receipt" > "$workspace/endpoints-missing.json";then exit 1;fi
 python3 -c 'import json,sys;r=json.load(sys.stdin);assert r["endpointObservationComplete"] and r["proposedEndpoints"]==2 and r["missingListeningEndpoints"]==2 and not r["endpointAvailabilityVerified"] and r["recoveryReviewRequired"] and not r["networkEnforced"] and not r["deploymentAuthorized"]' < "$workspace/endpoints-missing.json"
 if "$gc" stack review-endpoints-local "$workspace/stack.json" "$workspace/network-policy.json" "$policy_pin" "sha256:$(printf '%064d' 0)" "$session" "$receipt" > /dev/null;then exit 1;fi
 echo POLICY_ENDPOINT_ABSENCE_PASS
 # Read-only host observation, no address or route changes. Choose a
 # bounded synthetic proposal outside the currently observed prefixes.
 discpin="$("$gc" stack discovery-plan "$workspace/stack.json" "$workspace/network-policy.json" "$policy_pin" "$netpin" | python3 -c 'import json,sys;print(json.load(sys.stdin)["discoverySHA256"])')"
 mapfile -t address_candidates < <(python3 -I - <<'PYADDR'
import ipaddress,json,subprocess
prefixes=[]
private=[]
for dev in json.loads(subprocess.check_output(["ip","-j","-4","address","show"],timeout=5)):
 for a in dev.get("addr_info",[]):
  n=ipaddress.ip_network(a["local"]+"/"+str(a["prefixlen"]),strict=False)
  prefixes.append(n)
  for block in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"):
   if ipaddress.ip_address(a["local"]) in ipaddress.ip_network(block):
    private.append(ipaddress.ip_network(a["local"]+"/28",strict=False))
for r in json.loads(subprocess.check_output(["ip","-j","-4","route","show","table","main"],timeout=5)):
 if r.get("dst","default")!="default":
  prefixes.append(ipaddress.ip_network(r["dst"],strict=False))
for candidate in ("10.99.0.0/28","10.231.0.0/28","172.30.240.0/28","192.168.249.0/28"):
 n=ipaddress.ip_network(candidate)
 if all(not n.overlaps(p) for p in prefixes):print(n);break
else:raise SystemExit("no isolated candidate in bounded test set")
if private:print(private[0])
PYADDR
)
 [[ "${#address_candidates[@]}" -ge 1 ]]
 cidr="${address_candidates[0]}"
 addrpin="$("$gc" stack dns-address-plan "$workspace/stack.json" "$workspace/network-policy.json" "$policy_pin" "$netpin" "$discpin" "$cidr" | python3 -c 'import json,sys;print(json.load(sys.stdin)["addressPlanSHA256"])')"
 "$gc" stack review-addresses-local "$workspace/stack.json" "$workspace/network-policy.json" "$policy_pin" "$netpin" "$discpin" "$cidr" "$addrpin" "$session" "$receipt" | python3 -c 'import json,sys;r=json.load(sys.stdin);assert r["readOnly"] and r["localIPv4OverlapObservationComplete"] and not r.get("localIPv4OverlapFound",False) and r["networkPolicyMatched"] and r["bindingsObserved"] and not r["deploymentAuthorized"] and not r["networkEnforced"]'
 if "$gc" stack review-addresses-local "$workspace/stack.json" "$workspace/network-policy.json" "$policy_pin" "$netpin" "$discpin" "$cidr" "sha256:$(printf '%064d' 0)" "$session" "$receipt" >/dev/null;then exit 1;fi
 echo LOCAL_ADDRESS_NO_OVERLAP_PASS
 if [[ "${#address_candidates[@]}" == 2 ]];then
  cidr="${address_candidates[1]}"
  addrpin="$("$gc" stack dns-address-plan "$workspace/stack.json" "$workspace/network-policy.json" "$policy_pin" "$netpin" "$discpin" "$cidr" | python3 -c 'import json,sys;print(json.load(sys.stdin)["addressPlanSHA256"])')"
  if "$gc" stack review-addresses-local "$workspace/stack.json" "$workspace/network-policy.json" "$policy_pin" "$netpin" "$discpin" "$cidr" "$addrpin" "$session" "$receipt" > "$workspace/overlap.json";then exit 1;fi
  python3 -c 'import json,sys;r=json.load(sys.stdin);assert r["localIPv4OverlapObservationComplete"] and r["localIPv4OverlapFound"] and r["recoveryReviewRequired"] and not r["networkEnforced"]' < "$workspace/overlap.json"
  echo LOCAL_ADDRESS_COLLISION_REFUSAL_PASS
 fi

 "$gc" stack review-confinement-local "$workspace/stack.json" "$session" "$receipt" | python3 -c 'import json,sys;r=json.load(sys.stdin);assert r["confinementObservationComplete"] and r["confinementInstancesObserved"]==3 and r["bindingsObserved"] and not r["healthVerified"] and not r["deploymentAuthorized"]'
 if "$gc" stack review-confinement-local "$workspace/stack.json" "$session" "sha256:$(printf '%064d' 0)" >/dev/null 2>&1;then exit 1;fi
 echo RECEIPT_BOUND_CONFINEMENT_PASS
 instance="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["startWaves"][0]["instances"][0]["id"])' "$workspace/plan.json")"
 if [[ "${2:-}" == --active-health ]];then
  python3 - "$workspace" <<'PYENDPOINT'
import json,pathlib,sys
p=pathlib.Path(sys.argv[1])
d=json.loads((p/"network-policy.json").read_text())
d["rules"][0]["port"]=15432
(p/"endpoint-policy.json").write_text(json.dumps(d))
PYENDPOINT
  endpoint_pin="sha256:$(sha256sum "$workspace/endpoint-policy.json" | cut -d' ' -f1)"
  endpoint_net="$("$gc" stack network-plan "$workspace/stack.json" "$workspace/endpoint-policy.json" "$endpoint_pin" | python3 -c 'import json,sys;print(json.load(sys.stdin)["networkPlanSHA256"])')"
  "$gc" stack review-endpoints-local "$workspace/stack.json" "$workspace/endpoint-policy.json" "$endpoint_pin" "$endpoint_net" "$session" "$receipt" | python3 -c 'import json,sys;r=json.load(sys.stdin);assert r["readOnly"] and r["endpointObservationComplete"] and r["proposedEndpoints"]==2 and r["observedListeningEndpoints"]==2 and r["missingListeningEndpoints"]==0 and r["endpointAvailabilityVerified"] and not r["recoveryReviewRequired"] and not r["networkEnforced"] and not r["deploymentAuthorized"] and not r["healthVerified"]'
  echo POLICY_ENDPOINT_AVAILABILITY_PASS
  if [[ -n "${GC_VPS_STACK_WORKSPACE:-}" ]];then
   helper="sha256:09ea3a612a16b59c04aa55d894a1e868deaddb8a6a9927c4f1993827a3554de1"
  else
   helper="sha256:3354ee6a84a0c7b0a7d99fbe33333bc8e22749a29301fe5ffbfb99cc660271f2"
  fi
  zero="sha256:$(printf '%064d' 0)"
  "$gc" stack review-listener-local "$session" "$receipt" "$instance" 15432 >/dev/null
  if "$gc" stack probe-health-local "$workspace/stack.json" "$session" "$receipt" "$instance" "$zero" --experimental;then exit 1;fi
  if "$gc" stack probe-health-local "$workspace/stack.json" "$session" "$zero" "$instance" "$helper" --experimental;then exit 1;fi
  python3 - "$workspace" <<'PYWRONG'
import json,pathlib,sys
p=pathlib.Path(sys.argv[1]);s=json.loads((p/"stack.json").read_text());s["services"][0]["httpHealth"]["port"]=15433
(p/"wrong-health.json").write_text(json.dumps(s))
PYWRONG
  if "$gc" stack probe-health-local "$workspace/wrong-health.json" "$session" "$receipt" "$instance" "$helper" --experimental;then exit 1;fi
  if "$gc" stack probe-health-local "$workspace/stack.json" "$session" "$receipt" "$instance" "$helper" --experimental > "$workspace/health-wrong.json";then exit 1;fi
  python3 -c 'import json,sys;r=json.load(sys.stdin);assert r["healthObservationComplete"] and not r["healthVerified"] and r["recoveryReviewRequired"]' < "$workspace/health-wrong.json"
  "$gc" stack probe-health-local "$workspace/stack.json" "$session" "$receipt" "$instance" "$helper" --experimental > "$workspace/health-ready.json"
  python3 -c 'import json,sys;r=json.load(sys.stdin);assert r["healthObservationComplete"] and r["healthVerified"] and not r["recoveryReviewRequired"] and not r["deploymentAuthorized"] and not r["readOnly"]' < "$workspace/health-ready.json"
  "$gc" stack stop-local "$session" "$receipt" --experimental | python3 -c 'import json,sys;assert json.load(sys.stdin)["cleanupVerified"]'
  test ! -e "$workspace/sessions/active-session"
  test -z "$(find "$workspace/leases" -name 'lease-*.json' -print -quit)"
  echo NATIVE_ACTIVE_HEALTH_PASS
  exit 0
 fi
 if "$gc" stack review-listener-local "$session" "$receipt" "$instance" 15432 > "$workspace/listener-absent.json";then exit 1;fi
 python3 -c 'import json,sys;r=json.load(sys.stdin);assert r["listenerObservationComplete"] and not r["loopbackListenerObserved"] and r["recoveryReviewRequired"] and not r["healthVerified"]' < "$workspace/listener-absent.json"
 echo RECEIPT_BOUND_ABSENT_LISTENER_PASS

 if [[ "${2:-}" == --abrupt-guest || "${2:-}" == --native-restart || "${2:-}" == --supervised-restart ]];then
  # Induce actual unexpected termination of just the first reverse-wave
  # synthetic guest. This fixture deliberately uses the already pinned
  # runc binary, never a host PID or an unrelated runtime root.
  if [[ "${2:-}" == --native-restart || "${2:-}" == --supervised-restart ]];then
   if "$gc" stack restart-failed-local "$workspace/stack.json" "$workspace/admission.json" "$pin" "$workspace/store" "$session" "$receipt" "$workspace/leases" --experimental;then exit 1;fi
   test ! -e "$session/stop-intent"
   if [[ "${2:-}" == --supervised-restart ]];then
    "$gc" stack supervise-local "$workspace/stack.json" "$workspace/admission.json" "$pin" "$workspace/store" "$session" "$receipt" "$workspace/leases" 2 2 1 --experimental | python3 -c 'import json,sys;r=json.load(sys.stdin);assert r["samples"]==2 and not r["restartAttempted"] and not r["recoveryReviewRequired"]'
    test ! -e "$session/stop-intent"
   fi
  fi
  fixture_id(){
   python3 - "$workspace" "$1" "$2" <<'PYABRUPT'
import hashlib,json,pathlib,re,sys,os
w,s,pin=sys.argv[1:]
w=pathlib.Path(w);s=pathlib.Path(s)
assert s.parent==w/"sessions" and re.fullmatch(r"stack-exercise-[0-9]+",s.name)
raw=(s/"local-receipt.json").read_bytes()
assert "sha256:"+hashlib.sha256(raw).hexdigest()==pin
r=json.loads(raw);assert len(r["bindings"])==3 and len(r["stopWaves"][0])==1
b=r["bindings"][r["stopWaves"][0][0]]
assert re.fullmatch(r"gc-ex-[a-f0-9]{40}",b["id"])
root=s/"runtime/goreecloud-containers";m=root/b["id"];st=m.lstat()
assert m.is_dir() and not m.is_symlink() and st.st_uid==os.getuid() and st.st_dev==b["metadataDevice"] and st.st_ino==b["metadataInode"]
assert pathlib.Path(b["bundle"]).parent==s/"bundles"
print(b["id"])
PYABRUPT
  }
  id="$(fixture_id "$session" "$receipt")"
  test ! -e "$session/stop-intent"
  if "$oom_restart";then
   python3 -I - "$session" "$receipt" "$id" "$runtime" <<'PYOOM'
import hashlib,json,os,pathlib,subprocess,sys,time
session,pin,id,runtime=sys.argv[1:]
s=pathlib.Path(session)
raw=(s/"local-receipt.json").read_bytes()
assert "sha256:"+hashlib.sha256(raw).hexdigest()==pin
r=json.loads(raw)
b=r["bindings"][r["stopWaves"][0][0]]
assert b["id"]==id and runtime in ("/usr/local/libexec/goreecloud-containers/runc","/usr/local/bin/runc")
root=s/"runtime/goreecloud-containers"
def state():
 return json.loads(subprocess.check_output([runtime,"--root",str(root),"state",id],timeout=5))
st=state(); pid=b["processPID"]
assert st["status"]=="running" and st["pid"]==pid and st["bundle"]==b["bundle"]
boot=pathlib.Path("/proc/sys/kernel/random/boot_id").read_bytes()
assert "sha256:"+hashlib.sha256(boot).hexdigest()==b["bootSHA256"]
proc=pathlib.Path("/proc")/str(pid)
gen=(proc/"stat").read_text().rsplit(")",1)[1].split()[19]
assert "sha256:"+hashlib.sha256(("goreecloud-process-v1\0"+boot.decode().strip()+"\0"+str(pid)+"\0"+gen).encode()).hexdigest()==b["processSHA256"]
def cgpath(proc):
 raw=(proc/"cgroup").read_text().strip()
 assert raw.startswith("0::/") and "\n" not in raw
 base=pathlib.Path("/sys/fs/cgroup"); p=base/raw[4:]
 assert p.resolve(strict=True)==p and p.is_relative_to(base)
 return p
launcher=cgpath(pathlib.Path("/proc/self"))
scope=launcher.parent
assert launcher.name=="launcher" and scope.name.startswith("gc-containers-canary-") and scope.name.endswith(".scope")
cg=cgpath(proc)
assert cg.is_relative_to(scope) and cg.name==id and not cg.is_relative_to(launcher)
assert (scope/"memory.swap.max").read_text().strip()=="0"
# The engine's private XDG_RUNTIME_DIR must not be used to locate the user manager.
manager_env=dict(os.environ,XDG_RUNTIME_DIR="/run/user/"+str(os.getuid()))
assert subprocess.check_output(["systemctl","--user","show",scope.name,"-p","OOMPolicy","--value"],env=manager_env,text=True,timeout=5).strip()=="continue"
def read(name):
 return (cg/name).read_text().strip()
assert read("memory.max")=="67108864" and read("cpu.max").split()==["50000","100000"] and read("pids.max")=="32"
assert read("cgroup.procs").split()==[str(pid)]
def counters(name):
 return {k:int(v) for k,v in (line.split() for line in read(name).splitlines())}
inode=cg.stat()
cpu=counters("cpu.stat"); mem=counters("memory.events")
assert cgpath(proc)==cg and state()==st
subprocess.run([runtime,"--root",str(root),"kill",id,"SIGUSR1"],check=True,timeout=5)
until=time.monotonic()+12
while time.monotonic()<until:
 assert os.path.samestat(inode,cg.stat())
 if counters("memory.events")["oom_kill"]>mem["oom_kill"]:break
 time.sleep(.1)
else:raise RuntimeError("guest OOM kill not observed")
assert counters("memory.events")["max"]>mem["max"]
assert counters("cpu.stat")["nr_throttled"]>cpu["nr_throttled"]
print("NATIVE_GUEST_CPU_THROTTLE_AND_OOM_PASS")
PYOOM
  else
   "$runtime" --root "$session/runtime/goreecloud-containers" kill "$id" SIGKILL
  fi
  for n in {1..15};do
   if ! "$gc" stack status-local "$session" "$receipt" > "$workspace/abrupt.json" 2> "$workspace/abrupt.err";then
    if ! grep -Exq 'gcontainers: (local inventory changed|runtime binding or state changed)' "$workspace/abrupt.err";then cat "$workspace/abrupt.err" >&2;exit 1;fi
    python3 -c 'import json,sys;r=json.load(sys.stdin);assert r["readOnly"] and r["recoveryReviewRequired"] and not r["bindingsObserved"]' < "$workspace/abrupt.json"
    sleep 1;continue
   fi
   if python3 -c 'import json,sys;r=json.load(sys.stdin);assert r["running"]==2 and r["stopped"]==1 and r["bindingsObserved"] and not r["pending"] and not r["deploymentAuthorized"]' < "$workspace/abrupt.json";then break;fi
   sleep 1
  done
  python3 -c 'import json,sys;r=json.load(sys.stdin);assert r["running"]==2 and r["stopped"]==1 and r["bindingsObserved"] and not r["pending"]' < "$workspace/abrupt.json"
  if "$gc" stack watch-local "$session" "$receipt" 1 1 > "$workspace/abrupt-watch.json";then exit 1;fi
  python3 -c 'import json,sys;r=json.load(sys.stdin);assert r["running"]==2 and r["stopped"]==1 and r["reviewRequired"] and not r["autoRestart"]' < "$workspace/abrupt-watch.json"
  if "$gc" stack review-confinement-local "$workspace/stack.json" "$session" "$receipt" > "$workspace/abrupt-confinement.json";then exit 1;fi
  python3 -c 'import json,sys;r=json.load(sys.stdin);assert r["readOnly"] and not r["confinementObservationComplete"] and r["recoveryReviewRequired"]' < "$workspace/abrupt-confinement.json"
  if "$gc" stack review-network-local "$session" "$receipt" > "$workspace/abrupt-network.json";then exit 1;fi
  python3 -c 'import json,sys;r=json.load(sys.stdin);assert r["readOnly"] and not r["networkObservationComplete"] and r["recoveryReviewRequired"]' < "$workspace/abrupt-network.json"
  test -f "$workspace/sessions/active-session"
  test ! -e "$session/stop-intent"
  if [[ "${2:-}" == --native-restart || "${2:-}" == --supervised-restart ]];then
   if "$gc" stack restart-failed-local "$workspace/stack.json" "$workspace/admission.json" "$pin" "$workspace/store" "$session" "sha256:$(printf '%064d' 0)" "$workspace/leases" --experimental;then exit 1;fi
   test ! -e "$session/stop-intent"
   mkdir -m700 "$workspace/unrelated-leases"
   if "$gc" stack restart-failed-local "$workspace/stack.json" "$workspace/admission.json" "$pin" "$workspace/store" "$session" "$receipt" "$workspace/unrelated-leases" --experimental;then exit 1;fi
   test ! -e "$session/stop-intent"
   config="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["instances"][0]["configFile"])' "$workspace/admission.json")"
   cp -- "$config" "$workspace/config.saved"
   printf '\n' >> "$config"
   if "$gc" stack restart-failed-local "$workspace/stack.json" "$workspace/admission.json" "$pin" "$workspace/store" "$session" "$receipt" "$workspace/leases" --experimental;then exit 1;fi
   test ! -e "$session/stop-intent"
   cat "$workspace/config.saved" > "$config"
   # A missing image blob must refuse restart before any original stop intent.
   digest="$(python3 -c 'import hashlib,sys;print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$workspace/layer")"
   blob="$workspace/store/blobs/sha256/$digest"
   test -f "$blob" && test ! -L "$blob"
   mv -- "$blob" "$workspace/layer.saved"
   if "$gc" stack restart-failed-local "$workspace/stack.json" "$workspace/admission.json" "$pin" "$workspace/store" "$session" "$receipt" "$workspace/leases" --experimental > "$workspace/restart-missing-blob.json";then exit 1;fi
   python3 -c 'import json,sys;r=json.load(sys.stdin);assert not r["preparationVerified"] and not r["oldCleanupVerified"] and r["recoveryReviewRequired"]' < "$workspace/restart-missing-blob.json"
   test ! -e "$session/stop-intent"
   mv -- "$workspace/layer.saved" "$blob"

   "$gc" stack status-local "$session" "$receipt" | python3 -c 'import json,sys;r=json.load(sys.stdin);assert r["running"]==2 and r["stopped"]==1 and r["bindingsObserved"]'
   if [[ "${2:-}" == --supervised-restart ]];then
    "$gc" stack supervise-local "$workspace/stack.json" "$workspace/admission.json" "$pin" "$workspace/store" "$session" "$receipt" "$workspace/leases" 3 2 1 --experimental > "$workspace/supervised.json"
    python3 - "$workspace/supervised.json" > "$workspace/native-restart.json" <<'PYSUPERVISE'
import json,sys
r=json.load(open(sys.argv[1]));assert r["samples"]==2 and r["consecutiveStoppedSamples"]==2 and r["restartAttempted"] and not r["recoveryReviewRequired"] and not r["healthVerified"] and not r["deploymentAuthorized"]
print(json.dumps(r["restart"]))
PYSUPERVISE
    python3 - "$session/supervisor-attempt.json" "$receipt" <<'PYATTEMPT'
import json,sys,os,stat
p=sys.argv[1];st=os.lstat(p)
assert stat.S_ISREG(st.st_mode) and stat.S_IMODE(st.st_mode)==0o600
r=json.load(open(p));assert set(r)=={"version","receiptSHA256","stoppedSetSHA256"} and r["version"]==1 and r["receiptSHA256"]==sys.argv[2] and len(r["stoppedSetSHA256"])==71
PYATTEMPT
    python3 - "$workspace/sessions" "$session" "$receipt" "$workspace/native-restart.json" <<'PYBUDGET'
import json,sys,pathlib,stat
p,s,receipt,report=sys.argv[1:]
p=pathlib.Path(p);b=p/"supervisor-budget-1.json";st=b.lstat()
assert stat.S_ISREG(st.st_mode) and stat.S_IMODE(st.st_mode)==0o600
r=json.loads(b.read_bytes());a=json.loads((pathlib.Path(s)/"supervisor-attempt.json").read_bytes())
expected=dict(version=1,slot=1,receiptSHA256=receipt,stoppedSetSHA256=a["stoppedSetSHA256"])
if r["version"]==2:
 import hashlib
 policy=dict(maxAttempts=2,cooldownSeconds=20)
 expected["version"]=2
 expected["policySHA256"]="sha256:"+hashlib.sha256(json.dumps(policy,separators=(",",":")).encode()).hexdigest()
 expected["bootSHA256"]="sha256:"+hashlib.sha256(pathlib.Path("/proc/sys/kernel/random/boot_id").read_bytes()).hexdigest()
 expected["uptimeNS"]=r["uptimeNS"]
 assert 0<r["uptimeNS"]<=int(float(pathlib.Path("/proc/uptime").read_text().split()[0])*1e9)+10000000
assert r==expected
assert not (p/"supervisor-budget-2.json").exists()
rr=json.load(open(report));assert rr["supervisorBudgetUsed"]==1 and rr["supervisorBudgetLimit"]==2
PYBUDGET
    echo DURABLE_SUPERVISOR_BUDGET_PASS
    echo DURABLE_SUPERVISOR_ATTEMPT_PASS
    echo BOUNDED_SUPERVISOR_RESTART_PASS
   else
   "$gc" stack restart-failed-local "$workspace/stack.json" "$workspace/admission.json" "$pin" "$workspace/store" "$session" "$receipt" "$workspace/leases" --experimental > "$workspace/native-restart.json"
   fi
   mapfile -t fresh < <(python3 - "$workspace/native-restart.json" <<'PYRESTART'
import json,sys
r=json.load(open(sys.argv[1]));assert r["preparationVerified"] and r["oldCleanupVerified"] and r["restarted"] and not r["recoveryReviewRequired"] and not r["autoRestart"] and not r["deploymentAuthorized"]
n=r["newGeneration"];assert n["allRunningObserved"] and n["allDelegatedEvidenceObserved"]
print(n["sessionDirectory"]);print(n["receiptSHA256"])
PYRESTART
   )
   [[ "${fresh[0]}" != "$session" && "${fresh[1]}" != "$receipt" ]]
   "$gc" stack review-confinement-local "$workspace/stack.json" "${fresh[0]}" "${fresh[1]}" | python3 -c 'import json,sys;r=json.load(sys.stdin);assert r["confinementObservationComplete"] and r["confinementInstancesObserved"]==3'
   if "$gc" stack restart-failed-local "$workspace/stack.json" "$workspace/admission.json" "$pin" "$workspace/store" "$session" "$receipt" "$workspace/leases" --experimental;then exit 1;fi
   if "$policy_restart";then
    # Only the verified synthetic fixture in its dedicated staging root.
    stop_fixture(){
     local dir="$1" rp="$2" id
     id="$(fixture_id "$dir" "$rp")"
     "$runtime" --root "$dir/runtime/goreecloud-containers" kill "$id" SIGKILL
     for n in {1..15};do
      if "$gc" stack status-local "$dir" "$rp" > "$workspace/policy-stopped.json" 2> "$workspace/policy-stopped.err" &&
       python3 -c 'import json,sys;r=json.load(sys.stdin);assert r["running"]==2 and r["stopped"]==1 and r["bindingsObserved"] and not r["pending"]' < "$workspace/policy-stopped.json";then break;fi
      sleep 1
     done
     python3 -c 'import json,sys;r=json.load(sys.stdin);assert r["running"]==2 and r["stopped"]==1 and r["bindingsObserved"]' < "$workspace/policy-stopped.json"
    }
    first="${fresh[0]}";firstpin="${fresh[1]}"
    if "$gc" stack supervise-continuous-local "$workspace/stack.json" "$workspace/admission.json" "$pin" "$workspace/store" "$first" "$firstpin" "$workspace/unrelated-leases" 2 1 10 --experimental > "$workspace/continuous-wrong-mapping.jsonl" 2> "$workspace/continuous-wrong-mapping.err";then exit 1;fi
    grep -Fq 'supervision requires original plan, admission and mapping store' "$workspace/continuous-wrong-mapping.err"
    python3 -c 'import json,sys;r=[json.loads(l) for l in sys.stdin];assert len(r)==1 and r[0]["phase"]=="review-required" and r[0]["samples"]==0 and r[0]["restarts"]==0' < "$workspace/continuous-wrong-mapping.jsonl"
    test ! -e "$first/stop-intent"
    echo CONTINUOUS_ADMISSION_BINDING_PASS
    stop_fixture "$first" "$firstpin"
    if "$gc" stack supervise-local "$workspace/stack.json" "$workspace/admission.json" "$pin" "$workspace/store" "$first" "$firstpin" "$workspace/leases" 2 2 1 --experimental > "$workspace/cooldown-denied.json" 2> "$workspace/cooldown-denied.err";then exit 1;fi
    grep -Fq 'supervisor cooldown not satisfied' "$workspace/cooldown-denied.err"
    test ! -e "$first/stop-intent"
    test ! -e "$first/supervisor-attempt.json"
    test ! -e "$workspace/sessions/supervisor-budget-2.json"
    echo SUPERVISOR_COOLDOWN_DENIAL_PASS
    # One continuous invocation observes cooldown, restarts, follows its
    # verified replacement and ends at a running observation boundary.
    # Stop only the owned monitor process, at its first verified running
    # replacement checkpoint. A deadline interrupt inside an observation
    # is intentionally a review-required result, not a graceful shutdown.
    python3 -I - "$gc" "$workspace" "$pin" "$first" "$firstpin" <<'PYMONITOR'
import json,pathlib,subprocess,sys,time
gc,w,pin,session,receipt=sys.argv[1:]
w=pathlib.Path(w);out=w/"continuous.jsonl"
cmd=[gc,"stack","supervise-continuous-local",str(w/"stack.json"),str(w/"admission.json"),pin,str(w/"store"),session,receipt,str(w/"leases"),"2","2","60","--experimental"]
with out.open("w") as f, subprocess.Popen(cmd,stdout=f) as p:
 try:
  deadline=time.monotonic()+55
  while p.poll() is None and time.monotonic()<deadline:
   rows=[json.loads(x) for x in out.read_text().splitlines() if x.strip()]
   if rows and rows[-1]["phase"]=="observed" and rows[-1]["restarts"]==1 and rows[-1]["running"]==3 and rows[-1].get("checkpointSHA256") and not rows[-1]["recoveryReviewRequired"]:
    p.terminate()
    break
   time.sleep(0.05)
  else:raise AssertionError("replacement checkpoint not observed")
  assert p.wait(timeout=5)==0
 finally:
  if p.poll() is None:
   p.terminate();p.wait(timeout=5)
PYMONITOR
    mapfile -t fresh < <(python3 - "$workspace/continuous.jsonl" "$workspace/sessions" <<'PYCONTINUOUS'
import json,sys,pathlib,hashlib
events=[json.loads(l) for l in open(sys.argv[1])]
assert all(not r["healthVerified"] and not r["deploymentAuthorized"] for r in events)
assert any(r["phase"]=="cooldown-deferred" for r in events)
replacements=[r for r in events if r["phase"]=="generation-replaced"]
assert len(replacements)==1
n=replacements[0];assert n["restarts"]==1 and not n["recoveryReviewRequired"] and n["running"]==3
assert events[-1]["phase"]=="monitor-ended" and events[-1]["receiptSHA256"]==n["receiptSHA256"] and not events[-1]["recoveryReviewRequired"]
p=pathlib.Path(sys.argv[2]);a=(p/"supervisor-budget-1.json").read_bytes();b=json.loads((p/"supervisor-budget-2.json").read_bytes())
assert b["previousSHA256"]=="sha256:"+hashlib.sha256(a).hexdigest() and b["uptimeNS"]-json.loads(a)["uptimeNS"]>=20010000000
print(n["sessionDirectory"]);print(n["receiptSHA256"])
PYCONTINUOUS
)
    checkpoint="$(python3 - "$workspace/continuous.jsonl" "${fresh[0]}" <<'PYCHECKPOINT'
import json,sys,pathlib,hashlib,stat
events=[json.loads(l) for l in open(sys.argv[1])]
r=events[-1];pin=r["checkpointSHA256"];p=pathlib.Path(sys.argv[2])/"supervisor-checkpoint.json"
assert stat.S_IMODE(p.stat().st_mode)==0o600 and not p.is_symlink()
assert "sha256:"+hashlib.sha256(p.read_bytes()).hexdigest()==pin
c=json.loads(p.read_bytes());assert c["receiptSHA256"]==r["receiptSHA256"] and c["session"]==r["sessionDirectory"]
print(pin)
PYCHECKPOINT
)"
    "$gc" stack review-supervisor-checkpoint "$workspace/stack.json" "$workspace/admission.json" "$pin" "${fresh[0]}" "${fresh[1]}" "$workspace/leases" "$checkpoint" | python3 -c 'import json,sys;r=json.load(sys.stdin);assert r["readOnly"] and r["bindingsObserved"] and r["running"]==3 and not r["recoveryReviewRequired"]'
    if "$gc" stack review-supervisor-checkpoint "$workspace/stack.json" "$workspace/admission.json" "$pin" "${fresh[0]}" "${fresh[1]}" "$workspace/leases" "sha256:$(printf '%064d' 0)" > "$workspace/checkpoint-denied.json";then exit 1;fi
    echo SUPERVISOR_CHECKPOINT_REVIEW_PASS
    echo CONTINUOUS_REPLACEMENT_AND_SHUTDOWN_PASS
    python3 -I - "$gc" "$workspace" "$pin" "${fresh[0]}" "${fresh[1]}" <<'PYEXCLUSIVE'
import json, pathlib, select, subprocess, sys, stat
gc,w,pin,session,receipt=sys.argv[1:]
w=pathlib.Path(w)
base=[str(w/"stack.json"),str(w/"admission.json"),pin,str(w/"store"),session,receipt,str(w/"leases")]
continuous=[gc,"stack","supervise-continuous-local",*base,"2","5","30","--experimental"]
finite=[gc,"stack","supervise-local",*base,"2","2","1","--experimental"]
before=[(w/"sessions"/("supervisor-budget-%d.json"%i)).read_bytes() for i in (1,2)]
with subprocess.Popen(continuous,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True) as first:
 try:
  assert select.select([first.stdout],[],[],5)[0]
  observed=json.loads(first.stdout.readline())
  assert observed["phase"]=="observed" and observed["running"]==3 and not observed["recoveryReviewRequired"]
  lock=w/"sessions/local-supervisor.lock"
  info=lock.lstat()
  assert stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode)==0o600 and info.st_nlink==1
  for cmd in (continuous,finite):
   r=subprocess.run(cmd,capture_output=True,text=True,timeout=3)
   assert r.returncode!=0 and "another local supervisor holds the parent lease" in r.stderr
  first.terminate()
  rest,err=first.communicate(timeout=5)
  assert first.returncode==0,err
  last=json.loads(rest.splitlines()[-1])
  assert last["phase"]=="monitor-ended" and last["restarts"]==0 and not last["recoveryReviewRequired"]
 finally:
  if first.poll() is None:
   first.terminate()
   first.wait(timeout=5)
r=subprocess.run(finite,capture_output=True,text=True,timeout=10)
assert r.returncode==0,r.stderr
report=json.loads(r.stdout)
assert report["samples"]==2 and not report["restartAttempted"] and not report["recoveryReviewRequired"]
assert before==[(w/"sessions"/("supervisor-budget-%d.json"%i)).read_bytes() for i in (1,2)]
assert not (pathlib.Path(session)/"stop-intent").exists()
print("SUPERVISOR_EXCLUSIVE_CROSS_PROCESS_PASS")
PYEXCLUSIVE
    python3 -I - "$gc" "$workspace" "$pin" "${fresh[0]}" "${fresh[1]}" "$checkpoint" <<'PYRESUME'
import json,pathlib,select,subprocess,sys
gc,w,pin,session,receipt,checkpoint=sys.argv[1:]
w=pathlib.Path(w);s=pathlib.Path(session)
base=[gc,"stack","resume-supervisor-local",str(w/"stack.json"),str(w/"admission.json"),pin,str(w/"store"),session,receipt,str(w/"leases")]
tail=["2","5","30","--experimental"]
files=[s/"supervisor-checkpoint.json",w/"sessions/supervisor-budget-1.json",w/"sessions/supervisor-budget-2.json"]
before=[f.read_bytes() for f in files]
bad=subprocess.run([*base,"sha256:"+"0"*64,*tail],capture_output=True,text=True,timeout=8)
assert bad.returncode!=0
events=[json.loads(l) for l in bad.stdout.splitlines()]
assert len(events)==1 and events[0]["phase"]=="review-required" and events[0]["samples"]==0 and events[0]["restarts"]==0
with subprocess.Popen([*base,checkpoint,*tail],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True) as p:
 try:
  assert select.select([p.stdout],[],[],8)[0]
  e=json.loads(p.stdout.readline())
  assert e["phase"]=="observed" and e["samples"]==1 and e["running"]==3 and e["checkpointSHA256"]==checkpoint and not e["recoveryReviewRequired"]
  p.terminate();out,err=p.communicate(timeout=5)
  assert p.returncode==0,err
  assert json.loads(out.splitlines()[-1])["phase"]=="monitor-ended"
 finally:
  if p.poll() is None:p.terminate();p.wait(timeout=5)
assert before==[f.read_bytes() for f in files] and not (s/"stop-intent").exists()
print("CHECKPOINT_PINNED_SUPERVISOR_RESUME_PASS")
PYRESUME
    python3 -I - "$gc" "$workspace" "$pin" "${fresh[0]}" "${fresh[1]}" "$checkpoint" <<'PYMANAGED'
import hashlib,json,pathlib,select,subprocess,sys
gc,w,pin,session,receipt,checkpoint=sys.argv[1:]
w=pathlib.Path(w)
def digest(b):return "sha256:"+hashlib.sha256(b).hexdigest()
def encode(a):return json.dumps(a,separators=(",",":"),ensure_ascii=True).encode()
a=dict(version=1,spec=str(w/"stack.json"),admission=str(w/"admission.json"),admissionSHA256=pin,store=str(w/"store"),session=session,receiptSHA256=receipt,mappingStore=str(w/"leases"),checkpointSHA256=checkpoint,bootSHA256=digest(pathlib.Path("/proc/sys/kernel/random/boot_id").read_bytes()),cgroupSHA256=digest(pathlib.Path("/proc/self/cgroup").read_bytes()),threshold=2,intervalSeconds=5,windowSeconds=30)
files=[pathlib.Path(session)/"supervisor-checkpoint.json",w/"sessions/supervisor-budget-1.json",w/"sessions/supervisor-budget-2.json"]
before=[f.read_bytes() for f in files]
for key in ("bootSHA256","cgroupSHA256"):
 b=dict(a);b[key]="sha256:"+"0"*64
 path=w/("managed-bad-"+key+".json");raw=encode(b);path.write_bytes(raw);path.chmod(0o600)
 r=subprocess.run([gc,"stack","run-managed-supervisor-local",str(path),digest(raw),"--experimental"],capture_output=True,text=True,timeout=8)
 assert r.returncode!=0 and not r.stdout and "boot or cgroup mismatch" in r.stderr
path=w/"managed-supervisor.json";raw=encode(a);path.write_bytes(raw);path.chmod(0o600)
base=[gc,"stack","run-managed-supervisor-local",str(path)]
r=subprocess.run([*base,"sha256:"+"0"*64,"--experimental"],capture_output=True,text=True,timeout=8)
assert r.returncode!=0 and not r.stdout
with subprocess.Popen([*base,digest(raw),"--experimental"],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True) as p:
 try:
  assert select.select([p.stdout],[],[],8)[0]
  e=json.loads(p.stdout.readline());assert e["phase"]=="observed" and e["running"]==3 and e["checkpointSHA256"]==checkpoint
  p.terminate();out,err=p.communicate(timeout=5)
  assert p.returncode==0,err
  assert json.loads(out.splitlines()[-1])["phase"]=="monitor-ended"
 finally:
  if p.poll() is None:p.terminate();p.wait(timeout=5)
assert before==[f.read_bytes() for f in files]
print("MANAGED_SUPERVISOR_ADMISSION_PASS")
PYMANAGED

    [[ "${fresh[0]}" != "$first" && "${fresh[1]}" != "$firstpin" ]]
    "$gc" stack review-confinement-local "$workspace/stack.json" "${fresh[0]}" "${fresh[1]}" | python3 -c 'import json,sys;r=json.load(sys.stdin);assert r["confinementObservationComplete"] and r["confinementInstancesObserved"]==3'
    stop_fixture "${fresh[0]}" "${fresh[1]}"
    if "$gc" stack supervise-local "$workspace/stack.json" "$workspace/admission.json" "$pin" "$workspace/store" "${fresh[0]}" "${fresh[1]}" "$workspace/leases" 2 2 1 --experimental > "$workspace/exhausted.json" 2> "$workspace/exhausted.err";then exit 1;fi
    grep -Fq 'supervisor restart budget exhausted' "$workspace/exhausted.err"
    python3 -c 'import json,sys;r=json.load(sys.stdin);assert r["recoveryReviewRequired"] and not r["restart"]["restarted"] and r["restart"]["supervisorBudgetUsed"]==2' < "$workspace/exhausted.json"
    test ! -e "${fresh[0]}/stop-intent"
    test ! -e "${fresh[0]}/supervisor-attempt.json"
    echo LIVE_THREE_GENERATION_BUDGET_PASS
   fi
   "$gc" stack stop-local "${fresh[0]}" "${fresh[1]}" --experimental | python3 -c 'import json,sys;assert json.load(sys.stdin)["cleanupVerified"]'
   test ! -e "$workspace/sessions/active-session"
   test -z "$(find "$workspace/leases" -name 'lease-*.json' -print -quit)"
   echo NATIVE_RESTART_PASS
   exit 0
  fi
  "$gc" stack stop-local "$session" "$receipt" --experimental | python3 -c 'import json,sys;r=json.load(sys.stdin);assert r["cleanupVerified"] and not r["recoveryReviewRequired"]'
  test ! -e "$workspace/sessions/active-session"
  test -z "$(find "$workspace/leases" -name 'lease-*.json' -print -quit)"
  echo ABRUPT_GUEST_CLEANUP_PASS
  exit 0
 fi
 if [[ "${2:-}" == --terminal-cleanup ]];then
  # Simulate only terminal cleanup before reservation release. All guests
  # are synthetic and explicitly stopped/deleted in receipt reverse order.
  if "$gc" stack review-cleanup "$session" "$receipt";then exit 1;fi
  printf '%s\n' "$receipt" > "$session/stop-intent"
  printf '%s\n' "$receipt" > "$session/cleanup-verified"
  if "$gc" stack review-cleanup "$session" "$receipt";then exit 1;fi
  mapfile -t ids < <(python3 - "$session/local-receipt.json" <<'PYTERMINAL'
import json,sys
r=json.load(open(sys.argv[1]))
for w in r["stopWaves"]:
 for id in w:print(r["bindings"][id]["id"])
PYTERMINAL
  )
  for id in "${ids[@]}";do
   XDG_RUNTIME_DIR="$session/runtime" "$gc" oci stop --runtime runc --id "$id" --experimental
   XDG_RUNTIME_DIR="$session/runtime" "$gc" oci delete --runtime runc --id "$id" --experimental
  done
  if "$gc" stack review-cleanup "$session" "sha256:$(printf '%064d' 0)";then exit 1;fi
  "$gc" stack review-cleanup "$session" "$receipt" | python3 -c 'import json,sys;r=json.load(sys.stdin);assert r["readOnly"] and r["terminalCleanupChecksPassed"] and r["missingProcessAbsent"]==3 and r["recoveryReviewRequired"] and not r["cleanupVerified"]'
  test -f "$workspace/sessions/active-session"
  test -n "$(find "$workspace/leases" -name 'lease-*.json' -print -quit)"
  if "$gc" stack release-cleanup "$session" "$receipt";then exit 1;fi
  "$gc" stack release-cleanup "$session" "$receipt" --experimental | python3 -c 'import json,sys;r=json.load(sys.stdin);assert r["terminalCleanupChecksPassed"] and r["cleanupVerified"] and not r["recoveryReviewRequired"]'
  test ! -e "$workspace/sessions/active-session"
  test -z "$(find "$workspace/leases" -name 'lease-*.json' -print -quit)"
  if "$gc" stack release-cleanup "$session" "$receipt" --experimental;then exit 1;fi
  echo TERMINAL_CLEANUP_RECOVERY_PASS
  exit 0
 fi
 if [[ "${2:-}" == --interrupted-stop ]];then
 # A final-event-only synthetic log must never authorize status or stop.
 cp -- "$session/events.ndjson" "$workspace/events.saved"
 tail -n 1 "$workspace/events.saved" > "$session/events.ndjson"
 if "$gc" stack status-local "$session" "$receipt";then exit 1;fi
 if "$gc" stack stop-local "$session" "$receipt" --experimental;then exit 1;fi
 test ! -e "$session/stop-intent"
 cat "$workspace/events.saved" > "$session/events.ndjson"
 "$gc" stack status-local "$session" "$receipt" | python3 -c 'import json,sys;r=json.load(sys.stdin);assert r["running"]==3 and r["bindingsObserved"]'
 echo PERSISTENT_START_LOG_REJECTION_PASS
 # Simulate the narrow crash window with the independently retained receipt.
 head -n -1 "$workspace/events.saved" > "$session/events.ndjson"
 cp "$session/events.ndjson" "$workspace/start.prefix"
 if "$gc" stack status-local "$session" "$receipt";then exit 1;fi
 if "$gc" stack review-start "$session" "$(printf '%064d' 0)";then exit 1;fi
 "$gc" stack review-start "$session" "$receipt" | python3 -c 'import json,sys;r=json.load(sys.stdin);assert r["readOnly"] and r["startFinalizationChecksPassed"] and not r["startFinalized"] and r["recoveryReviewRequired"] and r["running"]==3'
 cmp "$session/events.ndjson" "$workspace/start.prefix"
 if "$gc" stack finalize-start "$session" "$receipt";then exit 1;fi
 "$gc" stack finalize-start "$session" "$receipt" --experimental | python3 -c 'import json,sys;r=json.load(sys.stdin);assert r["startFinalized"] and not r["recoveryReviewRequired"] and r["running"]==3 and not r["deploymentAuthorized"]'
 cmp "$session/events.ndjson" "$workspace/events.saved"
 if "$gc" stack finalize-start "$session" "$receipt" --experimental;then exit 1;fi
 "$gc" stack status-local "$session" "$receipt" | python3 -c 'import json,sys;r=json.load(sys.stdin);assert r["running"]==3 and r["bindingsObserved"]'
 echo PERSISTENT_START_FINALIZATION_PASS
 # Fixture-only interruption simulation: persist exact stop intent, then
 # complete the first reverse wave through the existing isolated OCI CLI.
 # No pending marker is removed and no host or unrelated workload is used.
 if "$gc" stack review-stop "$session" "$receipt";then exit 1;fi
 if "$gc" stack resume-stop "$session" "$receipt" --experimental;then exit 1;fi
 printf '%s\n' "$receipt" > "$session/stop-intent"
 id="$(python3 - "$session/local-receipt.json" <<'PYINT'
import json,sys
r=json.load(open(sys.argv[1]));assert len(r["stopWaves"][0])==1
print(r["bindings"][r["stopWaves"][0][0]]["id"])
PYINT
 )"
 XDG_RUNTIME_DIR="$session/runtime" "$gc" oci stop --runtime runc --id "$id" --experimental
 XDG_RUNTIME_DIR="$session/runtime" "$gc" oci delete --runtime runc --id "$id" --experimental
 if "$gc" stack stop-local "$session" "$receipt" --experimental;then exit 1;fi
 if "$gc" stack review-stop "$session" "sha256:$(printf '%064d' 0)";then exit 1;fi
 "$gc" stack review-stop "$session" "$receipt" | python3 -c 'import json,sys;r=json.load(sys.stdin);assert r["readOnly"] and r["stopResumeChecksPassed"] and r["recoveryReviewRequired"] and r["running"]==2 and r["missingProcessAbsent"]==1 and not r["cleanupVerified"] and not r["deploymentAuthorized"]'
 test -f "$workspace/sessions/active-session"
 test ! -e "$session/cleanup-verified"
 echo INTERRUPTED_STOP_READ_ONLY_REVIEW_PASS
 "$gc" stack resume-stop "$session" "$receipt" --experimental | python3 -c 'import json,sys;r=json.load(sys.stdin);assert r["missingProcessAbsent"]==1 and r["cleanupVerified"] and not r["recoveryReviewRequired"]'
 test ! -e "$workspace/sessions/active-session"
 test -z "$(find "$workspace/leases" -maxdepth 1 -name 'lease-*.json' -print -quit)"
 echo INTERRUPTED_STOP_RESUME_PASS
 exit 0
 fi
 if [[ "${2:-}" == --natural-exit ]];then
 for n in {1..25};do
  if ! "$gc" stack status-local "$session" "$receipt" > "$workspace/status.json" 2> "$workspace/status.err";then
   # Guests may exit between two observations. Require the exact known
   # transition refusal and fail-closed report; never retry another error.
   if ! grep -Exq 'gcontainers: (local inventory changed|runtime binding or state changed)' "$workspace/status.err";then cat "$workspace/status.err" >&2;exit 1;fi
   python3 -c 'import json,sys;r=json.load(sys.stdin);assert r["readOnly"] and r["recoveryReviewRequired"] and not r["bindingsObserved"] and not r["deploymentAuthorized"]' < "$workspace/status.json"
   sleep 1
   continue
  fi
  stopped="$(python3 -c 'import json,sys;r=json.load(sys.stdin);assert r["bindingsObserved"] and not r["recoveryReviewRequired"];print(r["stopped"])' < "$workspace/status.json")"
  [[ "$stopped" == 3 ]] && break
  sleep 1
 done
 [[ "$stopped" == 3 ]]
 if "$gc" stack watch-local "$session" "$receipt" 1 1 > "$workspace/watch-stopped.json";then exit 1;fi
 python3 -c 'import json,sys;r=json.load(sys.stdin);assert r["stopped"]==3 and r["reviewRequired"] and not r["allRunningObserved"]' < "$workspace/watch-stopped.json"
 echo BOUND_WATCH_NATURAL_EXIT_PASS
 "$gc" stack stop-local "$session" "$receipt" --experimental | python3 -c 'import json,sys;r=json.load(sys.stdin);assert r["cleanupVerified"] and not r["recoveryReviewRequired"]'
 test ! -e "$workspace/sessions/active-session"
 test -z "$(find "$workspace/leases" -maxdepth 1 -name 'lease-*.json' -print -quit)"
 echo NATURAL_EXIT_CLEANUP_PASS
 exit 0
 fi
 if [[ "${2:-}" == --persistent-soak ]];then
  for n in {1..6};do
   sleep 10
   "$gc" stack status-local "$session" "$receipt" | python3 -c 'import json,sys;r=json.load(sys.stdin);assert r["running"]==3 and r["bindingsObserved"] and not r["recoveryReviewRequired"]'
   echo "SOAK_SAMPLE_$n"
  done
  echo SIXTY_SECOND_STACK_SOAK_PASS
 fi
 if "$gc" stack start-local "$workspace/stack.json" "$workspace/admission.json" "$pin" "$workspace/store" "$workspace/sessions" "$workspace/leases" --experimental;then exit 1;fi
 if "$gc" stack start-local "$workspace/stack.json" "$workspace/admission.json" "$pin" "$workspace/store" "$workspace/other-sessions" "$workspace/leases" --experimental;then exit 1;fi
 test ! -e "$workspace/other-sessions/active-session"
 if "$gc" stack stop-local "$session" "sha256:$(printf '%064d' 0)" --experimental;then exit 1;fi
 "$gc" stack status-local "$session" "$receipt" | python3 -c 'import json,sys;assert json.load(sys.stdin)["running"]==3'
 "$gc" stack stop-local "$session" "$receipt" --experimental | python3 -c 'import json,sys;r=json.load(sys.stdin);assert r["cleanupVerified"] and not r["recoveryReviewRequired"]'
 test ! -e "$workspace/sessions/active-session"
 test -z "$(find "$workspace/leases" -maxdepth 1 -name 'lease-*.json' -print -quit)"
 test -f "$session/cleanup-verified"
 if "$gc" stack stop-local "$session" "$receipt" --experimental;then exit 1;fi
 if [[ "${2:-}" == --replacement-rollback || "${2:-}" == --running-replacement-rollback ]];then
  # Explicit fixture-only rollback after a real old-generation stop and
  # a rejected independently pinned new revision. Never reuse old receipt.
  python3 - "$workspace" <<'PYREV'
import json,pathlib,sys
p=pathlib.Path(sys.argv[1]);s=json.loads((p/"stack.json").read_text())
assert len(s["services"])==2 and s["services"][1]["name"]=="api"
s["services"][1]["resources"]["cpuMilli"]=600
(p/"replacement-stack.json").write_text(json.dumps(s))
PYREV
  "$gc" stack instance-plan "$workspace/replacement-stack.json" > "$workspace/replacement-plan.json"
  python3 - "$workspace" <<'PYADMISSION'
import hashlib,json,pathlib,sys
p=pathlib.Path(sys.argv[1]);original=json.loads((p/"admission.json").read_text());plan=json.loads((p/"replacement-plan.json").read_text())
assert plan["planSHA256"]!=original["planSHA256"]
rows=[i for w in plan["startWaves"] for i in w["instances"]]
assert len(rows)==len(original["instances"])==3
def pin(raw):return "sha256:"+hashlib.sha256(raw).hexdigest()
items=[]
for n,(i,a) in enumerate(zip(rows,original["instances"])):
    c=json.loads(pathlib.Path(a["configFile"]).read_text());c["linux"]["resources"]["cpu"]["quota"]=i["cpuMilli"]*100
    f=p/("replacement-config-%d.json"%n);raw=json.dumps(c).encode();f.write_bytes(raw)
    items.append(dict(a,id=i["id"],configFile=str(f),configSHA256=pin(raw)))
raw=json.dumps(dict(planSHA256=plan["planSHA256"],instances=items)).encode()
(p/"replacement-admission.json").write_bytes(raw);(p/"replacement-admission.pin").write_text(pin(raw))
PYADMISSION
  replacement_pin="$(cat "$workspace/replacement-admission.pin")"
  "$gc" stack review-exercise "$workspace/replacement-stack.json" "$workspace/replacement-admission.json" "$replacement_pin" >/dev/null
  if [[ "${2:-}" == --running-replacement-rollback ]];then
   "$gc" stack start-local "$workspace/replacement-stack.json" "$workspace/replacement-admission.json" "$replacement_pin" "$workspace/store" "$workspace/sessions" "$workspace/leases" --experimental > "$workspace/replacement-running.json"
   mapfile -t failed < <(python3 - "$workspace" <<'PYRUN'
import json,pathlib,sys
p=pathlib.Path(sys.argv[1]);r=json.loads((p/"replacement-running.json").read_text());plan=json.loads((p/"replacement-plan.json").read_text())
assert r["allRunningObserved"] and r["allDelegatedEvidenceObserved"] and r["planSHA256"]==plan["planSHA256"]
print(r["sessionDirectory"]);print(r["receiptSHA256"])
PYRUN
   )
   [[ "${failed[0]}" != "$session" && "${failed[1]}" != "$receipt" ]]
   "$gc" stack review-confinement-local "$workspace/replacement-stack.json" "${failed[0]}" "${failed[1]}" | python3 -c 'import json,sys;r=json.load(sys.stdin);assert r["confinementObservationComplete"] and r["confinementInstancesObserved"]==3'
  id="$(python3 - "$workspace" "${failed[0]}" "${failed[1]}" <<'PYABRUPT'
import hashlib,json,pathlib,re,sys,os
w,s,pin=sys.argv[1:]
w=pathlib.Path(w);s=pathlib.Path(s)
assert s.parent==w/"sessions" and re.fullmatch(r"stack-exercise-[0-9]+",s.name)
raw=(s/"local-receipt.json").read_bytes()
assert "sha256:"+hashlib.sha256(raw).hexdigest()==pin
r=json.loads(raw);assert len(r["bindings"])==3 and len(r["stopWaves"][0])==1
b=r["bindings"][r["stopWaves"][0][0]]
assert re.fullmatch(r"gc-ex-[a-f0-9]{40}",b["id"])
root=s/"runtime/goreecloud-containers";m=root/b["id"];st=m.lstat()
assert m.is_dir() and not m.is_symlink() and st.st_uid==os.getuid() and st.st_dev==b["metadataDevice"] and st.st_ino==b["metadataInode"]
assert pathlib.Path(b["bundle"]).parent==s/"bundles"
print(b["id"])
PYABRUPT
 )"
  test ! -e "${failed[0]}/stop-intent"
  "$runtime" --root "${failed[0]}/runtime/goreecloud-containers" kill "$id" SIGKILL
   for n in {1..15};do
    if "$gc" stack status-local "${failed[0]}" "${failed[1]}" > "$workspace/replacement-abrupt.json" && python3 -c 'import json,sys;r=json.load(sys.stdin);assert r["running"]==2 and r["stopped"]==1 and r["bindingsObserved"] and not r["pending"]' < "$workspace/replacement-abrupt.json";then break;fi
    sleep 1
   done
   python3 -c 'import json,sys;r=json.load(sys.stdin);assert r["running"]==2 and r["stopped"]==1 and r["bindingsObserved"] and not r["pending"]' < "$workspace/replacement-abrupt.json"
   if "$gc" stack watch-local "${failed[0]}" "${failed[1]}" 1 1 > "$workspace/replacement-watch.json";then exit 1;fi
   python3 -c 'import json,sys;r=json.load(sys.stdin);assert r["reviewRequired"] and not r["autoRestart"]' < "$workspace/replacement-watch.json"
   "$gc" stack stop-local "${failed[0]}" "${failed[1]}" --experimental | python3 -c 'import json,sys;r=json.load(sys.stdin);assert r["cleanupVerified"] and not r["recoveryReviewRequired"]'
   echo RUNNING_REPLACEMENT_FAILURE_CLEANUP_PASS
  else
  # Simulate an interrupted configuration delivery, after the old workload
  # is safely stopped, without touching original admission/config bytes.
  printf '\n' >> "$workspace/replacement-config-0.json"
  if "$gc" stack start-local "$workspace/replacement-stack.json" "$workspace/replacement-admission.json" "$replacement_pin" "$workspace/store" "$workspace/sessions" "$workspace/leases" --experimental > "$workspace/replacement-failed.json";then exit 1;fi
  mapfile -t failed < <(python3 - "$workspace/replacement-failed.json" <<'PYFAILREPLACE'
import json,sys
r=json.load(open(sys.argv[1]));assert r["recoveryReviewRequired"] and r["completedWaves"]==0
print(r["sessionDirectory"]);print(r["prelaunchSHA256"])
PYFAILREPLACE
  )
  [[ "${failed[0]}" != "$session" ]]
  "$gc" stack review-prelaunch "${failed[0]}" "${failed[1]}" | python3 -c 'import json,sys;r=json.load(sys.stdin);assert r["emptyInventoryObserved"] and r["noLaunchIntentObserved"] and not r["reservationReleased"]'
  "$gc" stack cancel-prelaunch "${failed[0]}" "${failed[1]}" --experimental | python3 -c 'import json,sys;r=json.load(sys.stdin);assert r["reservationReleased"] and not r["recoveryReviewRequired"]'
  fi
  test ! -e "$workspace/sessions/active-session"
  test -z "$(find "$workspace/leases" -name 'lease-*.json' -print -quit)"
  "$gc" stack review-exercise "$workspace/stack.json" "$workspace/admission.json" "$pin" >/dev/null
  "$gc" stack start-local "$workspace/stack.json" "$workspace/admission.json" "$pin" "$workspace/store" "$workspace/sessions" "$workspace/leases" --experimental > "$workspace/rollback.json"
  mapfile -t recovered < <(python3 - "$workspace" <<'PYRECOVER'
import json,pathlib,sys
p=pathlib.Path(sys.argv[1]);r=json.loads((p/"rollback.json").read_text());plan=json.loads((p/"plan.json").read_text())
assert r["allRunningObserved"] and r["allDelegatedEvidenceObserved"] and r["planSHA256"]==plan["planSHA256"]
print(r["sessionDirectory"]);print(r["receiptSHA256"])
PYRECOVER
  )
  [[ "${recovered[0]}" != "$session" && "${recovered[1]}" != "$receipt" && "${recovered[0]}" != "${failed[0]}" ]]
  "$gc" stack review-confinement-local "$workspace/stack.json" "${recovered[0]}" "${recovered[1]}" | python3 -c 'import json,sys;r=json.load(sys.stdin);assert r["confinementObservationComplete"] and r["confinementInstancesObserved"]==3'
  if "$gc" stack stop-local "$session" "$receipt" --experimental;then exit 1;fi
  "$gc" stack status-local "${recovered[0]}" "${recovered[1]}" | python3 -c 'import json,sys;assert json.load(sys.stdin)["running"]==3'
  "$gc" stack stop-local "${recovered[0]}" "${recovered[1]}" --experimental | python3 -c 'import json,sys;assert json.load(sys.stdin)["cleanupVerified"]'
  test ! -e "$workspace/sessions/active-session"
  test -z "$(find "$workspace/leases" -name 'lease-*.json' -print -quit)"
  if [[ "${2:-}" == --running-replacement-rollback ]];then
   if "$gc" stack stop-local "${failed[0]}" "${failed[1]}" --experimental;then exit 1;fi
   echo RUNNING_REPLACEMENT_ROLLBACK_QUALIFICATION_PASS
  else
   echo REPLACEMENT_ROLLBACK_QUALIFICATION_PASS
  fi
  exit 0
 fi
 # A fresh generation can reuse the same dedicated private slot after cleanup.
 "$gc" stack start-local "$workspace/stack.json" "$workspace/admission.json" "$pin" "$workspace/store" "$workspace/sessions" "$workspace/leases" --experimental > "$workspace/next.json"
 mapfile -t next < <(python3 - "$workspace/next.json" <<'PYNEXT'
import json,sys
r=json.load(open(sys.argv[1]));print(r["sessionDirectory"]);print(r["receiptSHA256"])
PYNEXT
 )
 [[ "${next[0]}" != "$session" && "${next[1]}" != "$receipt" ]]
 "$gc" stack stop-local "${next[0]}" "${next[1]}" --experimental | python3 -c 'import json,sys;assert json.load(sys.stdin)["cleanupVerified"]'
 test ! -e "$workspace/sessions/active-session"
 test -z "$(find "$workspace/leases" -maxdepth 1 -name 'lease-*.json' -print -quit)"
 echo PERSISTENT_LOCAL_STACK_PASS
 exit 0
fi
"$gc" stack exercise "$workspace/stack.json" "$workspace/admission.json" "$pin" "$workspace/store" "$workspace/sessions" --experimental > "$workspace/exercise.json"
python3 - "$workspace" "${2:-}" <<'PY'
import json,pathlib,sys
p=pathlib.Path(sys.argv[1]);r=json.load(open(p/"exercise.json"));assert r["prepared"]==3 and r["completedWaves"]==2 and r["completedStopWaves"]==2 and r["allRunningObserved"] and r["allDelegatedEvidenceObserved"] and r["cleanupVerified"] and not r["recoveryReviewRequired"] and not r["deploymentAuthorized"]
d=pathlib.Path(r["sessionDirectory"]);assert d.parent==p/"sessions"
receipt=json.load(open(d/"receipt.json"));ids=receipt["runtimeIDs"];assert len(set(ids.values()))==3 and all(k!=v for k,v in ids.items())
events=[json.loads(line) for line in (d/"events.ndjson").read_text().splitlines()]
assert events[-1]["phase"]=="cleanup-verified" and len([x for x in events if x["phase"]=="running-observed"])==2
if sys.argv[2]=="--health-order":
 assert r["dependencyHealthRequired"] and r["dependencyHealthVerified"] and r["dependencyHealthChecks"]==2 and r["dependencyHealthNegativeResponses"]==2
 gates=[i for i,e in enumerate(events) if e["phase"]=="dependency-health-observed"];assert len(gates)==1
 idx=gates[0];wave=json.loads((p/"plan.json").read_text())["startWaves"][1]["number"];assert events[idx]["wave"]==wave and events[idx+1]["phase"]=="create-intent" and events[idx+1]["wave"]==wave
 assert set(events[idx]["ids"])==set(events[idx-1]["ids"])
 print("NATIVE_DEPENDENCY_HEALTH_ORDER_PASS")
root=d/"runtime/goreecloud-containers";assert sorted(x.name for x in root.iterdir())==["journal","locks"] and not list((root/"journal").iterdir())
PY
if [[ "${2:-}" == --health-order ]];then
 session="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["sessionDirectory"])' "$workspace/exercise.json")"
 "$gc" stack audit-session "$workspace/stack.json" "$workspace/admission.json" "$pin" "$session" | python3 -c 'import json,sys;r=json.load(sys.stdin);assert r["cleanupEvidenceObserved"] and not r["recoveryReviewRequired"] and r["recordedPhase"]=="cleanup-verified"'
 echo NATIVE_DEPENDENCY_HEALTH_AUDIT_PASS
fi
echo NATIVE_STACK_EXERCISE_PASS

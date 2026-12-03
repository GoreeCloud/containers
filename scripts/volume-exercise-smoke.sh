#!/usr/bin/env bash
# Native journaled single-caller OCI volume fixture, only in the verified
# dedicated staging scope. No host mount, chmod/chown of payload or fallback.
set -euo pipefail
umask 077
[[ "$#" == 1 && "$1" == --execute && "${GC_REQUIRE_STAGING_SCOPE:-}" == 1 && -n "${GC_VPS_STACK_WORKSPACE:-}" && "$(id -u)" != 0 ]]
w="$GC_VPS_STACK_WORKSPACE"
[[ "$w" =~ ^/tmp/gc-vps-canary\.[A-Za-z0-9]+$ && "$(hostname)" == "$GC_CANARY_EXPECTED_HOST" && "$(stat -c %u:%a "$w")" == "$(id -u):700" ]]
cd "$w"
sha256sum -c SHA256SUMS
gc="$w/gcontainers"
trap 'echo "Incomplete reserved volume exercise: retain exact private evidence; no forced cleanup" >&2' ERR
mkdir -m700 "$w/store" "$w/expected" "$w/review-snapshots" "$w/volume-runs"
mkdir -p "$w/bundle/rootfs/data/fixture"
"$gc" volume create "$w/store" fixture --experimental >/dev/null
"$gc" volume create "$w/expected" fixture --experimental >/dev/null
printf 'goreecloud-oci-persistent-fixture\0' > "$w/expected/fixture/payload"
python3 -I - "$w" <<'PYVOLUME'
import json,pathlib,sys
p=pathlib.Path(sys.argv[1])
s=dict(apiVersion="goreecloud.containers/v1alpha1",kind="Stack",metadata=dict(name="volume-fixture"),services=[dict(name="data",image="sha256:"+"a"*64,replicas=1,dependsOn=[],secretRefs=[],resources=dict(cpuMilli=500,memoryBytes=67108864),security=dict(runAsNonRoot=True,readOnlyRootFilesystem=True,network="isolated"))])
(p/"volume-stack.json").write_text(json.dumps(s))
c=json.loads((p/"bundle/config.json").read_text())
c["process"]["args"]=["/bin/probe","write"]
c["linux"]["seccomp"]["syscalls"][0]["names"].extend(["fsync","statfs"])
(p/"bundle/config.json").write_text(json.dumps(c))
PYVOLUME
readarray -t plan < <("$gc" stack instance-plan "$w/volume-stack.json" | python3 -c 'import json,sys;p=json.load(sys.stdin);assert p["instanceCount"]==1;print(p["planSHA256"]);print(p["startWaves"][0]["instances"][0]["id"])')
planpin="${plan[0]}";instance="${plan[1]}"
initial="$("$gc" volume fingerprint "$w/store" fixture | python3 -c 'import json,sys;print(json.load(sys.stdin)["contentSHA256"])')"
final="$("$gc" volume fingerprint "$w/expected" fixture | python3 -c 'import json,sys;print(json.load(sys.stdin)["contentSHA256"])')"
[[ "$initial" != "$final" ]]
for mode in rw ro;do
 if [[ "$mode" == ro ]];then
  python3 -I - "$w" <<'PYREAD'
import json,pathlib,sys
p=pathlib.Path(sys.argv[1])/"bundle/config.json";s=json.loads(p.read_text());s["process"]["args"]=["/bin/probe","verify"];p.write_text(json.dumps(s))
PYREAD
  initial="$final"
 fi
 snapshot="$("$gc" snapshot "$w/bundle" "$w/review-snapshots" --experimental | python3 -c 'import json,sys;print(json.load(sys.stdin)["contentSHA256"])')"
 reservation="$("$gc" stack reserve-volume-target "$w/volume-stack.json" "$planpin" "$instance" "$w/store" fixture "$initial" /data/fixture "$mode" --experimental | python3 -c 'import json,sys;print(json.load(sys.stdin)["reservationSHA256"])')"
 if "$gc" stack exercise-volume-target "$w/volume-stack.json" "$planpin" "$instance" "$w/store" fixture "$reservation" /data/fixture "$mode" "$final" "$w/bundle" "sha256:$(printf '%064d' 0)" "$w/volume-runs" --experimental > "$w/wrong-snapshot-$mode.json";then exit 1;fi
 test ! -e "$w/store/.gc-attachment-use"
 "$gc" stack review-volume-target "$w/volume-stack.json" "$planpin" "$instance" "$w/store" fixture "$reservation" /data/fixture "$mode" >/dev/null
 if [[ "$mode" == rw ]];then
  # Exercise a real final-content mismatch after the guest has written and
  # the engine has verified runtime removal. Do not modify the actual data.
  if "$gc" stack exercise-volume-target "$w/volume-stack.json" "$planpin" "$instance" "$w/store" fixture "$reservation" /data/fixture "$mode" "$initial" "$w/bundle" "$snapshot" "$w/volume-runs" --experimental > "$w/volume-result-rw.json";then exit 1;fi
  run="$(python3 -I - "$w" <<'PYFAIL'
import json,pathlib,sys
p=pathlib.Path(sys.argv[1]);r=json.loads((p/"volume-result-rw.json").read_text())
assert r["mountVerified"] and r["confinementVerified"] and r["runtimeCleanupVerified"] and r["recoveryReviewRequired"] and not r["reservationReleased"]
run=pathlib.Path(r["runDirectory"]);assert run.parent==p/"volume-runs"
assert (run/"runtime-cleanup.json").is_file()
assert (p/"store/fixture/payload").read_bytes()==b"goreecloud-oci-persistent-fixture\0"
print(run)
PYFAIL
)"
  usepin="sha256:$(sha256sum "$w/store/.gc-attachment-use" | cut -d' ' -f1)"
  cleanpin="sha256:$(sha256sum "$run/runtime-cleanup.json" | cut -d' ' -f1)"
  reject(){ if "$@" >/dev/null 2>&1;then echo "Unexpected acceptance" >&2;exit 1;fi; }
  reject "$gc" volume fingerprint "$w/store" fixture
  reject "$gc" stack cancel-volume-target "$w/volume-stack.json" "$planpin" "$instance" "$w/store" fixture "$reservation" /data/fixture rw --experimental
  wrong="sha256:$(printf '%064d' 0)"
  reject "$gc" stack recover-volume-use "$w/store" "$run" "$wrong" "$cleanpin" "$final" --experimental
  reject "$gc" stack recover-volume-use "$w/store" "$run" "$usepin" "$wrong" "$final" --experimental
  reject "$gc" stack recover-volume-use "$w/store" "$run" "$usepin" "$cleanpin" "$wrong" --experimental
  test "$usepin" = "sha256:$(sha256sum "$w/store/.gc-attachment-use" | cut -d' ' -f1)"
  test ! -e "$run/recovery-approved.json"
  "$gc" stack recover-volume-use "$w/store" "$run" "$usepin" "$cleanpin" "$final" --experimental > "$w/volume-recovery.json"
  python3 -I - "$w" "$run" "$initial" "$final" <<'PYRECOVERY'
import json,pathlib,sys
p,run=map(pathlib.Path,sys.argv[1:3]);r=json.loads((p/"volume-recovery.json").read_text())
assert r["runtimeCleanupVerified"] and r["reservationReleased"] and not r["recoveryReviewRequired"]
assert r["originalExpectedSHA256"]==sys.argv[3] and r["finalSHA256"]==sys.argv[4]
assert json.loads((run/"recovery-result.json").read_text())==r
assert (run/"recovery-approved.json").is_file()
assert not (p/"store/.gc-attachment-use").exists() and not (p/"store/.gc-attachment-review").exists()
assert (p/"store/fixture/payload").read_bytes()==b"goreecloud-oci-persistent-fixture\0"
print("NATIVE_VOLUME_FINAL_MISMATCH_RECOVERY_PASS")
PYRECOVERY
  reject "$gc" stack recover-volume-use "$w/store" "$run" "$usepin" "$cleanpin" "$final" --experimental
  "$gc" volume fingerprint "$w/store" fixture "$final" >/dev/null
  continue
 fi
 "$gc" stack exercise-volume-target "$w/volume-stack.json" "$planpin" "$instance" "$w/store" fixture "$reservation" /data/fixture "$mode" "$final" "$w/bundle" "$snapshot" "$w/volume-runs" --experimental > "$w/volume-result-$mode.json"
 python3 -I - "$w" "$mode" "$final" <<'PYRESULT'
import json,pathlib,sys
p=pathlib.Path(sys.argv[1]);r=json.loads((p/("volume-result-"+sys.argv[2]+".json")).read_text())
assert r["mountVerified"] and r["confinementVerified"] and r["readOnlyRootVerified"] and r["runtimeCleanupVerified"] and r["reservationReleased"] and not r["recoveryReviewRequired"] and not r["deploymentAuthorized"]
assert r["finalSHA256"]==sys.argv[3]
run=pathlib.Path(r["runDirectory"]);assert run.parent==p/"volume-runs"
assert json.loads((run/"result.json").read_text())==r
assert (run/"cleanup-verified.json").is_file() and (run/"binding.json").is_file()
assert not (p/"store/.gc-attachment-review").exists() and not (p/"store/.gc-attachment-use").exists()
assert (p/"store/fixture/payload").read_bytes()==b"goreecloud-oci-persistent-fixture\0"
assert not (p/"store/fixture/denied").exists()
print("NATIVE_RESERVED_VOLUME_"+sys.argv[2].upper()+"_PASS")
PYRESULT
 "$gc" volume fingerprint "$w/store" fixture "$final" >/dev/null
done
echo NATIVE_WRITABLE_VOLUME_REATTACH_PASS

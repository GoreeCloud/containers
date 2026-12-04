#!/usr/bin/env bash
# Isolated first-party delegated stack staging canary on the authorized VPS Mesh only.
# No service cutover, package installation, port, host mount or privilege escalation.
set -euo pipefail
umask 077
[[ ( "$#" == 1 || ( "$#" == 2 && ( "$2" == --active-health || "$2" == --health-order || "$2" == --persistent-health || "$2" == --oom-restart || "$2" == --policy-restart || "$2" == --catalog-lifecycle || "$2" == --partial-rollback || "$2" == --partial-crash || "$2" == --catalog-auth-lifecycle || "$2" == --volume-lifecycle || "$2" == --recovery-evidence || "$2" == --native-profile || "$2" == --native-workloads ) ) ) && "$1" == --execute && -n "${GC_CANARY_EXPECTED_HOST:-}" && "$(hostname)" == "$GC_CANARY_EXPECTED_HOST" && "$(id -u)" != 0 && "$(uname -m)" == x86_64 ]]
cd "$(dirname -- "${BASH_SOURCE[0]}")"
w="$PWD"
[[ "$w" =~ ^/tmp/gc-vps-canary\.[A-Za-z0-9]+$ && ! -L "$w" && "$(stat -c %u "$w")" == "$(id -u)" && "$(stat -c %a "$w")" == 700 ]]
# Fixed dedicated path on VPS; the already qualified laptop path remains
# explicit for laptop-only fixtures. Never select Docker's incumbent runtime.
if [[ "$GC_CANARY_EXPECTED_HOST" == goreecloud-vps-mesh ]]; then
  runtime=/usr/local/libexec/goreecloud-containers/runc
elif [[ "$GC_CANARY_EXPECTED_HOST" == personal-laptop-ideapad3-01 || "${RUNNER_ENVIRONMENT:-}" == github-hosted || "${GC_LIVE_RECOVERY_TARGET:-}" == github-disposable ]]; then
  runtime=/usr/local/bin/runc
else
  echo "No reviewed runtime for this fixture target" >&2; exit 1
fi
[[ "$(stat -c '%u:%g:%a' "$runtime")" == 0:0:755 && ! -L "$runtime" ]]
printf '%s  %s\n' 84da88622bbfa6dcccf52262ef52e81847ff5831190be71fdc7db1358bd199a4 "$runtime" | sha256sum -c -
export PATH="${runtime%/*}:/usr/bin:/bin"
export GC_CANARY_RUNC="$runtime"
sha256sum -c SHA256SUMS
# The actual Go engine independently enforces runtime trust/version on
# every operation. Refuse unavailable/ineligible runtimes before scope edits.
"$w/gcontainers" doctor | python3 -I -c 'import json,sys; d=json.load(sys.stdin); assert d["runc_security_baseline_met"] is True'

if [[ "${2:-}" == --oom-restart ]];then
 export GC_OOM_CANARY=1
fi
# Confirm this invocation is confined by the dedicated transient scope.
python3 -I - <<'PY'
import pathlib,os
r=pathlib.Path('/proc/self/cgroup').read_text().strip()
assert r.startswith('0::/')
base=pathlib.Path('/sys/fs/cgroup')
p=(base/r[4:]).resolve(strict=True)
assert p.is_relative_to(base) and p.name.startswith('gc-containers-canary-') and (p.name.endswith('.scope') or (p.name.startswith('gc-containers-canary-managed-') and p.name.endswith('.service')))
assert (p/'cpu.max').read_text().split()==['200000','100000']
assert (p/'memory.max').read_text().strip()==str(512*1024*1024)
assert (p/'pids.max').read_text().strip()=='128'
if __import__('os').environ.get('GC_OOM_CANARY') == '1':
 assert (p/'memory.swap.max').read_text().strip()=='0'
assert os.access(p,os.W_OK)
print('CANARY_SCOPE_LIMITS_PASS')
PY
# Keep the launcher in an otherwise empty delegated subtree. No writes
# outside this exact transient scope; only our own shell is moved.
scope="$(python3 -I - <<'PYSCOPE'
import pathlib
r=pathlib.Path('/proc/self/cgroup').read_text().strip()
assert r.startswith('0::/')
p=pathlib.Path('/sys/fs/cgroup')/r[4:]
assert p.resolve(strict=True)==p and p.name.startswith('gc-containers-canary-') and (p.name.endswith('.scope') or (p.name.startswith('gc-containers-canary-managed-') and p.name.endswith('.service')))
print(p)
PYSCOPE
)"
[[ ( "$scope" == /sys/fs/cgroup/*/gc-containers-canary-*.scope || "$scope" == /sys/fs/cgroup/*/gc-containers-canary-managed-*.service ) && -d "$scope" && ! -L "$scope" ]]
test ! -e "$scope/launcher"
mkdir -- "$scope/launcher"
printf '%s\n' "$$" > "$scope/launcher/cgroup.procs"
test -z "$(cat "$scope/cgroup.procs")"
printf '+cpu +memory +pids\n' > "$scope/cgroup.subtree_control"
python3 -I - "$scope" <<'PYDELEGATE'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); assert set((p/'cgroup.subtree_control').read_text().split()) >= {'cpu','memory','pids'}
r=pathlib.Path('/proc/self/cgroup').read_text().strip()
assert r[3:]==str(p).removeprefix('/sys/fs/cgroup')+'/launcher'
print('CANARY_LAUNCHER_DELEGATION_PASS')
PYDELEGATE
mkdir -m700 "$w/runtime" "$w/bundle"
mkdir -p "$w/bundle/rootfs"/{bin,dev/pts,proc}
cp -- "$w/probe" "$w/bundle/rootfs/bin/probe"
chmod 0500 "$w/bundle/rootfs/bin/probe"
export XDG_RUNTIME_DIR="$w/runtime"
python3 -I - "$w/bundle/config.json" "${2:-}" <<'PY'
import json,os,sys
caps={n:[] for n in ('bounding','effective','inheritable','permitted','ambient')}
allow="execve read write close exit exit_group brk mmap mprotect munmap arch_prctl set_tid_address set_robust_list rseq prlimit64 getrandom readlink readlinkat openat newfstatat fstat fstatfs getdents64 lseek getpid getuid getgid geteuid getegid prctl capget rt_sigaction rt_sigprocmask rt_sigreturn clock_nanosleep nanosleep clock_gettime gettid futex fcntl getcwd statx access faccessat2".split()
if sys.argv[2] in ("--active-health","--health-order","--persistent-health"):allow.extend(["socket","bind","listen","accept4"])
s=dict(ociVersion='1.2.0',process=dict(args=['/bin/probe'],cwd='/',env=['PATH=/bin'],user=dict(uid=0,gid=0),capabilities=caps,noNewPrivileges=True,terminal=False),root=dict(path='rootfs',readonly=True),mounts=[dict(destination='/proc',type='proc',source='proc',options=['ro','nosuid','noexec','nodev']),dict(destination='/dev',type='tmpfs',source='tmpfs',options=['nosuid','noexec','nodev','mode=755','size=65536k']),dict(destination='/dev/pts',type='devpts',source='devpts',options=['nosuid','noexec','newinstance','ptmxmode=0666','mode=0620'])],linux=dict(namespaces=[dict(type=n) for n in ['user','pid','mount','network','ipc','uts']],uidMappings=[dict(containerID=0,hostID=os.getuid(),size=1)],gidMappings=[dict(containerID=0,hostID=os.getgid(),size=1)],seccomp=dict(defaultAction='SCMP_ACT_ERRNO',architectures=['SCMP_ARCH_X86_64'],syscalls=[dict(names=allow,action='SCMP_ACT_ALLOW')])))
s["linux"]["resources"]={"cpu":{"quota":50000,"period":100000},"memory":{"limit":67108864},"pids":{"limit":32}}
if sys.argv[2]=="--native-workloads":s["mounts"].append(dict(destination="/tmp",type="tmpfs",source="tmpfs",options=["nosuid","noexec","nodev","size=67108864","mode=1777"]))
with open(sys.argv[1],'w') as f:json.dump(s,f)
PY
export GC_REQUIRE_STAGING_SCOPE=1 GC_VPS_STACK_WORKSPACE="$w"
if [[ "${2:-}" == --recovery-evidence ]];then
 export GC_LIVE_RECOVERY_FIXTURE="$w"
 "$w/recovery-test" -test.run '^TestLiveInterruptedRecoveryFixture$' -test.v -test.timeout=50s
 echo VPS_LIVE_RECOVERY_EVIDENCE_PASS
 exit 0
fi
if [[ "${2:-}" == --volume-lifecycle ]];then
 bash "$w/volume-exercise-smoke.sh" --execute
 echo VPS_RESERVED_VOLUME_CANARY_PASS
 exit 0
fi
# Reuse the original reviewed image/plan/admission and supervision exercise.
bash "$w/stack-exercise-smoke.sh" --execute "${2:---supervised-restart}"
test ! -e "$w/sessions/active-session"
test -z "$(find "$w/leases" -name 'lease-*.json' -print -quit)"
echo VPS_DELEGATED_STACK_CANARY_PASS

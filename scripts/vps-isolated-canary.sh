#!/usr/bin/env bash
# Isolated first-party staging canary on the authorized VPS Mesh only.
# No service cutover, package installation, port, host mount or privilege escalation.
set -euo pipefail
umask 077
[[ "$#" == 1 && "$1" == --execute && -n "${GC_CANARY_EXPECTED_HOST:-}" && "$(hostname)" == "$GC_CANARY_EXPECTED_HOST" && "$(id -u)" != 0 && "$(uname -m)" == x86_64 ]]
cd "$(dirname -- "${BASH_SOURCE[0]}")"
w="$PWD"
[[ "$w" =~ ^/tmp/gc-vps-canary\.[A-Za-z0-9]+$ && ! -L "$w" && "$(stat -c %u "$w")" == "$(id -u)" && "$(stat -c %a "$w")" == 700 ]]
export PATH=/usr/bin:/bin
[[ "$(stat -Lc '%u:%g:%a' /usr/bin/runc)" == 0:0:755 ]]
printf '%s  %s\n' d29ccb476a822c673c65a20aef79cd41c57fb58bf859dfb0675bee79c13a683f /usr/bin/runc | sha256sum -c -
sha256sum -c SHA256SUMS
# Confirm this invocation is confined by the dedicated transient scope.
python3 -I - <<'PY'
import pathlib,os
r=pathlib.Path('/proc/self/cgroup').read_text().strip()
assert r.startswith('0::/')
base=pathlib.Path('/sys/fs/cgroup')
p=(base/r[4:]).resolve(strict=True)
assert p.is_relative_to(base) and p.name.startswith('gc-containers-canary-') and p.name.endswith('.scope')
assert (p/'cpu.max').read_text().split()==['50000','100000']
assert (p/'memory.max').read_text().strip()==str(128*1024*1024)
assert (p/'pids.max').read_text().strip()=='32'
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
assert p.resolve(strict=True)==p and p.name.startswith('gc-containers-canary-') and p.name.endswith('.scope')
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
p=pathlib.Path(sys.argv[1]); assert set((p/'cgroup.subtree_control').read_text().split()) >= {'cpu','memory','pids'}
r=pathlib.Path('/proc/self/cgroup').read_text().strip()
assert r[3:]==str(p).removeprefix('/sys/fs/cgroup')+'/launcher'
print('CANARY_LAUNCHER_DELEGATION_PASS')
PYDELEGATE
mkdir -m700 "$w/runtime" "$w/bundle" "$w/snapshots"
mkdir -p "$w/bundle/rootfs"/{bin,dev/pts,proc}
cp -- "$w/probe" "$w/bundle/rootfs/bin/probe"
chmod 0500 "$w/bundle/rootfs/bin/probe"
export XDG_RUNTIME_DIR="$w/runtime"
gc="$w/gcontainers"
python3 -I - "$w/bundle/config.json" <<'PY'
import json,os,sys
caps={n:[] for n in ('bounding','effective','inheritable','permitted','ambient')}
allow="execve read write close exit exit_group brk mmap mprotect munmap arch_prctl set_tid_address set_robust_list rseq prlimit64 getrandom readlink readlinkat openat newfstatat fstat fstatfs getdents64 lseek getpid getuid getgid geteuid getegid prctl capget rt_sigaction rt_sigprocmask rt_sigreturn clock_nanosleep nanosleep clock_gettime gettid futex fcntl getcwd statx access faccessat2".split()
s=dict(ociVersion='1.2.0',process=dict(args=['/bin/probe'],cwd='/',env=['PATH=/bin'],user=dict(uid=0,gid=0),capabilities=caps,noNewPrivileges=True,terminal=False),root=dict(path='rootfs',readonly=True),mounts=[dict(destination='/proc',type='proc',source='proc',options=['ro','nosuid','noexec','nodev']),dict(destination='/dev',type='tmpfs',source='tmpfs',options=['nosuid','noexec','nodev','mode=755','size=65536k']),dict(destination='/dev/pts',type='devpts',source='devpts',options=['nosuid','noexec','newinstance','ptmxmode=0666','mode=0620'])],linux=dict(namespaces=[dict(type=n) for n in ['user','pid','mount','network','ipc','uts']],uidMappings=[dict(containerID=0,hostID=os.getuid(),size=1)],gidMappings=[dict(containerID=0,hostID=os.getgid(),size=1)],seccomp=dict(defaultAction='SCMP_ACT_ERRNO',architectures=['SCMP_ARCH_X86_64'],syscalls=[dict(names=allow,action='SCMP_ACT_ALLOW')])))
s["linux"]["resources"]={"cpu":{"quota":25000,"period":100000},"memory":{"limit":67108864},"pids":{"limit":16}}
with open(sys.argv[1],'w') as f:json.dump(s,f)
PY
"$gc" preflight "$w/bundle" >/dev/null
snapshot="$("$gc" snapshot "$w/bundle" "$w/snapshots" --experimental | python3 -c 'import json,sys;r=json.load(sys.stdin);assert not r["executionAuthorized"];print(r["directory"])')"
id='gc-vps-canary'
trap 'echo "Canary incomplete; retain private state, guest self-expires; no forced cleanup" >&2' ERR
"$gc" oci create --runtime runc --id "$id" --bundle "$snapshot" --experimental
# Check the created init before the guest entrypoint is released.
"$gc" oci state --runtime runc --id "$id" > "$w/created.json"
if ! python3 -I - "$w/created.json" "$scope" <<'PYCREATED'
import json,sys,pathlib
s=json.load(open(sys.argv[1]));assert s['status']=='created' and s['id']=='gc-vps-canary' and s['pid']>0
p=pathlib.Path('/proc')/str(s['pid'])
r=(p/'cgroup').read_text().strip();assert r.startswith('0::/')
base=pathlib.Path('/sys/fs/cgroup')
cg=(base/r[4:]).resolve(strict=True)
scope=pathlib.Path(sys.argv[2])
assert cg.is_relative_to(scope) and cg.name==s['id']
assert (cg/'cpu.max').read_text().split()==['25000','100000']
assert (cg/'memory.max').read_text().strip()=='67108864'
assert (cg/'pids.max').read_text().strip()=='16'
assert str(s['pid']) in (cg/'cgroup.procs').read_text().split()
print('CANARY_PRESTART_CONTAINMENT_PASS')
PYCREATED
then
  # The exact fresh runtime ID is still created, never started.
  "$gc" oci delete --runtime runc --id "$id" --experimental
  echo 'Prestart containment refused; exact created fixture removed' >&2
  exit 1
fi
"$gc" oci start --runtime runc --id "$id" --experimental
sleep 1
"$gc" oci state --runtime runc --id "$id" > "$w/running.json"
python3 -I - "$w/running.json" "$scope" <<'PY'
import json,os,sys,pathlib
s=json.load(open(sys.argv[1]));assert s['status']=='running' and s['id']=='gc-vps-canary' and s['pid']>0
p=pathlib.Path('/proc')/str(s['pid'])
for ns in ('user','mnt','pid','net','ipc','uts'):
 a=os.stat('/proc/self/ns/'+ns);b=os.stat(p/'ns'/ns)
 assert (a.st_dev,a.st_ino)!=(b.st_dev,b.st_ino)
status=dict(l.split(':',1) for l in (p/'status').read_text().splitlines() if ':' in l)
assert status['Name'].strip()=='probe' and status['NSpid'].split()[-1]=='1'
assert status['Uid'].split()==[str(os.getuid())]*4 and status['Gid'].split()==[str(os.getgid())]*4
assert status['NoNewPrivs'].strip()=='1' and status['Seccomp'].strip()=='2'
assert all(int(status[k].strip(),16)==0 for k in ('CapInh','CapPrm','CapEff','CapBnd','CapAmb'))
r=(p/'cgroup').read_text().strip();assert r.startswith('0::/')
cg=(pathlib.Path('/sys/fs/cgroup')/r[4:]).resolve(strict=True)
assert cg.is_relative_to(pathlib.Path(sys.argv[2])) and cg.name==s['id']
assert (cg/'cpu.max').read_text().split()==['25000','100000']
assert (cg/'memory.max').read_text().strip()=='67108864'
assert (cg/'pids.max').read_text().strip()=='16'
assert str(s['pid']) in (cg/'cgroup.procs').read_text().split()
print('CANARY_LIVE_CONFINEMENT_PASS')
PY
"$gc" oci stop --runtime runc --id "$id" --experimental
"$gc" oci state --runtime runc --id "$id" | python3 -c 'import json,sys;assert json.load(sys.stdin)["status"]=="stopped"'
"$gc" oci delete --runtime runc --id "$id" --experimental
test ! -e "$w/runtime/goreecloud-containers/$id"
"$gc" oci pending-summary | python3 -c 'import json,sys;assert json.load(sys.stdin)["pendingCount"]==0'
trap - ERR
echo VPS_ISOLATED_OCI_CANARY_PASS

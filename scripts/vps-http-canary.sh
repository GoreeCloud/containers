#!/usr/bin/env bash
# Isolated first-party HTTP staging canary on the authorized VPS Mesh only.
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
assert (p/'cpu.max').read_text().split()==['200000','100000']
assert (p/'memory.max').read_text().strip()==str(512*1024*1024)
assert (p/'pids.max').read_text().strip()=='128'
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
for tool in /usr/bin/nsenter /usr/bin/unshare /usr/sbin/ip /usr/sbin/nft /usr/bin/python3; do [[ "$(stat -Lc '%u:%g:%a' "$tool")" == 0:0:755 ]]; done
export XDG_RUNTIME_DIR="$w/runtime" GC_REQUIRE_STAGING_SCOPE=1
gc="$w/gcontainers"
python3 -I - "$w/bundle/config.json" <<'PY'
import json,os,sys
caps={n:[] for n in ('bounding','effective','inheritable','permitted','ambient')}
allow="execve read write close exit exit_group brk mmap mprotect munmap arch_prctl set_tid_address set_robust_list rseq prlimit64 getrandom readlink readlinkat openat newfstatat fstat fstatfs getdents64 lseek getpid getuid getgid geteuid getegid prctl capget rt_sigaction rt_sigprocmask rt_sigreturn clock_nanosleep nanosleep clock_gettime gettid futex fcntl getcwd statx access faccessat2 socket bind listen accept4 alarm".split()
s=dict(ociVersion='1.2.0',process=dict(args=['/bin/probe'],cwd='/',env=['PATH=/bin'],user=dict(uid=0,gid=0),capabilities=caps,noNewPrivileges=True,terminal=False),root=dict(path='rootfs',readonly=True),mounts=[dict(destination='/proc',type='proc',source='proc',options=['ro','nosuid','noexec','nodev']),dict(destination='/dev',type='tmpfs',source='tmpfs',options=['nosuid','noexec','nodev','mode=755','size=65536k']),dict(destination='/dev/pts',type='devpts',source='devpts',options=['nosuid','noexec','newinstance','ptmxmode=0666','mode=0620'])],linux=dict(namespaces=[dict(type=n) for n in ['user','pid','mount','network','ipc','uts']],uidMappings=[dict(containerID=0,hostID=os.getuid(),size=1)],gidMappings=[dict(containerID=0,hostID=os.getgid(),size=1)],seccomp=dict(defaultAction='SCMP_ACT_ERRNO',architectures=['SCMP_ARCH_X86_64'],syscalls=[dict(names=allow,action='SCMP_ACT_ALLOW')])))
s["linux"]["resources"]={"cpu":{"quota":25000,"period":100000},"memory":{"limit":67108864},"pids":{"limit":16}}
with open(sys.argv[1],'w') as f:json.dump(s,f)
PY
"$gc" preflight "$w/bundle" >/dev/null
snapshot="$("$gc" snapshot "$w/bundle" "$w/snapshots" --experimental | python3 -c 'import json,sys;r=json.load(sys.stdin);assert not r["executionAuthorized"];print(r["directory"])')"

id='gc-network-fixture'
state="$XDG_RUNTIME_DIR/goreecloud-containers"
trap 'echo "HTTP staging incomplete; preserve private evidence, no forced cleanup" >&2' ERR
"$gc" oci create --runtime runc --id "$id" --bundle "$snapshot" --experimental
"$gc" oci start --runtime runc --id "$id" --experimental
/usr/bin/runc --root "$state" state "$id" > "$w/running.json"
python3 - "$w" "$state" "$w/oci-network-peer.py" http <<'PYHOST'
import json,os,pathlib,re,subprocess,sys
w,state,helper=map(pathlib.Path,sys.argv[1:4]);mode=sys.argv[4];assert mode in ("echo","http")
runc="/usr/bin/runc"
original=json.loads((w/"running.json").read_text())
assert original["id"]=="gc-network-fixture" and original["status"]=="running" and pathlib.Path(original["bundle"]).parent==w/"snapshots"
pid=original["pid"];assert isinstance(pid,int) and pid>1
proc=pathlib.Path("/proc")/str(pid)
def generation():
    raw=(proc/"stat").read_text();assert raw.startswith(str(pid)+" (")
    return raw[raw.rfind(")")+1:].split()[19]
def verify():
    current=json.loads(subprocess.check_output([runc,"--root",str(state),"state","gc-network-fixture"],timeout=4))
    assert all(current[k]==original[k] for k in ("pid","id","bundle","status"))
    fields=dict(line.split(":",1) for line in (proc/"status").read_text().splitlines() if ":" in line)
    assert fields["Uid"].split()==[str(os.getuid())]*4
    assert fields["Gid"].split()==[str(os.getgid())]*4
    assert fields["NoNewPrivs"].strip()=="1" and fields["Seccomp"].strip()=="2"
    assert all(int(fields[k],16)==0 for k in ("CapEff","CapPrm","CapInh","CapBnd","CapAmb"))
verify();first=generation();fds=[]
try:
    host=[];guest=[]
    for kind in ("user","net"):
        h=os.readlink("/proc/self/ns/"+kind)
        path=proc/"ns"/kind
        g=os.readlink(path)
        assert re.fullmatch(kind+r":\[[0-9]+\]",g) and h!=g
        fd=os.open(path,os.O_RDONLY|os.O_CLOEXEC)
        fds.append(fd);host.append(h);guest.append(g)
        assert os.readlink("/proc/self/fd/"+str(fd))==g and os.readlink(path)==g
    verify();assert generation()==first
    # Pass pinned namespace descriptors instead of a mutable PID path.
    # The joined helper independently verifies both exact namespace IDs.
    subprocess.run(["/usr/bin/nsenter","--preserve-credentials","--user=/proc/self/fd/"+str(fds[0]),"--net=/proc/self/fd/"+str(fds[1]),"--","/usr/bin/python3","-I",str(helper),"--configure",host[0],host[1],guest[0],guest[1],str(os.getuid()),mode,str(w/"http-probe-test")],pass_fds=tuple(fds),timeout=15,check=True,env={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LC_ALL":"C"})
    assert host==[os.readlink("/proc/self/ns/"+kind) for kind in ("user","net")]
finally:
    for fd in fds:os.close(fd)
PYHOST
for _attempt in {1..15};do
 if /usr/bin/runc --root "$state" state gc-network-fixture | python3 -c 'import json,sys;assert json.load(sys.stdin)["status"]=="stopped"';then break;fi
 sleep .2
done
/usr/bin/runc --root "$state" state gc-network-fixture | python3 -c 'import json,sys;assert json.load(sys.stdin)["status"]=="stopped"'
"$w/gcontainers" oci delete --runtime runc --id gc-network-fixture --experimental
test ! -e "$state/gc-network-fixture"
"$gc" oci pending-summary | python3 -c 'import json,sys;assert json.load(sys.stdin)["pendingCount"]==0'
trap - ERR
echo VPS_HTTP_QUALIFICATION_PASS

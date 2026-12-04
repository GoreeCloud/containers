#!/usr/bin/env bash
# First-party fixed synthetic OCI fixture; no production or host interfaces.
set -euo pipefail
umask 077
[[ ( "$#" == 1 || ( "$#" == 2 && "$2" == --http ) ) && "$1" == --execute && "$(id -u)" != 0 && "$(uname -m)" == x86_64 ]]
cd "$(dirname -- "${BASH_SOURCE[0]}")/.."
runc=/usr/local/bin/runc
[[ "$(stat -c %u "$runc")" == 0 ]]
printf '%s  %s\n' 50dcc0b257d724fe07f3852c2dda52340223f038227c7572644eec870741223e "$runc" | sha256sum -c -
prepare="$(bash scripts/oci-smoke.sh --prepare-only)"
w="$(printf '%s\n' "$prepare" | sed -n 's/^Private fixture directory: //p')"
[[ "$w" =~ ^/tmp/gcontainers-smoke\.[A-Za-z0-9]+$ && -d "$w" && ! -L "$w" && "$(stat -c %u "$w")" == "$(id -u)" && "$(stat -c %a "$w")" == 700 ]]
echo "Private OCI network fixture: $w"
trap 'echo "Fixture incomplete; preserve $w; guest self-expires; no forced removal" >&2' ERR
go_cmd="$(command -v go)"
export PATH=/usr/local/bin:/usr/bin:/bin
export XDG_RUNTIME_DIR="$w/runtime"
mkdir -m700 "$w/state"
mode='echo'
flags=()
if [[ "${2:-}" == --http ]];then mode=http;flags=(-DGC_HTTP_FIXTURE);"$go_cmd" test -c -o "$w/http-probe-test" ./internal/health;fi
gcc -static -O2 -Wall -Wextra -Werror "${flags[@]}" scripts/fixtures/oci-network-guest.c -o "$w/bundle/rootfs/bin/probe"
python3 - "$w/bundle/config.json" <<'PY'
import json,pathlib,sys
p=pathlib.Path(sys.argv[1]);s=json.loads(p.read_text())
s["linux"]["seccomp"]["syscalls"][0]["names"].extend(["socket","bind","listen","accept4","alarm"])
p.write_text(json.dumps(s))
PY
# The existing bundle policy supports socket syscalls within private namespaces.
"$w/gcontainers" preflight "$w/bundle"
state="$XDG_RUNTIME_DIR/goreecloud-containers"
"$w/gcontainers" oci create --runtime runc --id gc-network-fixture --bundle "$w/bundle" --experimental
"$w/gcontainers" oci start --runtime runc --id gc-network-fixture --experimental
"$runc" --root "$state" state gc-network-fixture > "$w/running.json"
python3 - "$w" "$state" "$PWD/scripts/oci-network-peer.py" "$mode" <<'PYHOST'
import json,os,pathlib,re,subprocess,sys
w,state,helper=map(pathlib.Path,sys.argv[1:4]);mode=sys.argv[4];assert mode in ("echo","http")
runc="/usr/local/bin/runc"
original=json.loads((w/"running.json").read_text())
assert original["id"]=="gc-network-fixture" and original["status"]=="running" and original["bundle"]==str(w/"bundle")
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
 if "$runc" --root "$state" state gc-network-fixture | python3 -c 'import json,sys;assert json.load(sys.stdin)["status"]=="stopped"';then break;fi
 sleep .2
done
"$runc" --root "$state" state gc-network-fixture | python3 -c 'import json,sys;assert json.load(sys.stdin)["status"]=="stopped"'
"$w/gcontainers" oci delete --runtime runc --id gc-network-fixture --experimental
test ! -e "$state/gc-network-fixture"
echo OCI_NETWORK_FIXTURE_CLEANUP_PASS

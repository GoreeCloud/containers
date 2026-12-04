#!/usr/bin/env bash
# Fixed synthetic data projection; no bind mounts, production or arbitrary launch.
set -euo pipefail
umask 077
[[ ( "$#" == 1 || ( "$#" == 2 && "$2" == --delegated ) ) && "$1" == --execute && "$(id -u)" != 0 && "$(uname -m)" == x86_64 ]]
cd "$(dirname -- "${BASH_SOURCE[0]}")/.."
printf '%s  %s\n' 50dcc0b257d724fe07f3852c2dda52340223f038227c7572644eec870741223e /usr/local/bin/runc | sha256sum -c -
prep="$(GC_SMOKE_RESOURCES=1 bash scripts/oci-smoke.sh --prepare-only)"
w="$(printf '%s\n' "$prep" | sed -n 's/^Private fixture directory: //p')"
[[ "$w" =~ ^/tmp/gcontainers-smoke\.[A-Za-z0-9]+$ && -d "$w" && ! -L "$w" && "$(stat -c %u "$w")" == "$(id -u)" && "$(stat -c %a "$w")" == 700 ]]
echo "Private projection fixture: $w"
trap 'echo "Incomplete fixture: preserve $w; guest self-expires; no forced cleanup" >&2' ERR
export PATH=/usr/local/bin:/usr/bin:/bin
export XDG_RUNTIME_DIR="$w/runtime"
gc="$w/gcontainers"
mkdir -m700 "$w/volumes" "$w/export" "$w/snapshots"
"$gc" volume create "$w/volumes" fixture --experimental
printf '%s' reserved-synthetic-projection > "$w/volumes/fixture/payload"
digest="$("$gc" volume fingerprint "$w/volumes" fixture | python3 -c 'import json,sys;print(json.load(sys.stdin)["contentSHA256"])')"
instance="gc-$(printf '%040d' 1)"
plan="sha256:$(printf '%064d' 2)"
reservation="$("$gc" volume prepare-attachment "$w/volumes" fixture "$digest" "$instance" "$plan" --experimental | python3 -c 'import json,sys;r=json.load(sys.stdin);assert r["reservationPresent"] and not r["mountAuthorized"];print(r["reservationSHA256"])')"
"$gc" volume export-attachment "$w/volumes" "$reservation" "$instance" "$plan" "$w/export" projection --experimental | python3 -c 'import json,sys;r=json.load(sys.stdin);assert r["files"]==1 and not r["mountVerified"] and not r["applicationConsistent"]'
"$gc" volume verify-backup "$w/export/projection" "$digest" >/dev/null
test ! -e "$w/bundle/rootfs/data"
mv -- "$w/export/projection" "$w/bundle/rootfs/data"
if [[ "${2:-}" == --delegated ]];then
 # The verified detached synthetic copy, not the original store, is
 # converted to the existing guest-readable snapshot layout.
 python3 - "$w/bundle" <<'PYMAP'
import json,os,pathlib,pwd,sys
p=pathlib.Path(sys.argv[1]);c=p/"config.json";s=json.loads(c.read_text())
name=pwd.getpwuid(os.getuid()).pw_name
def first(f):
    ids=[int(a) for owner,a,n in (line.split(":") for line in pathlib.Path(f).read_text().splitlines()) if owner in (name,str(os.getuid())) and int(n)>0]
    assert len(ids)==1 and ids[0]>=65536
    return ids[0]
s["process"]["user"]={"uid":1000,"gid":1000}
for key,f in (("uidMappings","/etc/subuid"),("gidMappings","/etc/subgid")):
    s["linux"][key].append(dict(containerID=1000,hostID=first(f),size=1))
c.write_text(json.dumps(s));c.chmod(0o600)
assert (p/"rootfs/data/payload").read_bytes()==b"reserved-synthetic-projection"
for f in (p/"rootfs").rglob("*"):
    if f.is_dir():f.chmod(0o755)
(p/"rootfs").chmod(0o755)
(p/"rootfs/data/payload").chmod(0o444)
PYMAP
 gcc -static -O2 -Wall -Wextra -Werror -DGC_GUEST_ID=1000 scripts/fixtures/oci-projection-guest.c -o "$w/bundle/rootfs/bin/probe"
 chmod 0555 "$w/bundle/rootfs/bin/probe"
 "$gc" preflight-delegated "$w/bundle"
 snapshot="$("$gc" snapshot-delegated "$w/bundle" "$w/snapshots" --experimental | python3 -c 'import json,sys;r=json.load(sys.stdin);assert r["delegatedGuest"] and not r["executionAuthorized"];print(r["directory"])')"
 test "$(stat -c %a "$snapshot/rootfs/data/payload")" == 444
 cmp "$snapshot/rootfs/data/payload" "$w/volumes/fixture/payload"
 "$gc" oci create --runtime runc --id gc-projection-fixture --bundle "$snapshot" --delegated-guest --experimental
else
 gcc -static -O2 -Wall -Wextra -Werror scripts/fixtures/oci-projection-guest.c -o "$w/bundle/rootfs/bin/probe"
 "$gc" preflight "$w/bundle"
 snapshot="$("$gc" snapshot "$w/bundle" "$w/snapshots" --experimental | python3 -c 'import json,sys;r=json.load(sys.stdin);assert not r["executionAuthorized"];print(r["directory"])')"
 "$gc" volume verify-backup "$snapshot/rootfs/data" "$digest" >/dev/null
 "$gc" oci create --runtime runc --id gc-projection-fixture --bundle "$snapshot" --experimental
fi
"$gc" oci start --runtime runc --id gc-projection-fixture --experimental
sleep 1
"$gc" oci state --runtime runc --id gc-projection-fixture | python3 -c 'import json,sys;r=json.load(sys.stdin);assert r["status"]=="running"'
if [[ "${2:-}" == --delegated ]];then
 "$gc" delegated-observe runc gc-projection-fixture "$snapshot" | python3 -c 'import json,sys;r=json.load(sys.stdin);assert r["subordinateIdentityObserved"] and r["resourceLimitsObserved"] and r["zeroCapabilitiesObserved"] and r["noNewPrivilegesObserved"]'
fi
"$gc" oci stop --runtime runc --id gc-projection-fixture --experimental
"$gc" oci delete --runtime runc --id gc-projection-fixture --experimental
if [[ "${2:-}" == --delegated ]];then
 cmp "$snapshot/rootfs/data/payload" "$w/volumes/fixture/payload"
else
 "$gc" volume verify-backup "$snapshot/rootfs/data" "$digest" >/dev/null
fi
"$gc" volume review-attachment "$w/volumes" "$reservation" | python3 -c 'import json,sys;r=json.load(sys.stdin);assert r["reservationPresent"] and r["contentVerified"] and not r["mountAuthorized"]'
"$gc" volume cancel-attachment "$w/volumes" "$reservation" --experimental | python3 -c 'import json,sys;r=json.load(sys.stdin);assert r["cancelled"]'
"$gc" volume fingerprint "$w/volumes" fixture "$digest" >/dev/null
echo RESERVED_READONLY_OCI_PROJECTION_PASS

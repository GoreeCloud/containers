#!/bin/bash
# Live lifecycle qualification. Runs inside a rootless, network-less,
# disposable outer container. Never touches a host engine.
set -uo pipefail
O=/w/work/out; export PATH=$O:$PATH
S=/run/gcc/containerd.sock; NS=gcc-qual; IMG=goreecloud.invalid/fixture:v1
pass=0; fail=0
ok(){ if eval "$2"; then echo "PASS $1"; pass=$((pass+1)); else echo "FAIL $1"; fail=$((fail+1)); fi; }
C="ctr -a $S -n $NS"
state(){ $C tasks ls 2>/dev/null | awk -v i="$1" '$1==i{print $3}'; }
tpid(){ $C tasks ls 2>/dev/null | awk -v i="$1" '$1==i{print $2}'; }
waitfor(){ for _ in $(seq 100); do eval "$1" && return 0; sleep 0.1; done; return 1; }
# cgroup v2: move ourselves to a leaf so controllers can be delegated
mkdir -p /sys/fs/cgroup/init && for p in $(cat /sys/fs/cgroup/cgroup.procs); do echo $p > /sys/fs/cgroup/init/cgroup.procs 2>/dev/null; done
for c in $(cat /sys/fs/cgroup/cgroup.controllers); do echo +$c > /sys/fs/cgroup/cgroup.subtree_control; done
# The daemon must run with umask 022: it creates root filesystem directories,
# and 077 makes "/" unreadable to a non-root image user. Privacy is explicit.
umask 022; mkdir -p /run/gcc /var/lib/gcc; mount -t tmpfs -o mode=700 tmpfs /var/lib/gcc; chmod 700 /run/gcc
cat > /run/gcc/config.toml <<T
version = 3
root = "/var/lib/gcc/root"
state = "/run/gcc/state"
[grpc]
address = "$S"
uid = 0
gid = 0
T
start(){ containerd -c /run/gcc/config.toml >>/run/gcc/daemon.log 2>&1 & D=$!; waitfor '$C version >/dev/null 2>&1'; }
start; ok "daemon answers on private socket" '$C version >/dev/null'
echo "INFO $(containerd --version)"; runc --version | sed 's/^/INFO /'
$C plugins ls | awk '$NF!="ok" && NR>1{print "INFO plugin "$1" "$2" "$NF}'
ok "socket sits in a private directory" '[ "$(stat -c %a:%u /run/gcc)" = 700:0 ] && [ $(( 0$(stat -c %a $S) & 2 )) = 0 ]'

mkimage -binary $O/fixture -name $IMG -out /tmp/good.tar > /tmp/good.digest
mkimage -binary $O/fixture -name goreecloud.invalid/bad:v1 -corrupt -out /tmp/bad.tar >/dev/null
mkimage -binary $O/fixture -name $IMG -out /tmp/good2.tar >/dev/null
ok "fixture image is deterministic" 'cmp -s /tmp/good.tar /tmp/good2.tar'
ok "damaged image is refused" '! $C images import /tmp/bad.tar >/tmp/bad.log 2>&1'
echo "INFO refusal: $(tail -1 /tmp/bad.log)"
ok "damaged image left no record" '! $C images ls -q | grep -q bad'
ok "good image imports" '$C images import /tmp/good.tar >/tmp/import.log 2>&1 || { cat /tmp/import.log; false; }'
ok "stored digest equals independent digest" '[ "$($C images ls | awk -v i=$IMG "\$1==i{print \$3}")" = "$(cat /tmp/good.digest)" ]'

run(){ $C run -d --seccomp --memory-limit 67108864 --log-uri file:///run/gcc/$1.log $IMG $1 >/run/gcc/$1.err 2>&1 || { cat /run/gcc/$1.err; tail -5 /run/gcc/daemon.log; return 1; }; }
t0=$(date +%s%N); run one; ok "container starts" 'waitfor "[ \"\$(state one)\" = RUNNING ]"'; t1=$(date +%s%N)
echo "INFO cold-start-ms $(( (t1-t0)/1000000 ))"
waitfor '[ -s /run/gcc/one.log ]'; echo "INFO observed $(cat /run/gcc/one.log)"
r(){ jq -r ".$1" /run/gcc/one.log; }
ok "positive control: root and /proc readable" '[ "$(r control)" = ok ]'
ok "runs as pid 1 in own pid namespace" '[ "$(r pid)" = 1 ]'
ok "image user honoured (not root)" 'r Uid | grep -q "^65532"'
ok "no effective capabilities for non-root user" '[ "$(r CapEff)" = 0000000000000000 ]'
ok "no_new_privs set" '[ "$(r NoNewPrivs)" = 1 ]'
ok "seccomp filter active" '[ "$(r Seccomp)" = 2 ]'
for k in write_sysrq write_proc_sys mount_tmpfs unshare_user read_kcore; do ok "$k denied" "[ \"\$(r $k)\" = denied ]"; done
ok "root holds only image paths plus the standard /run mount" '[ "$(r root)" = "dev,etc,fixture,proc,run,sys,tmp" ]'
$C run -d --seccomp --user 0 --log-uri file:///run/gcc/rooted.log $IMG rooted; waitfor '[ -s /run/gcc/rooted.log ]'; echo "INFO observed-root $(cat /run/gcc/rooted.log)"
q(){ jq -r ".$1" /run/gcc/rooted.log; }
ok "in-container root: positive control" '[ "$(q control)" = ok ] && q Uid | grep -q "^0"'
ok "in-container root: no CAP_SYS_ADMIN, seccomp and no_new_privs on" '[ $(( 0x$(q CapEff) >> 21 & 1 )) = 0 ] && [ "$(q Seccomp)" = 2 ] && [ "$(q NoNewPrivs)" = 1 ]'
for k in write_sysrq write_proc_sys mount_tmpfs unshare_user read_kcore; do ok "in-container root: $k denied" "[ \"\$(q $k)\" = denied ]"; done
$C tasks kill -s SIGKILL rooted; waitfor '[ "$(state rooted)" = STOPPED ]'; $C tasks delete rooted >/dev/null 2>&1; $C containers delete rooted
P=$(tpid one); CG=$(sed 's/^0:://' /proc/$P/cgroup)
ok "memory limit applied by kernel" '[ "$(cat /sys/fs/cgroup$CG/memory.max)" = 67108864 ]'

gcc-observe -socket $S -namespace $NS > /tmp/obs1.json; echo "INFO inventory $(jq -c . /tmp/obs1.json)"
ok "first-party inventory reads live daemon" 'jq -e ".containers==[{\"id\":\"one\",\"image\":\"$IMG\",\"state\":\"unknown\"}] and .images[0].digest==\"$(cat /tmp/good.digest)\"" /tmp/obs1.json >/dev/null'
ok "inventory of another namespace is empty" 'gcc-observe -socket $S -namespace other | jq -e "(.containers|length)==0 and (.images|length)==0" >/dev/null'
chmod 666 $S; ok "inventory refuses a world-writable socket" '! gcc-observe -socket $S -namespace $NS >/dev/null 2>&1'; chmod 660 $S

kill -9 $D; wait $D 2>/dev/null
ok "container survives daemon SIGKILL" 'kill -0 $P'
ok "inventory fails cleanly while daemon is down" '! gcc-observe -socket $S -namespace $NS >/tmp/down.out 2>/dev/null && [ ! -s /tmp/down.out ]'
start; ok "restarted daemon recovers the same process" '[ "$(state one)" = RUNNING ] && [ "$(tpid one)" = "$P" ]'

$C tasks kill -s SIGTERM one; ok "SIGTERM stops it" 'waitfor "[ \"\$(state one)\" = STOPPED ]"'
$C tasks delete one >/tmp/del 2>&1; ok "exit status 0 recorded" '[ $? = 0 ] && ! grep -q "exit" /tmp/del'
$C containers delete one
$C run --rm --seccomp $IMG seven /fixture exit7 >/dev/null 2>&1; rc=$?; ok "non-zero exit status propagates" '[ $rc = 7 ]'

run two; waitfor '[ "$(state two)" = RUNNING ]'; P2=$(tpid two)
pkill -9 -f 'containerd-shim-runc-v2.*-id two'; ok "killing the shim does not orphan the workload" 'waitfor "! kill -0 $P2 2>/dev/null"'
ok "daemon reports it no longer running" 'waitfor "[ \"\$(state two)\" != RUNNING ]"'
$C tasks delete -f two >/dev/null 2>&1; $C containers delete two

i=0; L=""; while [ $i -lt 10 ]; do a=$(date +%s%N); run w$i; waitfor "[ -s /run/gcc/w$i.log ]"; b=$(date +%s%N); L="$L $(( (b-a)/1000000 ))"; i=$((i+1)); done
echo "INFO warm-start-ms$L (includes 100ms polling)"
for i in $(seq 0 9); do $C tasks kill -s SIGKILL w$i; done; sleep 1; for i in $(seq 0 9); do $C tasks delete w$i >/dev/null 2>&1; $C containers delete w$i; done
sleep 1
ok "no containers, snapshots or shims left" '[ -z "$($C containers ls -q)" ] && ! $C snapshots ls | awk "NR>1&&\$3==\"Active\"" | grep -q . && ! pgrep -f containerd-shim-runc-v2 >/dev/null'
ok "no runtime state left" '[ -z "$(ls -A /run/containerd/runc/$NS 2>/dev/null)" ]'
echo "INFO idle-daemon-rss-kb $(awk '/VmRSS/{print $2}' /proc/$D/status)"
kill $D; wait $D; ok "daemon stops cleanly" '[ $? = 0 ]'
cp /run/gcc/daemon.log /w/evidence/daemon.log
echo "RESULT pass=$pass fail=$fail"; [ $fail = 0 ]

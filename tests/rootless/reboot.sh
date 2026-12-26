#!/bin/bash
# shellcheck disable=SC2016 # checks are quoted on purpose and run by ok
#
# What a restart of the computer does to containers. Ends everything that this
# user runs, and clears what a restart clears, so it is only for a machine that
# is thrown away afterwards. Needs sudo.
#
#   DISPOSABLE=yes tests/rootless/reboot.sh DIR
set -uo pipefail
if [ $# != 1 ] || [ ! -x "$1/gccontainers" ] || [ "${DISPOSABLE:-}" != yes ]; then sed -n '4,8p' "$0"; exit 2; fi
u=$(id -u); [ "$u" != 0 ] || { echo "run this as an ordinary user"; exit 2; }
grep -q "/user@$u.service/" /proc/self/cgroup && { echo "this session would end itself; run it from a service"; exit 2; }
export XDG_RUNTIME_DIR=/run/user/$u
top=$(mktemp -d "$HOME/reboot.XXXXXX"); mkdir -p "$top/bin" "$top/libexec/gccontainers"; chmod -R go-w "$top"
install -m 0755 "$1/gccontainers" "$1/mkimage" "$1/fixture" "$top/bin/"
install -m 0755 "$1/containerd" "$1/containerd-shim-runc-v2" "$1/runc" "$1/gccontainers-log" "$1/gccontainers-net" "$top/libexec/gccontainers/"
g=$top/bin/gccontainers; pass=0; fail=0
ok() { if (eval "$2"); then echo "PASS $1"; pass=$((pass + 1)); else echo "FAIL $1"; fail=$((fail + 1)); fi; }
waitfor() { for _ in $(seq 200); do eval "$1" && return 0; sleep 0.1; done; return 1; }
get() { "$g" inspect "$1" --json 2>/dev/null | jq -r ".$2"; }
who() { (exec 3<>/dev/tcp/127.0.0.1/21080 && echo who >&3 && timeout 3 head -1 <&3) 2>/dev/null; }
run() { jq -n --arg n "$1" --argjson x "$2" '{apiVersion:"goreecloud.container/v1alpha1",name:$n,image:"localhost/fixture:v1"}+$x' | "$g" run -; }

"$g" engine start && "$g" engine autostart on
"$top/bin/mkimage" -binary "$top/bin/fixture" -name localhost/fixture:v1 -out "$top/i.tar" >/dev/null; "$g" image import "$top/i.tar"
run web '{"args":["serve"],"restart":"always","network":"shop","ports":[{"host":21080,"container":8080}]}'
run data '{"args":["keep","/data"],"restart":"on-failure","volumes":[{"name":"data","path":"/data"}]}'
run plain '{"args":["serve"]}'; run off '{"args":["serve"],"restart":"always"}'; "$g" stop off
ok "everything runs before the restart" 'waitfor "[ \"\$(who)\" = web ]" && [ "$(get data state)" = running ]'

sudo systemctl stop "user@$u.service" "user-runtime-dir@$u.service"
ok "nothing of it runs any more, and its temporary files are gone" '[ ! -e "$XDG_RUNTIME_DIR" ] && ! pgrep -u "$u" -f "containerd|gccontainers" >/dev/null'
ok "every program was asked to end first" 'for c in web data plain; do [ "$(tail -1 "$HOME/.local/share/gccontainers/logs/$c.log")" = bye ] || { echo "$c was not"; exit 1; }; done'
t0=$(date +%s%N); sudo systemctl start "user@$u.service"
ok "after it, the right containers run without anyone doing anything" 'waitfor "[ \"\$(who)\" = web ]" && waitfor "[ \"\$(get data state)\" = running ]"'
echo "INFO back-after-ms $((($(date +%s%N) - t0) / 1000000))"
ok "their files are still there" 'waitfor "\"$g\" logs data | tail -1 | jq -e \".add == \\\"xx\\\"\" >/dev/null"'
ok "the others do not run" '[ "$(get plain state)" = stopped ] && [ "$(get off state)" = stopped ]'
"$g" list
[ $fail = 0 ] || { systemctl --user --no-pager status gccontainers-autostart.service gccontainers-engine.service; journalctl --user --no-pager -n 40; }

"$g" engine autostart off; "$g" engine stop --force
unshare --map-auto --map-root-user --user rm -rf "$top" "$HOME/.local/share/gccontainers"
echo "RESULT pass=$pass fail=$fail"; [ $fail = 0 ]

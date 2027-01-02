#!/bin/bash
# shellcheck disable=SC2016,SC2034 # checks are quoted on purpose and run by ok
#
# Live test of gccontainers as an ordinary user, straight on this machine.
#
#   tests/rootless/run.sh DIR
#
# DIR holds the programs built by tests/qualification/qualify.sh. Everything
# the test creates lives in a temporary folder. It refuses to start if a
# gccontainers engine is already running for this user.
#
# One check opens a UDP port on every address for a few seconds. On a computer
# that the internet can reach, name an address that it cannot, for example one
# of a VPN: PRIVATE_ADDRESS=... The port is then opened only there.
set -uo pipefail
if [ $# != 1 ] || [ ! -x "$1/gccontainers" ]; then sed -n '4,8p' "$0"; exit 2; fi
[ "$(id -u)" != 0 ] || { echo "run this as an ordinary user"; exit 2; }
systemctl --user is-active --quiet gccontainers-engine.service && { echo "an engine is already running; nothing was changed"; exit 2; }
auto=${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user/gccontainers-autostart.service
[ ! -e "$auto" ] || { echo "the engine already starts by itself here; nothing was changed"; exit 2; }

# Debian lets a user's group write to new folders by default; Ubuntu may not.
# Only the engine's folder is set here, so the rest runs with this machine's setting.
top=$(mktemp -d); install -d -m 0755 "$top/bin" "$top/libexec" "$top/libexec/gccontainers"
install -m 0755 "$1/gccontainers" "$1/mkimage" "$1/fixture" "$1/ctr" "$top/bin/"
install -m 0755 "$1/containerd" "$1/containerd-shim-runc-v2" "$1/runc" "$1/gccontainers-log" "$1/gccontainers-net" "$top/libexec/gccontainers/"
export XDG_DATA_HOME=$top/data XDG_RUNTIME_DIR=${XDG_RUNTIME_DIR:-/run/user/$(id -u)}
g=$top/bin/gccontainers; sock=$XDG_RUNTIME_DIR/gccontainers/engine.sock
unit=/sys/fs/cgroup/user.slice/user-$(id -u).slice/user@$(id -u).service/app.slice/gccontainers-engine.service
pass=0; fail=0; img=localhost/fixture:v1

cleanup() {
	"$g" engine autostart off >/dev/null 2>&1
	"$g" engine stop --force >/dev/null 2>&1
	systemctl --user is-active --quiet gccontainers-engine.service || rm -rf "$XDG_RUNTIME_DIR/gccontainers"
	# Files made by containers belong to mapped IDs; remove them as mapped root.
	unshare --map-auto --map-root-user --user rm -rf "$top" 2>/dev/null || rm -rf "$top"
}
trap cleanup EXIT
# Each check runs in its own shell, so it can give up early.
ok() { if (eval "$2"); then echo "PASS $1"; pass=$((pass + 1)); else echo "FAIL $1"; fail=$((fail + 1)); fi; }
code() { "$@" >"$top/out" 2>"$top/err"; echo $?; }
waitfor() { for _ in $(seq 100); do eval "$1" && return 0; sleep 0.1; done; return 1; }
get() { "$g" inspect "$1" --json | jq -r ".$2"; }
file() { # name extra-json : prints the path of a description
	local extra=${2:-}
	jq -n --arg n "$1" --arg i "$img" --argjson x "${extra:-null}" '{apiVersion:"goreecloud.container/v1alpha1",name:$n,image:$i}+$x' >"$top/$1.json"
	echo "$top/$1.json"
}
others() { { docker ps -a --no-trunc --format 'container {{.ID}} {{.Names}}'; docker images -a --no-trunc --format 'image {{.ID}} {{.Repository}}:{{.Tag}}'; } 2>/dev/null | sort; }

others_before=$(others)
"$g" engine check
ok "this computer is ready" '[ "$(code "$g" engine check)" = 0 ]'
ok "a session without helper rights is explained" '[ "$(code setpriv --no-new-privs "$g" engine check)" = 3 ] && grep -q NoNewPrivs "$top/out"'
ok "an engine folder others can change is refused, with the fix" 'd=$top/libexec/gccontainers; chmod 0775 "$d"; [ "$(code "$g" engine check)" = 3 ] && grep -q "chmod go-w .$d" "$top/out"; r=$?; chmod 0755 "$d"; exit $r'
ok "nothing works before the engine starts, and says why" '[ "$(code "$g" list)" = 1 ] && grep -q "engine start" "$top/err"'

t0=$(date +%s%N); ok "engine starts" '"$g" engine start || { journalctl --user -u gccontainers-engine -n 40 --no-pager; cat "$XDG_DATA_HOME/gccontainers/engine.log"; false; }'
echo "INFO engine-start-ms $((($(date +%s%N) - t0) / 1000000))"
[ $fail = 0 ] || { echo "RESULT pass=$pass fail=$fail"; exit 1; }
ok "starting again changes nothing" '[ "$("$g" engine start --json | jq .changed)" = false ]'
ok "only this user can reach the socket" '[ "$(stat -c %a:%u "$(dirname "$sock")")" = "700:$(id -u)" ]'
D=$(cat "$XDG_RUNTIME_DIR/gccontainers/containerd.pid")
ok "the engine is not root on this computer" '[ "$(stat -c %u /proc/$D)" = "$(id -u)" ]'
ok "the engine sees no other engine's socket" '[ -d /proc/$D/root/run/containerd ] && [ ! -e /proc/$D/root/run/docker.sock ] && [ ! -e /proc/$D/root/run/containerd/containerd.sock ]'
"$g" engine status

"$top/bin/mkimage" -binary "$top/bin/fixture" -name $img -out "$top/good.tar" >"$top/digest"
"$top/bin/mkimage" -binary "$top/bin/fixture" -name $img -corrupt -out "$top/bad.tar" >/dev/null
"$top/bin/mkimage" -binary "$top/bin/mkimage" -name $img -corrupt -out "$top/other.tar" >/dev/null
ok "a damaged image is refused" '[ "$(code "$g" image import "$top/bad.tar")" = 1 ] && grep -q "damaged or incomplete" "$top/err" && [ "$("$g" image list)" = "no images" ]'
ok "a missing image is a named problem" '[ "$(code "$g" plan "$(file one)")" = 3 ] && grep -q "not here yet; run: gccontainers image import" "$top/out"'
ok "a good image imports" '[ "$("$g" image import "$top/good.tar" --json | jq -r ".[0].digest")" = "$(cat "$top/digest")" ]'
ok "a damaged newer image does not replace a good one" '[ "$(code "$g" image import "$top/other.tar")" = 1 ] && [ "$("$g" image list --json | jq -r ".[0].digest")" = "$(cat "$top/digest")" ]'

none=sha256:$(printf %064d 0)
"$top/bin/mkimage" -binary "$top/bin/fixture" -name "localhost/fixture@$none" -out "$top/liar.tar" >/dev/null
ok "an archive cannot claim a digest that it does not have" '[ "$(code "$g" image import "$top/liar.tar")" = 1 ] && grep -q "its content has another" "$top/err" && [ "$("$g" image list --json | jq length)" = 1 ]'

sleep 2 # long enough for the engine to clean up content that nothing uses
small='{"memory":"64MiB","pids":40,"cpus":0.5}'
"$g" plan "$(file one "$small")"
ok "a plan changes nothing" '[ "$("$g" list)" = "no containers" ]'
ok "a plan and a run name every unsupported setting" 'f=$(file bad "{\"healthcheck\":[80],\"secrets\":[],\"memory\":\"lots\"}"); for c in plan run; do [ "$(code "$g" $c "$f")" = 3 ] && [ "$(grep -c problem "$top/out")" = 3 ] || exit 1; done; [ "$("$g" list)" = "no containers" ]'

t0=$(date +%s%N); ok "a container runs" '"$g" run "$top/one.json"'; echo "INFO run-ms $((($(date +%s%N) - t0) / 1000000)) (includes a 300 ms check that it stays up)"
P=$(get one pid)
ok "it is running" '[ "$(get one state)" = running ] && [ -d /proc/$P ]'
ok "running it again changes nothing" '[ "$("$g" run "$top/one.json" --json | jq -c "[.changed,.pid]")" = "[false,$P]" ]'
ok "different settings are refused" '[ "$(code "$g" run "$(file one "{\"memory\":\"80MiB\"}")")" = 3 ] && [ "$(get one pid)" = "$P" ]'
file one "$small" >/dev/null
waitfor '"$g" logs one 2>/dev/null | grep -q control'; R=$("$g" logs one | tail -1); echo "INFO observed $R"
r() { jq -r ".$1" <<<"$R"; }
ok "positive control: the test program can read its own root" '[ "$(r control)" = ok ]'
ok "pid 1, seccomp, no_new_privs, no capabilities as a normal user" '[ "$(r pid):$(r Seccomp):$(r NoNewPrivs):$(r CapEff)" = "1:2:1:0000000000000000" ]'
for k in write_sysrq write_proc_sys mount_tmpfs unshare_user read_kcore write_hosts write_root; do ok "$k denied" "[ \"\$(r $k)\" = denied ]"; done
ok "/tmp is writable" '[ "$(r write_tmp)" = ALLOWED ]'
ok "no network but loopback" '[ "$(r links)" = lo ]'
ok "its own cgroup view" '[ "$(r cgroup)" = "0::/" ]'
ok "its user is a mapped ID, not a real account" '[ "$(stat -c %u /proc/$P)" -ge 65536 ]'
ok "limits are set in the kernel" '[ "$(cat "$unit/containers/one/memory.max"):$(cat "$unit/containers/one/pids.max"):$(cat "$unit/containers/one/cpu.max")" = "67108864:40:50000 100000" ]'

"$g" run "$(file rooted '{"user":"0"}')"; waitfor '"$g" logs rooted 2>/dev/null | grep -q control'; R=$("$g" logs rooted | tail -1); echo "INFO observed-root $R"
ok "root inside is this user outside" '[ "$(stat -c %u /proc/$(get rooted pid))" = "$(id -u)" ] && [ "$(r Uid | cut -f1)" = 0 ] && [ "$(r control)" = ok ]'
ok "root inside has the reduced capabilities only" '[ "$(r CapBnd)" = 00000000800405fb ]'
for k in write_sysrq write_proc_sys mount_tmpfs unshare_user read_kcore write_hosts write_root; do ok "root inside: $k denied" "[ \"\$(r $k)\" = denied ]"; done

ok "an exit code is reported" '"$g" run "$(file seven "{\"args\":[\"exit7\"]}")" && waitfor "[ \"\$(get seven exitCode)\" = 7 ]"'
ok "too much memory ends only that container" '"$g" run "$(file eat "{\"args\":[\"eat\"],\"memory\":\"32MiB\"}")"; waitfor "[ \"\$(get eat state)\" = stopped ]" && [ "$(get eat exitCode)" = 137 ] && [ "$(get one pid)" = "$P" ]'

# Volumes. "keep" adds one x to a file each time it starts.
v='"args":["keep","/data"],"volumes":[{"name":"data","path":"/data"}]'
said() { waitfor "\"$g\" logs $1 2>/dev/null | tail -1 | grep -q control" && "$g" logs "$1" | tail -1 | jq -r .add; }
ok "a plan says that a volume is new, and does not make it" '"$g" plan "$(file keep "{$v}")" | grep -q "volume data does not exist yet" && [ "$("$g" volume list)" = "no volumes" ]'
"$g" run "$top/keep.json"
ok "a normal user can write to a new volume" '[ "$(said keep)" = x ]'
ok "its files belong to a mapped ID, not a real account" '[ "$(stat -c %u "$XDG_DATA_HOME/gccontainers/volumes/data/data")" = "$(stat -c %u "/proc/$(get keep pid)")" ]'
ok "a volume in use cannot be backed up or removed" '[ "$(code "$g" volume backup data "$top/no.tar")" = 1 ] && grep -q "used by keep" "$top/err" && [ ! -e "$top/no.tar" ] && [ "$(code "$g" volume remove data)" = 1 ]'
"$g" stop keep >/dev/null; "$g" run "$top/keep.json"
ok "a volume keeps its files over a restart" 'waitfor "[ \"\$(said keep)\" = xx ]"'
"$g" stop keep >/dev/null
ok "a stopped container still protects its volume" '[ "$(code "$g" volume remove data)" = 1 ] && [ "$("$g" volume list --json | jq -c ".[0].usedBy")" = "[\"keep\"]" ]'
"$g" remove keep >/dev/null
ok "a volume outlives its container" '[ "$("$g" volume list --json | jq -c ".[0].usedBy")" = "[]" ] && "$g" run "$top/keep.json" && [ "$(said keep)" = xxx ]'
"$g" stop keep >/dev/null
ok "a volume is backed up and checked" '"$g" volume backup data "$top/data.tar" && [ "$(stat -c %a "$top/data.tar")" = 600 ] && tar -tf "$top/data.tar" | grep -q data/private/file && [ -z "$(ls -A "$top" | grep unfinished)" ]'
ok "a backup never replaces a file" '[ "$(code "$g" volume backup data "$top/data.tar")" = 1 ] && grep -q "already exists" "$top/err"'
ok "a restore never replaces a volume" '[ "$(code "$g" volume restore data "$top/data.tar")" = 1 ] && grep -q "already is a volume" "$top/err"'
cp "$top/data.tar" "$top/hurt.tar"; printf Z | dd of="$top/hurt.tar" bs=1 seek="$(grep -abo "only mine" "$top/data.tar" | cut -d: -f1)" conv=notrunc 2>/dev/null
head -c 4000 "$top/data.tar" >"$top/short.tar"
ok "damaged and unfinished backups are refused" 'for f in hurt short; do [ "$(code "$g" volume restore other "$top/$f.tar")" = 1 ] && grep -q "nothing was restored" "$top/err" || exit 1; done; [ "$("$g" volume list --json | jq length)" = 1 ]'
ok "a restored volume works in a new container" '"$g" volume restore again "$top/data.tar" && "$g" run "$(file second "{\"args\":[\"keep\",\"/data\"],\"volumes\":[{\"name\":\"again\",\"path\":\"/data\"}]}")" && [ "$(said second)" = xxxx ]'
"$g" stop second >/dev/null
ok "the restored files are the same" '"$g" volume backup again "$top/again.tar" && "$g" volume backup data - >"$top/pipe.tar" && [ "$(tar -xOf "$top/pipe.tar" data/private/file)" = "only mine" ] && diff <(tar --full-time -tvf "$top/data.tar" | grep "private\|closed\|link") <(tar --full-time -tvf "$top/again.tar" | grep "private\|closed\|link")'
# Encrypted backups.
ok "a key for encrypted backups is made once and is private" '"$g" volume key "$top/key" && [ "$(stat -c %a "$top/key")" = 600 ] && ! grep -q SECRET "$top/key.pub" && [ "$(code "$g" volume key "$top/key")" = 1 ] && grep -q "already exists" "$top/err" && "$g" volume key "$top/other" >/dev/null'
ok "an encrypted backup is made with only the public key" 'mv "$top/key" "$top/away" && "$g" volume backup data "$top/data.age" --to "$top/key.pub" --json | jq -e .encrypted && mv "$top/away" "$top/key" && [ "$(stat -c %a "$top/data.age")" = 600 ] && [ -z "$(ls -A "$top" | grep unfinished)" ]'
ok "nothing in it can be read" 'head -1 "$top/data.age" | grep -qx "age-encryption.org/v1" && ! grep -aqE "only mine|private/file|goreecloud" "$top/data.age"'
head -c -1 "$top/data.age" >"$top/cut.age"; { cat "$top/data.age"; echo; } >"$top/more.age"
{ head -c -200 "$top/data.age"; head -c 1 /dev/zero; tail -c 199 "$top/data.age"; } >"$top/changed.age"
files() { tar --full-time -tvf "$top/$1.tar" | grep -v goreecloud-volume; } # all but the two records about the backup
before=$(ls -A "$XDG_DATA_HOME/gccontainers/volumes")
refuse() { local says=$1; shift; [ "$(code "$g" volume restore other "$@")" = 1 ] && grep -q "$says" "$top/err" && ! grep -q SECRET "$top/err" && [ "$(ls -A "$XDG_DATA_HOME/gccontainers/volumes")" = "$before" ]; }
ok "another key, no key or the public key opens nothing" 'refuse "does not open" "$top/data.age" --key "$top/other" && refuse "is encrypted" "$top/data.age" && refuse "cannot open" "$top/data.age" --key "$top/key.pub"'
ok "a damaged encrypted backup changes nothing" 'for f in cut more changed; do refuse "nothing was restored: the backup is damaged" "$top/$f.age" --key "$top/key" || exit 1; done'
ok "an ordinary backup in its place is noticed" 'refuse "is not encrypted" "$top/data.tar" --key "$top/key"'
ok "a refused backup does not wait for more input" 'mkfifo "$top/slow" && { { cat "$top/data.age"; sleep 20; } >"$top/slow" & } && at=$SECONDS && refuse "does not open" - --key "$top/other" <"$top/slow" && [ $((SECONDS - at)) -lt 10 ]'
ok "an ordinary stream with a key is refused without waiting" 'mkfifo "$top/slow-plain" && { { cat "$top/data.tar"; sleep 20; } >"$top/slow-plain" & } && at=$SECONDS && refuse "is not encrypted" - --key "$top/key" <"$top/slow-plain" && [ $((SECONDS - at)) -lt 10 ]'
ok "an encrypted backup restores the same files" '"$g" volume restore sealed "$top/data.age" --key "$top/key" && "$g" volume backup sealed "$top/sealed.tar" && [ -n "$(files data)" ] && [ "$(files data)" = "$(files sealed)" ] && [ "$(tar -xOf "$top/sealed.tar" data/private/file)" = "only mine" ]'
ok "it also works through a pipe" '"$g" volume backup data - --to "$top/key.pub" | "$g" volume restore piped - --key "$top/key" && [ "$("$g" volume list --json | jq length)" = 4 ]'
# More than a pipe holds, so neither side can finish before the other. Whichever
# command comes first, both have to get through.
unshare --map-auto --map-root-user --user sh -c 'head -c 3000000 /dev/urandom >"$1"' - "$XDG_DATA_HOME/gccontainers/volumes/sealed/data/big"
ok "a large volume is copied through a pipe, whichever side starts first" '"$g" volume backup sealed - | { sleep 1; "$g" volume restore late -; } && { sleep 1; "$g" volume backup sealed - --to "$top/key.pub"; } | "$g" volume restore early - --key "$top/key" && for v in sealed late early; do "$g" volume backup $v "$top/big-$v.tar" >/dev/null && tar -xOf "$top/big-$v.tar" data/big | sha256sum; done | uniq -c | grep -q "^ *3 "'
ok "a container can start while a restore waits for more" 'mkfifo "$top/wait" && { exec 7<>"$top/wait"; "$g" volume restore waiting - <"$top/wait" >/dev/null 2>&1 & at=$SECONDS; sleep 1; "$g" run "$(file quick "{\"args\":[\"finish\"]}")" && [ $((SECONDS - at)) -lt 15 ] && kill $! && "$g" remove quick; }'
ok "an interrupted restore leaves nothing behind" 'waitfor "! pgrep -u \"$(id -u)\" -f \"volume restore waiting\"" && for v in sealed piped late early; do "$g" volume remove $v || exit 1; done && [ "$(ls -A "$XDG_DATA_HOME/gccontainers/volumes")" = "$before" ]'

ok "a read-only volume cannot be changed" '"$g" run "$(file reader "{\"args\":[\"keep\",\"/data\"],\"volumes\":[{\"name\":\"data\",\"path\":\"/data\",\"readOnly\":true}]}")" && [ "$(said reader)" = denied ]'
"$g" stop reader >/dev/null; for c in keep second reader; do "$g" remove $c >/dev/null; done
ok "removing a volume deletes files of every user, and again is harmless" '[ "$("$g" volume remove data --json | jq .changed)" = true ] && [ "$("$g" volume remove data --json | jq .changed)" = false ] && "$g" volume remove again && [ -z "$(ls -A "$XDG_DATA_HOME/gccontainers/volumes")" ]'
ok "a volume that disappeared is not quietly replaced" '"$g" run "$top/keep.json" >/dev/null && "$g" stop keep >/dev/null && mv "$XDG_DATA_HOME/gccontainers/volumes/data" "$top/moved" && [ "$(code "$g" run "$top/keep.json")" = 3 ] && grep -q "has disappeared" "$top/out" && "$g" remove keep && mv "$top/moved" "$XDG_DATA_HOME/gccontainers/volumes/data" && "$g" volume remove data'

# Output and errors are two channels, so the last two lines may come in either
# order. Read in full first: a reader that stops early would count as an error.
ok "a container's log stays within its limit and keeps the end" '"$g" run "$(file chatter "{\"args\":[\"chatter\"]}")" && waitfor "\"$g\" logs chatter | tail -2 | grep -q control"; "$g" logs chatter >"$top/said"
	kept=$(du -cb "$XDG_DATA_HOME"/gccontainers/logs/chatter.log* | tail -1 | cut -f1); shown=$(wc -c <"$top/said"); words=$(grep -c "said everything" "$top/said"); last=$(tail -2 "$top/said" | grep -c control)
	echo "kept $kept bytes, showed $shown, last words $words, report $last"; [ "$kept" -le 16777216 ] && [ "$shown" -gt 8388608 ] && [ "$words:$last" = 1:1 ]'
L=$(pgrep -u "$(id -u)" -f "gccontainers-log file .*/chatter.log"); echo "INFO log-writer-memory-kb $(awk '/VmRSS/{print $2}' "/proc/$L/status")"
"$g" stop chatter >/dev/null; "$g" remove chatter >/dev/null

# Networks and ports. "serve" answers on its port 8080 and can try to reach others.
free() { for p in $(shuf -i 20000-32000 -n 50); do (exec 3<>"/dev/tcp/127.0.0.1/$p") 2>/dev/null || { echo "$p"; return; }; done; }
ask() { (exec 3<>"/dev/tcp/${3:-127.0.0.1}/$1" && echo "$2" >&3 && timeout 8 head -1 <&3) 2>/dev/null; }
on() { file "$1" "{\"args\":[\"serve\"],\"network\":\"$2\",\"ports\":[{\"host\":$3,\"container\":8080}]}"; }
A=$(free); B=$(free); C=$(free); lan=$(hostname -I | tr " " "\n" | grep -m1 -E "^[0-9.]+$")
"$g" plan "$(on web shop "$A")"
ok "a published port answers" '"$g" run "$top/web.json" && [ "$(ask $A who)" = web ]'
ok "a port is only open on this computer unless asked otherwise" '[ -n "$lan" ] && [ -z "$(ask $A who "$lan")" ]'
ok "a port that is taken is named before anything starts" '[ "$(code "$g" run "$(on other shop "$A")")" = 3 ] && grep -q "127.0.0.1:$A is already in use" "$top/out" && [ "$(code "$g" inspect other)" = 1 ]'
ok "4 MiB arrive unchanged both ways" 'head -c 4194304 /dev/urandom >"$top/big"; { echo echo; cat "$top/big"; } | python3 -c "import socket,sys; s=socket.create_connection((\"127.0.0.1\",$A)); s.sendall(sys.stdin.buffer.read()); s.shutdown(1); [sys.stdout.buffer.write(b) for b in iter(lambda: s.recv(65536), b\"\")]" | cmp - "$top/big"'
"$g" run "$(on db shop "$B")"; "$g" run "$(on stranger apart "$C")"
W=$(get web address); W=${W%/*}; S=$(get stranger address); S=${S%/*}
ok "containers on one network reach each other" '[ "$(ask $B "dial $W:8080")" = reached ]'
# Only names of places are printed, never addresses of this computer.
closed() { local r; r=$(ask "$1" "dial $3"); echo "$2: ${r##*: }"; [ "${r%%:*}" = refused ]; }
ok "they find each other by name" '[ "$(ask $B "dial web:8080")" = reached ] && [ "$(ask $A "dial db:8080")" = reached ] && [ "$(ask $B "find WEB")" = "$W" ]'
ok "a container knows itself and localhost" '[ "$(ask $A "find web")" = "$W" ] && ask $A "find localhost" | grep -q "127.0.0.1"'
ok "names of other networks and of the internet are unknown, at once" 't=$(date +%s%N); [ "$(ask $C "find web")" = unknown ] && [ "$(ask $A "find stranger")" = unknown ] && [ "$(ask $A "find example.com")" = unknown ] && [ $((($(date +%s%N) - t) / 1000000)) -lt 1500 ]'
ok "another network cannot be reached" 'closed $C "web from another network" "$W:8080" && closed $A "stranger from another network" "$S:8080"'
ok "this computer cannot be reached" 'closed $A "its own localhost" "127.0.0.1:$A" && closed $A "this computer, port 22" "$lan:22" && closed $A "this computer, published port" "$lan:$A" && closed $A "the engine, published port" "${W%.*}.1:$A" && closed $A "the engine, port 22" "${W%.*}.1:22" && closed $A "the engine on another network" "${S%.*}.1:$A"'
ok "the internet cannot be reached" 'closed $A "the internet" 1.1.1.1:443 && closed $A "the internet over IPv6" "[2606:4700:4700::1111]:443" && closed $A "a cloud provider data service" 169.254.169.254:80 || exit 1; (exec 3<>/dev/tcp/1.1.1.1/443) 2>/dev/null && echo "this computer itself can" || echo "this computer cannot either, so this proves little"'
ok "a stopped container lets go of its port and name" '"$g" stop web && waitfor "[ -z \"\$(ask $A who)\" ]" && waitfor "[ \"\$(ask $B \"find web\")\" = unknown ]"'
ok "started again, it is reached at once on the same address and port" 'for i in 1 2 3 4; do "$g" stop web >/dev/null; "$g" run "$top/web.json" >/dev/null; [ "$(ask $A who)" = web ] && [ "$(ask $B "dial web:8080")" = reached ] && [ "$(get web address)" = "$W/24" ] || exit 1; done'
"$top/bin/ctr" -a "$sock" -n gccontainers tasks kill -s SIGKILL stranger; ok "a container that dies lets go of its port too" 'waitfor "[ -z \"\$(ask $C who)\" ]" && waitfor "[ \"\$(get stranger state)\" = stopped ]"'

# UDP ports. The caller only hears answers from the address that it asked.
udp() { python3 -c 'import socket,sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(float(sys.argv[4])); s.connect((sys.argv[1], int(sys.argv[2])))
body = sys.argv[3].encode() if sys.argv[3] != "-" else sys.stdin.buffer.read()
try: s.send(body); sys.stdout.buffer.write(s.recv(65536))
except OSError: sys.exit(1)' "${3:-127.0.0.1}" "$1" "$2" "${4:-3}"; }
ufree() { python3 -c 'import socket; s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("0.0.0.0", 0)); print(s.getsockname()[1])'; }
both() { file "$1" "{\"args\":[\"serve\"],\"network\":\"shop\",\"ports\":[{\"host\":$2,\"container\":8080,\"protocol\":\"udp\"},{\"host\":$2,\"container\":8080}$3]}"; }
U=$(ufree); V=$(ufree); wide=${PRIVATE_ADDRESS:-0.0.0.0}; there=${PRIVATE_ADDRESS:-$lan}
"$g" plan "$(both radio "$U" ",{\"address\":\"$wide\",\"host\":$V,\"container\":8080,\"protocol\":\"udp\"}")"
ok "a plan names UDP ports, and those that others can use" 'grep -q "127.0.0.1:$U/udp to port 8080" <("$g" plan "$top/radio.json") && grep -q "port $V/udp at $wide can be used from other computers" <("$g" plan "$top/radio.json")'
ok "a UDP port answers, and TCP on the same number too" '"$g" run "$top/radio.json" && [ "$(udp $U who)" = radio ] && [ "$(ask $U who)" = radio ] && [ "$(get radio "ports[0].protocol")" = udp ] && [ "$(get radio "ports[1].protocol")" = null ]'
ok "the largest packet arrives unchanged both ways" 'head -c 65507 /dev/urandom >"$top/packet" && udp $U - <"$top/packet" | cmp - "$top/packet"'
ok "a UDP port is only open on this computer unless asked otherwise" '[ -n "$lan" ] && ! udp $U who "$lan" 1 && [ "$(udp $V who "$there")" = radio ]'
if [ "$wide" = 0.0.0.0 ]; then
	ok "the answer comes from the address that was asked" '[ "$(udp $V who 127.0.0.2)" = radio ] && [ "$(udp $V who 127.0.0.1)" = radio ]'
else echo "SKIP the answer comes from the address that was asked: needs a port on every address"; fi
ok "the container sees the engine, not the caller" '[[ "$(udp $U from)" = "${W%.*}.1:"* ]]'
ok "a UDP port that is taken is named before anything starts" '[ "$(code "$g" run "$(both other "$U" "")")" = 3 ] && grep -q "127.0.0.1:$U/udp is already in use" "$top/out" && [ "$(code "$g" inspect other)" = 1 ]'
ok "many callers at a time all get their own answer" 'python3 -c "
import socket
s = [socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(300)]
for i, c in enumerate(s): c.settimeout(5); c.connect((\"127.0.0.1\", $U)); c.send(b\"caller %d\" % i)
assert all(c.recv(99) == b\"caller %d\" % i for i, c in enumerate(s))"'
ok "a stopped container lets go of its UDP port" '"$g" stop radio >/dev/null && waitfor "! udp $U who 127.0.0.1 0.3" && waitfor "python3 -c \"import socket; socket.socket(socket.AF_INET, socket.SOCK_DGRAM).bind((\\\"127.0.0.1\\\", $U))\" 2>/dev/null"'
ok "started again, its UDP port answers at once" '"$g" run "$top/radio.json" >/dev/null && [ "$(udp $U who)" = radio ] && "$g" stop radio >/dev/null && "$g" remove radio'

# Downloads. This part needs the internet: a small image whose programs use
# another C library than ours, and one from a registry that passes on to a third.
alpine=docker.io/library/alpine:3@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
pause=registry.k8s.io/pause:3.10@sha256:ee6521f290b2168b6e0935a181d4cff9be1ac3f505666ef0e3c98fae8199917a
stored() { local c=("$top/bin/ctr" -a "$sock" -n gccontainers); { "${c[@]}" content ls -q; "${c[@]}" snapshots ls | grep Committed; } | sort; }
kept=$(stored)
ok "a name without a digest is not downloaded, but its digest is told" '[ "$(code "$g" image pull docker.io/library/alpine:3)" = 1 ] && grep -q "docker.io/library/alpine:3@sha256:" "$top/err" && [ "$(stored)" = "$kept" ]'
ok "a description says how to get an image that is missing" '[ "$(code "$g" plan "$(file musl "{\"image\":\"$alpine\"}")")" = 3 ] && grep -q "image pull $alpine" "$top/out"'
ok "a download that leads to this computer or a private network is refused" 'for h in "127.0.0.1:$A" "localhost:$A" 169.254.169.254 10.0.0.1 192.168.1.1 100.64.0.1; do [ "$(code "$g" image pull "$h/app@$none")" = 1 ] && grep -q "not public" "$top/err" || { cat "$top/err"; exit 1; }; done; [ "$(stored)" = "$kept" ]'
t0=$(date +%s%N); ok "an image is downloaded, checked and unpacked" '"$g" image pull $alpine --json | tee "$top/pull.json" | jq -c "[.changed,.downloadedBytes]"; [ "$(jq .changed "$top/pull.json")" = true ] && "$g" image list | grep -q "$alpine"'
echo "INFO pull-ms $((($(date +%s%N) - t0) / 1000000))"
ok "only the version for this kind of computer is downloaded" '[ "$(jq .downloadedBytes "$top/pull.json")" -lt 4500000 ]'
ok "downloading it again changes nothing" '[ "$("$g" image pull $alpine --json | jq -c "[.changed,.downloadedBytes]")" = "[false,0]" ]'
ok "a registry may pass on to another public one" '"$g" image pull $pause'
ok "a failed download changes nothing" 'before=$(stored; "$g" image list); [ "$(code "$g" image pull "docker.io/library/alpine:3@$none")" = 1 ] && grep -q "does not have" "$top/err" && [ "$(stored; "$g" image list)" = "$before" ]'
ok "a downloaded image runs, and finds others by name" '"$g" run "$(file musl "{\"image\":\"$alpine\",\"user\":\"65534\",\"network\":\"shop\",\"command\":[\"/bin/sh\"],\"args\":[\"-c\",\"echo who | nc -w 5 web 8080; nc -w 5 example.com 443 2>&1 || echo no internet; echo end; sleep 600\"]}")" && waitfor "\"$g\" logs musl | grep -q ^end"; "$g" logs musl; [ "$("$g" logs musl | head -1)" = web ] && "$g" logs musl | grep -q "no internet"'
ok "an image in use is not removed" '[ "$(code "$g" image remove $alpine)" = 1 ] && grep -q "used by musl" "$top/err"'
"$g" stop musl >/dev/null; "$g" remove musl >/dev/null

# The internet, for a container that asks for it.
"$g" plan "$(file outer "{\"args\":[\"serve\"],\"internet\":true,\"network\":\"shop\",\"ports\":[{\"host\":$C,\"container\":8080}]}")"
"$g" remove stranger >/dev/null; "$g" run "$top/outer.json"
ok "a container that may go out reaches the internet by name and by address" '[ "$(ask $C "dial example.com:443")" = reached ] && [ "$(ask $C "dial 1.1.1.1:443")" = reached ]'
ok "it still finds its own network" '[ "$(ask $C "dial web:8080")" = reached ] && [ "$(ask $B "dial outer:8080")" = reached ] && [ "$(ask $C "find nobody")" = unknown ]'
ok "its neighbours do not get out through it" 'closed $B "the internet" 1.1.1.1:443 && [ "$(ask $B "find example.com")" = unknown ] && closed $B "its way out" 10.87.0.2:8080'
here=$(ss -Hltn | awk '$4 ~ /^(0\.0\.0\.0|\*|\[::\]):/ {sub(/.*:/, "", $4); print $4}' | while read -r p; do (exec 3<>"/dev/tcp/$lan/$p") 2>/dev/null && echo "$p" && break; done)
ok "this computer stays out of reach, also at its outside address" '[ -n "$here" ] || echo "note: nothing here listens on every address"; closed $C "a service that this computer itself can reach" "$lan:${here:-22}" && closed $C "its own localhost" 127.0.0.1:$A && closed $C "the engine" "${W%.*}.1:$A" && closed $C "what answers names" 10.87.0.1:80'
ok "private places stay out of reach" 'for a in 10.0.0.1 172.17.0.1 192.168.1.1 100.64.0.1 169.254.169.254 168.63.129.16 "$S"; do closed $C "a private address" "$a:80" || exit 1; done'
ok "private names are not told" '[ "$(ask $C "find printer.local")" = unknown ] && [ "$(ask $C "find 1.1.168.192.in-addr.arpa")" = unknown ]'
carriers() { pgrep -u "$(id -u)" -f "gccontainers engine-carry"; }
ok "one program carries its traffic, and has given up all other rights" '[ "$(carriers | wc -l)" = 1 ] && grep -q "^NoNewPrivs:.1" "/proc/$(carriers)/status" && echo "INFO carrier-memory-kb $(awk "/VmRSS/{print \$2}" "/proc/$(carriers)/status")" && ! journalctl --user -u gccontainers-engine --since -15min --no-pager -o cat | grep "cannot keep files"'
kill -9 "$(carriers)"
ok "if that crashes, the connection comes back" 'waitfor "[ \"\$(ask $C \"dial 1.1.1.1:443\")\" = reached ]" && [ "$(get outer restarts)" = 0 ]'
"$g" run "$(file fetch "{\"image\":\"$alpine\",\"internet\":true,\"command\":[\"/bin/sh\"],\"args\":[\"-c\",\"wget -T 15 -qO- https://example.com | grep -q 'Example Domain' && echo page; wget -T 15 -qO- https://dl-cdn.alpinelinux.org/alpine/v3.22/main/x86_64/APKINDEX.tar.gz | wc -c; echo end; sleep 600\"]}")" >/dev/null
ok "an ordinary program fetches a page and a file over an encrypted link" 'waitfor "\"$g\" logs fetch | grep -q ^end" || waitfor "\"$g\" logs fetch | grep -q ^end"; "$g" logs fetch; [ "$("$g" logs fetch | head -1)" = page ] && [ "$("$g" logs fetch | sed -n 2p)" -gt 100000 ]'
for c in outer fetch; do "$g" stop $c >/dev/null; "$g" remove $c >/dev/null; done
ok "nothing carries traffic after the containers have ended" 'waitfor "! carriers >/dev/null"'
ok "a removed image leaves nothing behind, and again is harmless" '"$g" image remove $alpine && "$g" image remove $pause && [ "$("$g" image remove $pause --json | jq .changed)" = false ] && waitfor "[ \"\$(stored)\" = \"$kept\" ]"'

kill -9 "$D"; ok "containers survive an engine crash, and a command says what happened" '[ "$(code "$g" list)" = 1 ] && grep -q "restarts by itself" "$top/err" && [ -d /proc/$P ]'
ok "the engine comes back and finds the same process" 'waitfor "[ \"\$(get one pid 2>/dev/null)\" = \"$P\" ]" && [ "$(cat "$XDG_RUNTIME_DIR/gccontainers/containerd.pid")" != "$D" ] && pgrep -u "$(id -u)" -f "gccontainers-log file .*/one.log" >/dev/null'

ok "ports and names keep working over an engine crash" '[ "$(ask $A who)" = web ] && [ "$(ask $B "dial web:8080")" = reached ]'
for c in web db stranger; do "$g" stop $c >/dev/null; "$g" remove $c >/dev/null; done

echo '{"ociVersion":"1.1.0","process":{"args":["/x"],"cwd":"/","user":{"uid":0,"gid":0}},"root":{"path":"rootfs"},"linux":{}}' >"$top/spec.json"
ok "someone else's container can be made for the next test" '"$top/bin/ctr" -a "$sock" -n gccontainers containers create --config "$top/spec.json" foreign'
ok "it is shown but never changed" '[ "$(get foreign managed)" = false ] && for c in "stop foreign" "remove foreign" "run $(file foreign)"; do [ "$(code "$g" $c)" != 0 ] || exit 1; grep -q "not created by gccontainers" "$top/out" "$top/err" || exit 1; done; [ "$(get foreign managed)" = false ]'
"$top/bin/ctr" -a "$sock" -n gccontainers containers delete foreign

ok "a running container cannot be removed" '[ "$(code "$g" remove one)" = 1 ] && [ "$(get one pid)" = "$P" ]'
ok "stop lets the program end properly" '[ "$("$g" stop one --json | jq -c "[.state,.exitCode,.changed]")" = "[\"stopped\",0,true]" ]'
ok "stopping again changes nothing" '[ "$("$g" stop one --json | jq .changed)" = false ]'
ok "a stopped container starts again" '[ "$("$g" run "$top/one.json" --json | jq -c "[.state,.changed]")" = "[\"running\",true]" ]'
"$g" run "$(file stubborn '{"args":["stubborn"]}')"; t0=$(date +%s)
ok "a program that ignores the request is ended" '[ "$("$g" stop stubborn --json | jq .exitCode)" = 137 ] && [ $(($(date +%s) - t0)) -ge 9 ]'

# Starting again by itself.
crash() { "$top/bin/ctr" -a "$sock" -n gccontainers tasks kill -s SIGKILL "$1"; }
web() { file web "{\"args\":[\"serve\"],\"restart\":\"always\",\"internet\":true,\"network\":\"shop\",\"ports\":[{\"host\":$A,\"container\":8080}]}"; }
"$g" run "$(web)"; "$g" run "$(file plain '{"args":["serve"]}')"; W=$(get web pid)
crash web; crash plain
ok "a container that should run comes back after a crash, on the same address and port" 'waitfor "[ \"\$(get web restarts)\" = 1 ]" && [ "$(get web pid)" != "$W" ] && waitfor "[ \"\$(ask $A who)\" = web ]"'
ok "it can go out again too" '[ "$(ask $A "dial 1.1.1.1:443")" = reached ]'
ok "one without that setting does not" '[ "$(get plain state)" = stopped ] && [ "$(get plain waiting)" = false ]'
"$g" run "$(file failing '{"args":["exit7"],"restart":"on-failure"}')"; "$g" run "$(file job '{"args":["finish"],"restart":"on-failure"}')"
sleep 8
ok "a program that keeps failing is tried less and less often" 'n=$(get failing restarts); echo "tried again $n times in 8 seconds"; [ "$n" -ge 2 ] && [ "$n" -le 4 ] && "$g" list | grep "^failing" | grep -q "starts again by itself"'
ok "a job that ended well is not run again" '[ "$("$g" logs job)" = "did it" ] && [ "$(get job rests)" = finished ]'
"$g" stop web >/dev/null; "$g" stop failing >/dev/null; n=$(get failing restarts); sleep 3
ok "a container that a person stops stays stopped" '[ "$(get web state)" = stopped ] && [ "$(get web waiting)" = false ] && [ "$(get failing restarts)" = "$n" ]'
"$g" run "$top/web.json" >/dev/null
# It waits for the port before the crash. Started after it, it can come too late on a slow computer.
python3 -c 'import socket,sys,time
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
open(sys.argv[2],"w").close()
for _ in range(30000):
    try: s.bind(("127.0.0.1",int(sys.argv[1]))); break
    except OSError: time.sleep(.001)
else: sys.exit("the port was never free")
s.listen(); time.sleep(5)' "$A" "$top/waiting" &
waitfor "[ -e $top/waiting ]"; crash web
ok "a port that is taken meanwhile is named, and tried again" 'waitfor "\"$g\" list | grep ^web | grep -q \"cannot: .*$A is already in use\"" && waitfor "[ \"\$(get web state)\" = running ]" && [ "$(get web problem)" = null ]'
wait $!

ok "the engine will not stop under running containers" '[ "$(code "$g" engine stop)" = 1 ] && grep -q "one" "$top/err" && [ "$(get one state)" = running ]'
P=$(get one pid); D=$(cat "$XDG_RUNTIME_DIR/gccontainers/containerd.pid")
echo "INFO engine-memory-kb containerd $(awk '/VmRSS/{print $2}' "/proc/$D/status")"
ok "--force stops everything" '"$g" engine stop --force || exit 1
	waitfor "[ ! -d /proc/$P ] && [ ! -d /proc/$D ] && [ ! -d \"$unit\" ]" && exit 0
	for p in $P $D; do echo "still there: $p $(tr "\0" " " </proc/$p/cmdline) $(grep State /proc/$p/status)"; done 2>/dev/null
	find "$unit" -name cgroup.procs 2>/dev/null | while read -r f; do echo "$f: $(tr "\n" " " <"$f")"; done; exit 1'
ok "the program was asked first and ended properly" '[ "$(tail -1 "$XDG_DATA_HOME/gccontainers/logs/one.log")" = bye ]'
ok "images and containers are kept" '"$g" engine start && [ "$(get one state)" = stopped ] && [ "$("$g" image list --json | jq length)" = 1 ]'
ok "with the engine, the right ones start again" 'waitfor "[ \"\$(ask $A who)\" = web ]" && for c in plain failing job; do [ "$(get $c state)" = stopped ] || exit 1; done; [ "$("$g" logs job)" = "did it" ]'
main() { systemctl --user show -p MainPID --value gccontainers-engine.service; }
keeper() { pgrep -u "$(id -u)" -f "gccontainers engine-keep"; }
echo "INFO keeper-memory-kb $(awk '/VmRSS/{print $2}' "/proc/$(keeper)/status")"
W=$(get web pid); M=$(main); kill -9 "$M"
ok "after a crash of the whole engine it comes back with its containers" 'waitfor "[ ! -d /proc/$W ] && [ \"\$(get web state 2>/dev/null)\" = running ]" && [ "$(main)" != "$M" ] && waitfor "[ \"\$(ask $A who)\" = web ]" && [ "$(ask $A "dial 1.1.1.1:443")" = reached ]'
W=$(get web pid); kill -9 "$(keeper)"
ok "a crash of the part that starts containers harms none, and it comes back too" '[ "$(get web pid)" = "$W" ] && waitfor "keeper >/dev/null" && crash web && waitfor "[ \"\$(get web pid)\" != \"$W\" ] && [ \"\$(get web state)\" = running ]"'
ok "the engine can start by itself" '"$g" engine autostart on && [ -f "$auto" ] && [ "$("$g" engine status --json | jq .autostart)" = true ] && [ "$("$g" engine autostart on --json | jq .changed)" = false ] && systemd-analyze verify --user --man=no "$auto"'
byes() { grep -c "^bye" "$XDG_DATA_HOME/gccontainers/logs/web.log"; }
n=$(byes); systemctl --user stop gccontainers-engine.service # what a shutdown does
ok "when the computer shuts down, programs are asked to end" '[ "$(byes)" = $((n + 1)) ]'
ok "starting by itself brings the right containers back" 'systemctl --user start gccontainers-autostart.service && waitfor "[ \"\$(ask $A who)\" = web ]" && [ "$(get plain state)" = stopped ] && exit 0
	journalctl --user --no-pager -o cat -n 30 -u gccontainers-autostart.service -u gccontainers-engine.service; exit 1'
ok "that can be turned off again, and leaves no file" '"$g" engine autostart off && [ ! -e "$auto" ] && [ "$("$g" engine autostart off --json | jq .changed)" = false ] && [ "$(get web state)" = running ]'
"$g" stop web >/dev/null; for c in web plain failing job; do "$g" remove $c >/dev/null; done
ok "they run again" '[ "$("$g" run "$top/one.json" --json | jq -r .state)" = running ]'

"$g" stop one >/dev/null; "$g" stop rooted >/dev/null
for c in one rooted seven eat stubborn; do ok "remove $c" "[ \"\$(\"\$g\" remove $c --json | jq .changed)\" = true ]"; done
ok "removing again is harmless" '[ "$("$g" remove one --json | jq .changed)" = false ]'
ok "nothing is left behind" '[ "$("$g" list)" = "no containers" ] && [ -z "$(ls "$XDG_DATA_HOME/gccontainers/logs" "$XDG_DATA_HOME/gccontainers/etc" | grep -v :)" ] && ! "$top/bin/ctr" -a "$sock" -n gccontainers snapshots ls | grep -q Active && ! pgrep -u "$(id -u)" -f "containerd-shim-runc-v2|gccontainers-log" >/dev/null'
ok "the engine stops cleanly" '"$g" engine stop && ! systemctl --user is-active --quiet gccontainers-engine.service'
# It fails for any change. The list tells whether other work on this computer
# made it, because nothing here can reach Docker.
ok "Docker's containers and images are untouched" 'now=$(others); [ "$others_before" = "$now" ] || { diff <(echo "$others_before") <(echo "$now") | grep "^[<>]" | sed "s/^</gone:/; s/^>/new: /"; exit 1; }'
echo "RESULT pass=$pass fail=$fail"; [ $fail = 0 ]

#!/bin/bash
# Reproduce the native engine qualification from a clean checkout.
#
#   tests/qualification/qualify.sh all          every step, in order
#   tests/qualification/qualify.sh live         one step (see "case" below)
#
# Needs git and Podman. Everything runs in throwaway containers: no host
# package, engine, socket or running workload is used or changed. Run it as an
# ordinary user. As root (disposable machines only), set NETWORK=bridge.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repo=$(cd "$here/../.." && pwd)
# shellcheck source=tests/qualification/pins.env
source "$here/pins.env"
work=${WORK:-$repo/.qualification}
read -ra engine <<<"${ENGINE:-podman}"
image=localhost/goreecloud-containers-qualification:${RUNC_VERSION}-${CONTAINERD_VERSION}
umask 077
mkdir -p "$work"/{src,out,evidence,gomod,gobuild}

checkout() { # url tag commit dir
	[ -d "$work/src/$4" ] || git -c advice.detachedHead=false clone -q --depth 1 --branch "$2" "$1" "$work/src/$4"
	[ "$(git -C "$work/src/$4" rev-parse HEAD)" = "$3" ] || { echo "$4: tag $2 is not commit $3" >&2; exit 1; }
}

build() { # network script : no capabilities at all
	local proxy=off
	[ "$1" = none ] || proxy='https://proxy.golang.org|direct'
	"${engine[@]}" run --rm --network "$1" --memory 6g --pids-limit 4096 \
		--cap-drop=ALL --security-opt no-new-privileges \
		-v "$repo:/w/repo:ro" -v "$work:/w/work" -e GOPROXY="$proxy" \
		--env-file "$here/pins.env" "$image" bash "/w/repo/tests/qualification/in/$2"
}

nested() { # name script : the capabilities an engine needs, and no network
	# As root, AppArmor's container profile forbids the mounts an engine makes.
	# Rootless Podman does not apply that profile.
	local lsm=()
	[ "$(id -u)" != 0 ] || lsm=(--security-opt apparmor=unconfined)
	timeout 900 "${engine[@]}" run --rm --name "$1" --network none --cgroupns private \
		--memory 5g --pids-limit 2048 \
		--cap-add SYS_ADMIN,NET_ADMIN,NET_RAW,MKNOD,AUDIT_WRITE,SYS_PTRACE,SYS_RESOURCE \
		--security-opt seccomp=unconfined --security-opt unmask=ALL "${lsm[@]}" \
		-v "$repo:/w/repo:ro" -v "$work:/w/work:ro" -v "$work/evidence:/w/evidence" \
		"$image" bash "/w/repo/tests/qualification/in/$2"
}

step() {
	echo "== $1"
	case $1 in
	fetch)
		checkout https://github.com/opencontainers/runc "$RUNC_VERSION" "$RUNC_COMMIT" runc
		checkout https://github.com/containerd/containerd "$CONTAINERD_VERSION" "$CONTAINERD_COMMIT" containerd ;;
	image)
		rm -rf "$work/ctx"; mkdir -p "$work/ctx/script"
		cp "$here/Containerfile" "$work/ctx/"
		cp "$work"/src/runc/script/{lib,build-seccomp,build-libpathrs}.sh "$work/ctx/script/"
		local args=()
		for a in BASE_IMAGE GO_BINARY_SHA256 LIBSECCOMP_VERSION LIBPATHRS_VERSION; do args+=(--build-arg "$a=${!a}"); done
		"${engine[@]}" build "${args[@]}" -t "$image" "$work/ctx" ;;
	modules) build "${NETWORK:-pasta}" modules.sh ;;
	build) build none build.sh ;;
	runc-tests) nested gcc-qualification-runc runc-tests.sh ;;
	live) nested gcc-qualification-live lifecycle.sh | tee "$work/evidence/lifecycle.log" ;;
	clean)
		"${engine[@]}" image rm "$image" || true
		# Go marks its module cache read-only.
		chmod -R u+w "$work"; rm -rf "$work" ;;
	*) echo "unknown step: $1" >&2; exit 2 ;;
	esac
}

[ $# -gt 0 ] || { sed -n '2,10p' "$0"; exit 2; }
[ "$*" != all ] || set -- fetch image modules build runc-tests live
for s in "$@"; do step "$s"; done

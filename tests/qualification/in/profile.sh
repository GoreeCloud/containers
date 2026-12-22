# Shared by modules.sh and build.sh so that what is scanned is what is built.
ctd=/w/work/src/containerd-candidate
ctd_tags='urfave_cli_no_docs no_cri no_zfs no_devmapper'
ctd_cmds=(./cmd/containerd ./cmd/containerd-shim-runc-v2 ./cmd/ctr)
runc_tags='seccomp libpathrs urfave_cli_no_template godbus_no_tcp netgo osusergo'
packages() { # tags patterns... : import path, module, version of every compiled package
	local tags=$1; shift
	go list -deps -tags="$tags" -f '{{with .Module}}{{$.ImportPath}}{{"\t"}}{{.Path}}{{"\t"}}{{.Version}}{{end}}' "$@" | grep -v '^$' | sort -u
}

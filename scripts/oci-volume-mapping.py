"""Fixture-only ownership mapping for an actual delegated OCI volume test."""
import json
import os
import pathlib
import pwd
import re
import stat
import subprocess
import sys

SCRIPT = str(pathlib.Path(__file__).resolve())
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}
if not __debug__:
    raise SystemExit("assertions required")

def allocation(path, caller):
    name = pwd.getpwuid(os.getuid()).pw_name
    ranges = []
    for line in pathlib.Path(path).read_text().splitlines():
        owner, start, count = line.split(":")
        start, count = int(start), int(count)
        assert start >= 65536 and count > 0 and start + count < 2**32
        ranges.append((owner, start, start + count))
    ids = [a for owner,a,b in ranges if owner in (name,str(os.getuid()))]
    assert len(ids) == 1 and ids[0] != caller
    assert sum(a <= ids[0] < b for _,a,b in ranges) == 1
    return ids[0]

def workspace(raw):
    p = pathlib.Path(raw)
    assert p.parent == pathlib.Path("/tmp") and re.fullmatch(r"gcontainers-smoke\.[A-Za-z0-9]+",p.name)
    for folder in (p, p/"volumes", p/"bundle"):
        st=folder.lstat()
        assert stat.S_ISDIR(st.st_mode) and st.st_uid==os.getuid() and stat.S_IMODE(st.st_mode)==0o700
    assert p.resolve()==p
    return p

def change(raw, phase, uid, gid, su, sg, original):
    assert os.getuid()==0 and os.getgid()==0
    assert os.readlink("/proc/self/ns/user")!=original
    for kind,caller,sub in (("uid",uid,su),("gid",gid,sg)):
        rows=[tuple(map(int,line.split())) for line in pathlib.Path("/proc/self/"+kind+"_map").read_text().splitlines()]
        assert sorted(rows)==[(0,int(caller),1),(1000,int(sub),1)]
    p=workspace(raw)
    src=p/"volumes/fixture"
    st=src.lstat()
    assert stat.S_ISDIR(st.st_mode) and stat.S_IMODE(st.st_mode)==0o700
    if phase=="prepare":
        assert st.st_uid==st.st_gid==0 and not list(src.iterdir())
        os.chown(src,1000,1000,follow_symlinks=False)
    elif phase=="restore":
        assert st.st_uid==st.st_gid==1000
        assert {f.name for f in src.iterdir()}=={"payload"}
        f=src/"payload";st=f.lstat()
        assert stat.S_ISREG(st.st_mode) and st.st_nlink==1 and st.st_uid==st.st_gid==1000
        assert f.read_bytes()==b"goreecloud-oci-persistent-fixture\0"
        os.chown(f,0,0,follow_symlinks=False)
        os.chown(src,0,0,follow_symlinks=False)
    else:
        raise AssertionError("unknown fixture phase")

def main():
    if len(sys.argv)==9 and sys.argv[1]=="--inside":
        change(*sys.argv[2:]);return
    assert len(sys.argv)==3 and os.getuid()!=0
    p=workspace(sys.argv[1]);phase=sys.argv[2]
    assert phase in ("prepare","restore")
    uid,gid=os.getuid(),os.getgid()
    su,sg=allocation("/etc/subuid",uid),allocation("/etc/subgid",gid)
    original=os.readlink("/proc/self/ns/user")
    if phase=="prepare":
        c=p/"bundle/config.json";s=json.loads(c.read_text())
        s["process"]["user"]={"uid":1000,"gid":1000}
        s["linux"]["uidMappings"].append(dict(containerID=1000,hostID=su,size=1))
        s["linux"]["gidMappings"].append(dict(containerID=1000,hostID=sg,size=1))
        c.write_text(json.dumps(s));c.chmod(0o600)
        for f in (p/"bundle/rootfs").rglob("*"):
            if f.is_dir():f.chmod(0o755)
        (p/"bundle/rootfs").chmod(0o755)
    else:
        assert not list((p/"state").iterdir())
    subprocess.run(["/usr/bin/unshare","--map-root-user","--map-users=1000:%d:1"%su,"--map-groups=1000:%d:1"%sg,"--","/usr/bin/python3","-I",SCRIPT,"--inside",str(p),phase,str(uid),str(gid),str(su),str(sg),original],check=True,timeout=10,env=ENV)
    assert os.readlink("/proc/self/ns/user")==original
if __name__=="__main__":
    main()

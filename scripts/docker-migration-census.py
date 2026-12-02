#!/usr/bin/env python3
"""Optional read-only incumbent inventory; never a native runtime dependency.

Only fixed projected Docker metadata is read. No full inspect, env, logs,
commands, image names, project names, IDs, mount paths, IPs, or ports in
output. This is a capability census, not a migration authorization.
"""
import collections
import json
import re
import os
import selectors
import stat
import time
import subprocess
import sys

MAX_CONTAINERS = 1024
MAX_OUTPUT = 2 << 20
HEX_ID = re.compile(r"[a-f0-9]{64}")
PROJECTION = (
    '{"status":{{json .State.Status}},'
    '"health":{{with index .State "Health"}}{{json .Status}}{{else}}"none"{{end}},'
    '"restart":{{json .HostConfig.RestartPolicy.Name}},'
    '"privileged":{{json .HostConfig.Privileged}},'
    '"readonly":{{json .HostConfig.ReadonlyRootfs}},'
    '"user":{{json .Config.User}},'
    '"project":{{if .Config.Labels}}{{json (index .Config.Labels "com.docker.compose.project")}}{{else}}""{{end}},'
    '"networks":{{if .NetworkSettings.Networks}}{{len .NetworkSettings.Networks}}{{else}}0{{end}},'
    '"networkMode":{{json .HostConfig.NetworkMode}},'
    '"mounts":[{{range $i,$m := .Mounts}}{{if $i}},{{end}}{"type":{{json $m.Type}},"rw":{{json $m.RW}}}{{end}}],'
    '"ports":{{if .HostConfig.PortBindings}}{{len .HostConfig.PortBindings}}{{else}}0{{end}},'
    '"devices":{{if .HostConfig.Devices}}{{len .HostConfig.Devices}}{{else}}0{{end}},'
    '"capAdd":{{if .HostConfig.CapAdd}}{{len .HostConfig.CapAdd}}{{else}}0{{end}},'
    '"memory":{{json .HostConfig.Memory}},"nanoCPU":{{json .HostConfig.NanoCpus}},'
    '"cpuQuota":{{json .HostConfig.CpuQuota}},"pids":{{json .HostConfig.PidsLimit}},'
    '"logging":{{json .HostConfig.LogConfig.Type}}}'
)
FIELDS = frozenset(("status","health","restart","privileged","readonly","user","project",
                    "networks","networkMode","mounts","ports","devices","capAdd",
                    "memory","nanoCPU","cpuQuota","pids","logging"))
CATEGORIES = {
    "status": {"created","restarting","running","removing","paused","exited","dead"},
    "health": {"none","starting","healthy","unhealthy"},
    "restart": {"","no","always","unless-stopped","on-failure"},
    "logging": {"json-file","local","journald","syslog","gelf","fluentd","awslogs","splunk","gcplogs","none","etwlogs"},
}
NUMERIC = ("networks","ports","devices","capAdd","memory","nanoCPU","cpuQuota","pids")

def fail():
    raise ValueError("incomplete or unsupported incumbent metadata; no migration decision")

def checked_ids(raw):
    ids = raw.splitlines()
    if len(ids) > MAX_CONTAINERS or len(set(ids)) != len(ids) or any(not HEX_ID.fullmatch(x) for x in ids):
        fail()
    return sorted(ids)

def category(key, value):
    return value if value in CATEGORIES[key] else "other"

def summarize(rows, running_count, network_drivers, volume_count, image_count):
    if len(rows) > MAX_CONTAINERS or not isinstance(running_count,int) or running_count < 0:
        fail()
    for r in rows:
        if not isinstance(r,dict) or set(r)!=FIELDS:
            fail()
        if any(not isinstance(r[k],str) or len(r[k])>1024 for k in ("status","health","restart","user","networkMode","logging")):
            fail()
        if r["project"] is not None and (not isinstance(r["project"],str) or len(r["project"])>1024):
            fail()
        if any(type(r[k]) is not bool for k in ("privileged","readonly")):
            fail()
        if any(type(r[k]) is not int for k in NUMERIC if k!="pids") or (r["pids"] is not None and type(r["pids"]) is not int):
            fail()
        if any(r[k]<0 for k in ("networks","ports","devices","capAdd","memory","nanoCPU")):
            fail()
        if not isinstance(r["mounts"],list) or len(r["mounts"])>256:
            fail()
        for m in r["mounts"]:
            if not isinstance(m,dict) or set(m)!={"type","rw"} or type(m["rw"]) is not bool or not isinstance(m["type"],str):
                fail()
    rr=[r for r in rows if r["status"]=="running"]
    if len(rr)!=running_count:
        fail()
    def count(pred):return sum(bool(pred(r)) for r in rr)
    def histogram(key,rs):return dict(sorted(collections.Counter(category(key,r[key]) for r in rs).items()))
    types=collections.Counter(m["type"] if m["type"] in {"bind","volume","tmpfs","image","npipe","cluster"} else "other" for r in rr for m in r["mounts"])
    usage={
        "composeManaged":count(lambda r:r["project"]),
        "restartPolicy":count(lambda r:r["restart"] not in ("","no")),
        "healthCheck":count(lambda r:r["health"]!="none"),
        "mounts":count(lambda r:r["mounts"]),
        "writableMounts":count(lambda r:any(m["rw"] for m in r["mounts"])),
        "networkMembership":count(lambda r:r["networks"]>0),
        "multipleNetworks":count(lambda r:r["networks"]>1),
        "hostNetwork":count(lambda r:r["networkMode"]=="host"),
        "publishedPorts":count(lambda r:r["ports"]>0),
        "deviceMappings":count(lambda r:r["devices"]>0),
        "addedCapabilities":count(lambda r:r["capAdd"]>0),
        "privileged":count(lambda r:r["privileged"]),
        "readOnlyRoot":count(lambda r:r["readonly"]),
        "explicitNonrootUserField":count(lambda r:r["user"] and r["user"].split(":")[0] not in ("0","root")),
        "memoryLimit":count(lambda r:r["memory"]>0),
        "cpuLimit":count(lambda r:r["nanoCPU"]>0 or r["cpuQuota"]>0),
        "pidLimit":count(lambda r:(r["pids"] or 0)>0),
    }
    drivers=collections.Counter(n if n in {"bridge","host","null","overlay","macvlan","ipvlan"} else "other" for n in network_drivers)
    if any(type(n) is not int or n<0 for n in (volume_count,image_count)):
        fail()
    return {
        "readOnly":True,"schemaVersion":1,"containers":len(rows),"running":len(rr),
        "status":histogram("status",rows),"composeProjects":len({r["project"] for r in rr if r["project"]}),
        "health":histogram("health",rr),"restart":histogram("restart",rr),"logging":histogram("logging",rr),
        "capabilityUsage":usage,"mountTypes":dict(sorted(types.items())),
        "networkDrivers":dict(sorted(drivers.items())),"networks":len(network_drivers),
        "namedVolumes":volume_count,"localImageIDs":image_count,
        "nativeCompatibilityVerified":False,"migrationAuthorized":False,"deploymentAuthorized":False,
    }

def unique_object(pairs):
    out={}
    for k,v in pairs:
        if k in out:
            fail()
        out[k]=v
    return out

def docker(*args):
    # Only called with fixed read-only verbs and validated IDs. Local default
    # socket explicitly selected; never use an ambient remote Docker context.
    binary="/usr/bin/docker"
    info=os.stat(binary,follow_symlinks=False)
    if not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_mode & 0o022:
        fail()
    env={"PATH":"/usr/bin:/bin","LC_ALL":"C","HOME":os.environ.get("HOME","/nonexistent")}
    deadline=time.monotonic()+25
    chunks=[]
    total=0
    with subprocess.Popen([binary,"--host","unix:///var/run/docker.sock",*args],
                          stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                          stdin=subprocess.DEVNULL,env=env) as proc:
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(proc.stdout,selectors.EVENT_READ)
                while True:
                    remaining=deadline-time.monotonic()
                    if remaining<=0 or not selector.select(remaining):
                        fail()
                    data=os.read(proc.stdout.fileno(),65536)
                    if not data:
                        break
                    total+=len(data)
                    if total>MAX_OUTPUT:
                        fail()
                    chunks.append(data)
            remaining=deadline-time.monotonic()
            if remaining<=0 or proc.wait(timeout=remaining):
                fail()
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
    return b"".join(chunks).decode("utf-8",errors="strict")

def census():
    before=checked_ids(docker("ps","-aq","--no-trunc"))
    running=checked_ids(docker("ps","-q","--no-trunc"))
    if not set(running)<=set(before):
        fail()
    rows=[]
    for i in range(0,len(before),64):
        raw=docker("inspect","--type","container","--format",PROJECTION,*before[i:i+64])
        records=raw.splitlines()
        if len(records)!=len(before[i:i+64]):
            fail()
        rows.extend(json.loads(x,object_pairs_hook=unique_object) for x in records)
    volumes=docker("volume","ls","-q").splitlines()
    images=docker("image","ls","-q","--no-trunc").splitlines()
    drivers=docker("network","ls","--format","{{.Driver}}").splitlines()
    report=summarize(rows,len(running),drivers,len(volumes),len(set(images)))
    if before!=checked_ids(docker("ps","-aq","--no-trunc")) or running!=checked_ids(docker("ps","-q","--no-trunc")):
        fail()
    report["containerCensusUnchanged"]=True
    return report

def main():
    if sys.argv[1:]!=["--read-only"]:
        print("Usage: python3 scripts/docker-migration-census.py --read-only",file=sys.stderr)
        return 2
    try:
        report=census()
    except (ValueError,TypeError,KeyError,UnicodeError,OSError,subprocess.SubprocessError):
        print("Incumbent census unavailable or changed; no migration decision.",file=sys.stderr)
        return 1
    print(json.dumps(report,sort_keys=True,indent=2))
    return 0

if __name__=="__main__":
    sys.exit(main())

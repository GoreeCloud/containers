#!/usr/bin/env python3
"""Synthetic fixed offline data-processing acceptance; never production data."""
import copy
import hashlib
import json
import os
from pathlib import Path
import select
import subprocess
import sys
import time

gc, w = sys.argv[1:]
w = Path(w)
assert w == Path(os.environ["GC_VPS_STACK_WORKSPACE"])
original = json.loads((w / "stack.json").read_bytes())
admission = json.loads((w / "admission.json").read_bytes())
original_configs = [(w / ("config-%d.json" % n)).read_bytes() for n in range(3)]
def pin(raw):
    return "sha256:" + hashlib.sha256(raw).hexdigest()
def write(name, data):
    raw = json.dumps(data).encode()
    (w / name).write_bytes(raw)
    return pin(raw)
def run(*args, ok=True):
    r = subprocess.run([gc,*map(str,args)],capture_output=True,timeout=95)
    assert (r.returncode == 0)==ok,(args,r.stderr.decode(errors="replace"))
    return json.loads(r.stdout) if r.stdout else None
def vacant():
    assert not (w/"sessions/active-session").exists()
    assert not list((w/"leases").glob("lease-*.json"))
def census():
    return {str(p.relative_to(w)):pin(p.read_bytes()) for p in (w/"store").rglob("*") if p.is_file()}
def configure(services, invalid_socket=False):
    s=copy.deepcopy(original)
    s["services"]=services
    write("stack.json",s)
    plan=run("stack","instance-plan",w/"stack.json")
    a=copy.deepcopy(admission)
    a["planSHA256"]=plan["planSHA256"];a["instances"]=[]
    for n,inst in enumerate(x for wave in plan["startWaves"] for x in wave["instances"]):
        cfg=json.loads(original_configs[n])
        if invalid_socket:cfg["linux"]["seccomp"]["syscalls"][0]["names"].append("socket")
        config_pin=write("config-%d.json"%n,cfg)
        item=copy.deepcopy(admission["instances"][n])
        item["id"]=inst["id"];item["configSHA256"]=config_pin
        a["instances"].append(item)
    return write("admission.json",a),plan
def start(label, admission_pin):
    with open(w/("observer-"+label+".ndjson"),"xb") as evidence:
        with subprocess.Popen([gc,"native","start",str(w),admission_pin,"--confirm-local"],
                              stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE) as child:
            try:
                while True:
                    assert select.select([child.stdout],[],[],95)[0]
                    line=child.stdout.readline(4096)
                    assert line,child.stderr.read().decode(errors="replace")
                    ev=json.loads(line)
                    if ev["type"]=="result":
                        child.stdin.close()
                        assert child.wait(timeout=10)==0,child.stderr.read().decode(errors="replace")
                        return ev["report"]
                    assert ev["type"]=="evidence"
                    evidence.write(line);evidence.flush();os.fsync(evidence.fileno())
                    child.stdin.write((ev["pin"]+"\n").encode());child.stdin.flush()
            finally:
                if child.poll() is None:child.kill();child.wait(timeout=10)

before=census()
services=copy.deepcopy(original["services"])
single=copy.deepcopy(services[0]);single["replicas"]=1
bad,_=configure([single],invalid_socket=True)
r=subprocess.run([gc,"native","start",str(w),bad,"--confirm-local"],capture_output=True,timeout=30)
assert r.returncode!=0 and b"syscall outside native offline qualification scope" in r.stderr
vacant();assert census()==before
print("NATIVE_SOCKET_POLICY_REFUSAL_PASS")
for label,svcs,count,waves in (("single",[single],1,1),("parallel",[services[0]],2,1),("chain",services,3,2)):
    admission_pin,plan=configure(svcs)
    assert plan["instanceCount"]==count and len(plan["startWaves"])==waves
    report=start(label,admission_pin)
    assert report["allRunningObserved"] and report["allDelegatedEvidenceObserved"] and report["prepared"]==count
    session=Path(report["sessionDirectory"]).name
    receipt=report["receiptSHA256"]
    # The reviewed guest exits on any failed input/transform/scratch check.
    # Observe it surviving well beyond those bounded operations; not an exit-code or output API.
    for _ in range(3):
        time.sleep(1)
        state=run("native","status",w,session,receipt)
        assert state["running"]==count and state["bindingsObserved"] and not state["recoveryReviewRequired"]
    report=run("native","stop",w,session,receipt,"--confirm-local")
    assert report["cleanupVerified"] and not report["recoveryReviewRequired"]
    vacant();assert census()==before
    print("NATIVE_BATCH_"+label.upper()+"_PASS")
print("NATIVE_OFFLINE_BATCH_WORKLOADS_PASS")

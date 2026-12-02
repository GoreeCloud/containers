"""Only invoked by fixed OCI fixture in its verified private namespace."""
import os
import hashlib
import pathlib
import socket
import subprocess
import sys
import time

PYTHON="/usr/bin/python3"
IP="/usr/sbin/ip"
NFT="/usr/sbin/nft"
UNSHARE="/usr/bin/unshare"
SCRIPT=str(pathlib.Path(__file__).resolve())
ENV={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LC_ALL":"C"}
MSG=b"goreecloud-oci-net\0"
if not __debug__:
    raise SystemExit("assertions required")

def ns(kind):
    return os.readlink("/proc/self/ns/"+kind)

def run(*args,data=None):
    subprocess.run(args,input=data,text=True,timeout=4,check=True,env=ENV)

def probe_http():
    # Fixed destination, exact request, no redirect/proxy/DNS, bounded
    # response bytes and per-request timeout. Outer helper has a hard bound.
    with socket.create_connection(("192.0.2.1",15432),timeout=2) as s:
        s.sendall(b"GET /ready HTTP/1.1\r\nHost: fixture\r\nConnection: close\r\n\r\n")
        data=bytearray()
        while len(data)<=4096:
            chunk=s.recv(min(1024,4097-len(data)))
            if not chunk:break
            data.extend(chunk)
        assert len(data)<=4096
    head,sep,body=bytes(data).partition(b"\r\n\r\n")
    assert sep
    lines=head.split(b"\r\n")
    version,status,_=lines[0].split(b" ",2)
    assert version==b"HTTP/1.1" and len(status)==3 and status.isdigit()
    headers={}
    for line in lines[1:]:
        key,colon,value=line.partition(b":")
        assert colon and key.lower() not in headers
        headers[key.lower()]=value.strip()
    assert set(headers)=={b"content-length",b"connection"}
    assert headers[b"connection"]==b"close"
    assert headers[b"content-length"].isdigit() and int(headers[b"content-length"])==len(body)
    return int(status)==200 and hashlib.sha256(body).digest()==hashlib.sha256(b"ready").digest()

def peer(mode):
    assert os.geteuid()==0 and {n for _,n in socket.if_nameindex()}=={"lo"}
    print("READY",flush=True)
    assert sys.stdin.readline()=="start\n"
    try:
        with socket.create_connection(("192.0.2.1",15433),timeout=0.7):
            raise AssertionError("denied listening port reachable")
    except TimeoutError:
        pass
    if mode=="http":
        assert not probe_http(), "503 response misclassified"
        assert not probe_http(), "wrong body misclassified"
        assert probe_http(), "expected application response absent"
        print("OCI_HTTP_RESPONSE_QUALIFICATION_PASS",flush=True)
        return
    assert mode=="echo"
    with socket.create_connection(("192.0.2.1",15432),timeout=2) as s:
        s.sendall(MSG)
        buf=b""
        while len(buf)<len(MSG):
            chunk=s.recv(len(MSG)-len(buf));assert chunk
            buf+=chunk
        assert buf==MSG
    print("OCI_TCP_ALLOWED_AND_DENIED_PASS",flush=True)

def configure(hostuser,hostnet,guestuser,guestnet,caller,mode):
    assert mode in ('echo','http')
    marker='OCI_HTTP_RESPONSE_QUALIFICATION_PASS' if mode=='http' else 'OCI_TCP_ALLOWED_AND_DENIED_PASS'
    assert os.geteuid()==0 and ns("user")==guestuser and ns("net")==guestnet
    assert guestuser!=hostuser and guestnet!=hostnet
    assert pathlib.Path("/proc/self/uid_map").read_text().split()==["0",caller,"1"]
    assert {n for _,n in socket.if_nameindex()}=={"lo"}
    # Confirm both listeners are really present in this namespace.
    for _ in range(20):
        listening={int(row.split()[1].split(":")[1],16) for row in pathlib.Path("/proc/net/tcp").read_text().splitlines()[1:] if row.split()[3]=="0A"}
        if listening=={15432,15433}:break
        time.sleep(0.1)
    assert listening=={15432,15433}
    with subprocess.Popen([UNSHARE,"--net","--",PYTHON,"-I",SCRIPT,"--peer",mode],stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True,env=ENV) as p:
        try:
            assert p.stdout.readline().strip()=="READY"
            target="/proc/%d/ns/net"%p.pid
            assert os.readlink(target) not in (hostnet,guestnet)
            assert os.readlink("/proc/%d/ns/user"%p.pid)==guestuser
            run(IP,"link","add","gca","type","veth","peer","name","gcb")
            run(IP,"link","set","gcb","netns",str(p.pid))
            run(IP,"addr","add","192.0.2.1/30","dev","gca")
            run(NFT,"-f","-",data='table inet gcfixture {\n chain input { type filter hook input priority 0; policy drop;\n iifname "gca" ip saddr 192.0.2.2 tcp dport 15432 accept\n }\n}\n')
            run(IP,"link","set","gca","up")
            assert {n for _,n in socket.if_nameindex()}=={"lo","gca"}
            assert subprocess.check_output([IP,"-j","route","show","default"],text=True,timeout=3,env=ENV).strip()=="[]"
            run("/usr/bin/nsenter","--net="+target,"--",IP,"addr","add","192.0.2.2/30","dev","gcb")
            run("/usr/bin/nsenter","--net="+target,"--",IP,"link","set","gcb","up")
            p.stdin.write("start\n");p.stdin.flush()
            assert p.stdout.readline().strip()==marker
            assert p.wait(timeout=3)==0
            print(marker)
        finally:
            if p.poll() is None:
                p.kill();p.wait(timeout=3)
if __name__=="__main__":
    if len(sys.argv)==3 and sys.argv[1]=="--peer":peer(sys.argv[2])
    elif len(sys.argv)==8 and sys.argv[1]=="--configure":configure(*sys.argv[2:])
    else:raise SystemExit("fixture-only entry")

#!/usr/bin/env python3
"""First-party ephemeral loopback TLS and scoped Unix forwarding fixture."""
import hashlib
import http.client
import json
import os
import pathlib
import select
import ssl
import subprocess
import sys
import tempfile
import time

def main():
    assert os.geteuid() != 0 and len(sys.argv) == 3 and sys.argv[1] == "--execute"
    gc = pathlib.Path(sys.argv[2])
    assert gc.is_absolute() and gc.resolve() == gc and gc.is_file()
    openssl = "/usr/bin/openssl"
    assert pathlib.Path(openssl).stat().st_uid == 0
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="gc-tls-preview-", dir="/tmp") as name:
        w = pathlib.Path(name)
        def run(*args):
            return subprocess.check_output([openssl, *args], cwd=w, stderr=subprocess.DEVNULL, timeout=10)
        run("req","-new","-x509","-newkey","ec","-pkeyopt","ec_paramgen_curve:prime256v1","-nodes","-keyout","ca.key","-out","ca.pem","-days","1","-subj","/CN=GC synthetic test CA","-addext","basicConstraints=critical,CA:TRUE","-addext","keyUsage=critical,keyCertSign,cRLSign")
        for i,kind in enumerate(("server","client","other")):
            run("req","-new","-newkey","ec","-pkeyopt","ec_paramgen_curve:prime256v1","-nodes","-keyout",kind+".key","-out",kind+".csr","-subj","/CN="+kind)
            ext=w/(kind+".ext")
            ext.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage="+("serverAuth\nsubjectAltName=IP:127.0.0.1\n" if kind=="server" else "clientAuth\n"))
            run("x509","-req","-in",kind+".csr","-CA","ca.pem","-CAkey","ca.key","-set_serial",str(i+10),"-days","1","-extfile",ext.name,"-out",kind+".pem")
        pin="sha256:"+hashlib.sha256(run("x509","-in","client.pem","-outform","DER")).hexdigest()
        xdg=w/"xdg";xdg.mkdir(mode=0o700)
        state=xdg/"goreecloud-containers";state.mkdir(mode=0o700)
        for name in ("locks","journal"):(state/name).mkdir(mode=0o700)
        sock=xdg/"api.sock"
        env={**os.environ,"XDG_RUNTIME_DIR":str(xdg)}
        with (w/"upstream.log").open("w") as log, subprocess.Popen([str(gc),"serve-local",str(sock),"--runtime","runc","--experimental"],env=env,stdout=log,stderr=log) as upstream:
            try:
                for _ in range(100):
                    if sock.is_socket():break
                    assert upstream.poll() is None
                    time.sleep(0.05)
                assert sock.is_socket()
                cmd=[str(gc),"serve-tls-preview",str(sock),str(w/"server.pem"),str(w/"server.key"),str(w/"ca.pem"),pin,"health,host-resources","0","--experimental"]
                with subprocess.Popen(cmd,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,env=env) as gateway:
                    try:
                        assert select.select([gateway.stdout],[],[],8)[0]
                        ready=json.loads(gateway.stdout.readline());assert ready["readOnly"] and not ready["identityIntegrationVerified"] and not ready["deploymentAuthorized"]
                        host,port=ready["listen"].split(":");assert host=="127.0.0.1"
                        port=int(port);assert 1024<=port<=65535
                        def request(cert,path="/v1/health",method="GET",headers=None):
                            context=ssl.create_default_context(cafile=str(w/"ca.pem"))
                            context.minimum_version=ssl.TLSVersion.TLSv1_3
                            if cert:context.load_cert_chain(str(w/(cert+".pem")),str(w/(cert+".key")))
                            conn=http.client.HTTPSConnection(host,port,context=context,timeout=5)
                            try:
                                conn.request(method,path,headers=headers or {})
                                r=conn.getresponse();return r.status,r.read(16385)
                            finally:conn.close()
                        for cert in (None,"other"):
                            try:request(cert)
                            except (ssl.SSLError,ConnectionResetError,BrokenPipeError,http.client.RemoteDisconnected):pass
                            else:raise AssertionError("unadmitted certificate accepted")
                        status,b=request("client");assert status==200 and json.loads(b)["apiVersion"]=="v1"
                        status,b=request("client","/v1/host-resources");r=json.loads(b)
                        assert status==200 and r["readOnly"] and r["logicalCPUCount"]>0 and r["memoryTotalBytes"]>0 and not r["deploymentAuthorized"]
                        for path,method,headers,status in (("/v1/journal","GET",{},403),("/v1/health","POST",{},400),("/v1/health?x=1","GET",{},400),("/v1/health","GET",{"Origin":"https://other.invalid"},400),("/v1/health","GET",{"Host":"other.invalid"},400)):
                            assert request("client",path,method,headers)[0]==status
                        print("ACTUAL_MTLS_SCOPE_AND_UPSTREAM_PASS",flush=True)
                    finally:
                        if gateway.poll() is None:gateway.terminate();gateway.wait(timeout=10)
                    assert gateway.returncode==0
                    import socket
                    with socket.socket() as conn:
                        conn.settimeout(2);assert conn.connect_ex((host,port))!=0
            finally:
                if upstream.poll() is None:upstream.terminate();upstream.wait(timeout=10)
            assert upstream.returncode==0
        assert not sock.exists()
    print("TLS_PREVIEW_CLEANUP_PASS")
if __name__=="__main__":
    main()

#!/usr/bin/env python3
"""Fixed synthetic rootless kernel network fixture, never an OCI deployment."""
import os
import pathlib
import socket
import subprocess
import sys

PYTHON = "/usr/bin/python3"
UNSHARE = "/usr/bin/unshare"
IP = "/usr/sbin/ip"
NFT = "/usr/sbin/nft"
NSENTER = "/usr/bin/nsenter"
SCRIPT = str(pathlib.Path(__file__).resolve())
MSG = b"goreecloud-private-fixture"
ADDR = "192.0.2.2"
ALLOW, DENY = 15432, 15433
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}

if not __debug__:
    raise SystemExit("fixture requires assertions enabled")

def recv_exact(sock, size):
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise AssertionError("unexpected end of synthetic response")
        data.extend(chunk)
    return bytes(data)

def ns(kind):
    return os.readlink("/proc/self/ns/" + kind)

def run(*args, data=None):
    subprocess.run(args, input=data, text=True, check=True, timeout=25 if args[0]==UNSHARE else 5, env=ENV)

def interface_names():
    return {name for _, name in socket.if_nameindex()}

def peer():
    assert os.geteuid() == 0 and interface_names() == {"lo"}
    print("PEER_NAMESPACE_READY", flush=True)
    assert sys.stdin.readline() == "start\n"
    with socket.socket() as allowed, socket.socket() as denied:
        for sock, port in ((allowed, ALLOW), (denied, DENY)):
            sock.bind((ADDR, port))
            sock.listen(1)
            sock.settimeout(8)
        print("PEER_LISTENERS_READY", flush=True)
        conn, _ = allowed.accept()
        with conn:
            conn.settimeout(2)
            assert recv_exact(conn, len(MSG)) == MSG
            conn.sendall(MSG)
        assert sys.stdin.readline() == "stop\n"

def isolated(parent_user, parent_net, caller):
    assert os.geteuid() == 0 and ns("user") != parent_user and ns("net") != parent_net
    assert pathlib.Path("/proc/self/uid_map").read_text().split() == ["0", caller, "1"]
    assert interface_names() == {"lo"}
    with subprocess.Popen([UNSHARE, "--net", "--", PYTHON, "-I", SCRIPT, "--peer"],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, env=ENV) as p:
        try:
            assert p.stdout.readline().strip() == "PEER_NAMESPACE_READY"
            target = "/proc/%d/ns/net" % p.pid
            peer_net = os.readlink(target)
            assert peer_net not in (parent_net, ns("net"))
            assert os.readlink("/proc/%d/ns/user" % p.pid) == ns("user")
            # Both endpoints originate in the new network namespace.
            # No host bridge, default gateway, DNS, or host interface.
            run(IP, "link", "add", "gca", "type", "veth", "peer", "name", "gcb")
            run(IP, "link", "set", "gcb", "netns", str(p.pid))
            run(IP, "addr", "add", "192.0.2.1/30", "dev", "gca")
            run(IP, "link", "set", "gca", "up")
            def inside(*cmd, data=None):
                assert os.readlink(target) == peer_net
                run(NSENTER, "--net=" + target, "--", *cmd, data=data)
            inside(IP, "addr", "add", ADDR + "/30", "dev", "gcb")
            inside(IP, "link", "set", "gcb", "up")
            # Only this peer's private namespace receives a fresh ruleset.
            # Deny all input except the exact source/interface/port tuple.
            inside(NFT, "-f", "-", data=
                   'table inet gcfixture {\n chain input { type filter hook input priority 0; policy drop;\n'
                   ' iifname "gcb" ip saddr 192.0.2.1 tcp dport 15432 accept\n }\n}\n')
            assert interface_names() == {"lo", "gca"}
            route = subprocess.check_output([IP, "-j", "route", "show", "default"], text=True, timeout=3, env=ENV)
            assert route.strip() == "[]"
            p.stdin.write("start\n"); p.stdin.flush()
            assert p.stdout.readline().strip() == "PEER_LISTENERS_READY"
            with socket.create_connection((ADDR, ALLOW), timeout=2) as s:
                s.sendall(MSG)
                assert recv_exact(s, len(MSG)) == MSG
            try:
                with socket.create_connection((ADDR, DENY), timeout=0.6):
                    raise AssertionError("denied TCP connection succeeded")
            except TimeoutError:
                pass
            p.stdin.write("stop\n"); p.stdin.flush()
            assert p.wait(timeout=4) == 0
            print("PRIVATE_VETH_TCP_ALLOW_AND_DENY_PASS", flush=True)
        finally:
            if p.poll() is None:
                p.kill()
                p.wait(timeout=3)

def main():
    if sys.argv[1:] == ["--execute"]:
        assert os.geteuid() != 0 and sys.platform == "linux"
        original = (ns("user"), ns("net"))
        run(UNSHARE, "--user", "--map-root-user", "--net", "--", PYTHON, "-I", SCRIPT,
            "--isolated", *original, str(os.geteuid()))
        assert original == (ns("user"), ns("net"))
        print("HOST_NAMESPACE_UNCHANGED_PASS")
    elif len(sys.argv) == 5 and sys.argv[1] == "--isolated":
        isolated(*sys.argv[2:])
    elif sys.argv[1:] == ["--peer"]:
        peer()
    else:
        raise SystemExit("usage: private-network-smoke.py --execute")

if __name__ == "__main__":
    main()

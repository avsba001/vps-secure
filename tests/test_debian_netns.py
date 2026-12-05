#!/usr/bin/python3
"""Debian integration test: run via `sudo unshare --net --fork python3 test_debian_netns.py HOST_NETNS`."""
import importlib.util
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('fixture', HERE / 'test_fwguard_nft.py')
fixture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixture)
f = fixture.f


def cli(*args):
    return f.cmd(*args)


def timer_entry():
    f.STATE_DIR = Path(sys.argv[2]); return f.main(['expire', sys.argv[3]])


def client_entry():
    failures = []
    for proto, src, dst, port, allow in [
        ('tcp', '192.0.2.2', '198.51.100.1', 22222, True),
        ('tcp', '203.0.113.2', '198.51.100.1', 22222, False),
        ('tcp', '198.51.100.2', '198.51.100.1', 22222, False),
        ('tcp', '203.0.113.200', '198.51.100.1', 22222, True),
        ('tcp', '203.0.113.2', '198.51.100.1', 443, True),
        ('tcp', '203.0.113.2', '198.51.100.1', 8080, False),
        ('tcp', '198.51.100.2', '198.51.100.1', 8080, True),
        ('tcp', '2001:db8:1::2', '2001:db8:100::1', 22222, True),
        ('tcp', '2001:db8:2::2', '2001:db8:100::1', 22222, False),
        ('tcp', '2001:db8:2::2', '2001:db8:100::1', 8080, False),
        # Wildcard echo socket uses the interface address selected by the reply route.
        ('udp', '203.0.113.2', '203.0.113.1', 9876, True),
    ]:
        af = socket.AF_INET6 if ':' in src else socket.AF_INET
        with socket.socket(af, socket.SOCK_STREAM if proto == 'tcp' else socket.SOCK_DGRAM) as s:
            s.settimeout(0.65)
            s.bind((src, 0))
            ok = False
            try:
                s.connect((dst, port))
                if proto == 'udp':
                    s.send(b'x')
                    ok = s.recv(1) == b'x'
                else:
                    ok = s.recv(1) == b'x'
            except TimeoutError:
                pass
            if ok != allow:
                failures.append((proto, src, port, allow, ok))
    if failures:
        raise RuntimeError(f'Traffic matrix failures: {failures}')
    print('PASS: 11 IPv4/IPv6 SSH, HTTPS, other TCP and UDP traffic cases')
    return 0


def traffic():
    import threading
    kid = subprocess.Popen(['unshare', '--net', 'sleep', '90'])
    try:
        active = Path(f'/proc/{kid.pid}/ns/net')
        for _ in range(60):
            if os.readlink(active) != os.readlink('/proc/self/ns/net'):
                break
            time.sleep(0.05)
        else:
            raise RuntimeError('second namespace was not isolated')
        prefix = ('nsenter', '--net=' + str(active))
        cli('ip','link','add','fw-s','type','veth','peer','name','fw-c')
        cli('ip','link','set','fw-c','netns',str(kid.pid))
        cli('ip','link','set','fw-s','up')
        cli(*prefix,'ip','link','set','fw-c','up')
        for address in ['198.51.100.1/24','192.0.2.1/24','203.0.113.1/24','2001:db8:100::1/64','2001:db8:1::1/64','2001:db8:2::1/64']:
            cli('ip','addr','add',address,'dev','fw-s',*(['nodad'] if ':' in address else []))
        for address in ['198.51.100.2/24','192.0.2.2/24','203.0.113.2/24','203.0.113.200/24','2001:db8:100::2/64','2001:db8:1::2/64','2001:db8:2::2/64']:
            cli(*prefix,'ip','addr','add',address,'dev','fw-c',*(['nodad'] if ':' in address else []))
        def echo(sock, is_tcp):
            while True:
                try:
                    if not is_tcp:
                        data, via = sock.recvfrom(128)
                        sock.sendto(data, via)
                    else:
                        conn, _ = sock.accept()
                        with conn:
                            conn.sendall(b'x')
                except OSError:
                    return
        for af in (socket.AF_INET, socket.AF_INET6):
            host = '0.0.0.0' if af == socket.AF_INET else '::'
            for is_tcp, port in [(True, 22222),(True,443),(True,8080),(False,9876)]:
                sock = socket.socket(af,socket.SOCK_STREAM if is_tcp else socket.SOCK_DGRAM)
                if af == socket.AF_INET6:
                    sock.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_V6ONLY,1)
                sock.bind((host,port))
                if is_tcp:
                    sock.listen()
                threading.Thread(target=echo,args=(sock,is_tcp),daemon=True).start()
        print(cli(*prefix, sys.executable, str(__file__), 'client').stdout.strip(), flush=True)
    finally:
        kid.terminate()
        kid.wait(timeout=5)


def lifecycle(host_ns):
    netns = f'/proc/{os.getpid()}/ns/net'
    if os.readlink(netns) == host_ns:
        raise RuntimeError('safety check: refusing to run on the host network')
    with tempfile.TemporaryDirectory(prefix='fwguard-state-', dir=HERE) as temp:
        f.STATE_DIR = Path(temp)
        original_cmd = f.cmd
        units = []
        # Keep actual nft, transient systemd timer and real script state/lock.
        # Do not install persistent services; place the expiration worker in this same isolated network.
        f.install_units = lambda: None
        def wrapped(*argv, **kw):
            if argv[0] == 'systemd-run':
                token = argv[-1]
                unit = 'fwguard-nft-integration-' + token
                units.append(unit)
                return original_cmd('systemd-run','--quiet','--unit='+unit,*[x for x in argv if x.startswith('--on-active') or x.startswith('--timer-property')],
                    '--property=NetworkNamespacePath='+netns,sys.executable,str(__file__),'timer',temp,token,**kw)
            return original_cmd(*argv, **kw)
        f.cmd = wrapped
        try:
            cli('nft','add','table','inet','fwguard_unrelated')
            original = fixture.slot(mode='province')
            original['config']['rollback'] = 30
            s = f.state()
            f.commit_apply(s, original)
            f.confirm(s)
            traffic()
            checked = f.digest(f.current_table())
            assert checked == s['good']['digest'], 'counter drift must not trigger repair'
            cli('nft','delete','table','inet',f.TABLE)
            f.repair(s)
            assert f.digest(f.current_table()) == checked, 'repair did not restore saved rule set'
            candidate = fixture.slot(mode='province', port=443)
            candidate['config']['rollback'] = 5  # Test-only override; CLI requires at least 30 seconds.
            f.commit_apply(s, candidate)
            assert f.state()['pending'], 'test candidate not recorded'
            limit = time.monotonic() + 16
            while f.state()['pending'] and time.monotonic() < limit:
                time.sleep(0.3)
            assert not f.state()['pending'], 'systemd expiry failed to clear pending state'
            assert f.digest(f.current_table()) == checked, 'systemd expiry did not restore working rule set'
            cli('nft','list','table','inet','fwguard_unrelated')
            print('PASS: kernel rule repair and actual transient systemd auto-rollback; unrelated table preserved', flush=True)
        finally:
            for unit in units:
                original_cmd('systemctl','stop',unit+'.timer',unit+'.service',check=False)


if __name__ == '__main__':
    if sys.argv[1] == 'timer':
        raise SystemExit(timer_entry())
    if sys.argv[1] == 'client':
        raise SystemExit(client_entry())
    lifecycle(sys.argv[1])

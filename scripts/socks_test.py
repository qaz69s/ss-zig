#!/usr/bin/env python3
"""SOCKS5 互通测试工具。

  socks_test.py udp-dns SOCKS_PORT [DNS_IP] [NAME]  # 经 SOCKS5 UDP ASSOCIATE 查询 A 记录
  socks_test.py echo-server TCP_PORT                # 本地 TCP 回显服务（前台）
  socks_test.py tcp-echo SOCKS_PORT TCP_PORT [MB]   # 上传随机数据并校验回显
"""
import os, random, socket, socketserver, struct, sys, threading


def socks5_handshake(sp):
    s = socket.create_connection(("127.0.0.1", sp), timeout=10)
    s.sendall(b"\x05\x01\x00")
    r = s.recv(2)
    assert r == b"\x05\x00", r
    return s


def recv_reply(s):
    h = b""
    while len(h) < 4:
        d = s.recv(4 - len(h))
        assert d, "eof in reply"
        h += d
    assert h[1] == 0, "socks reply %d" % h[1]
    atyp = h[3]
    if atyp == 1:
        n = 4
    elif atyp == 4:
        n = 16
    else:
        n = s.recv(1)[0]
    rest = b""
    while len(rest) < n + 2:
        rest += s.recv(n + 2 - len(rest))
    if atyp == 1:
        host = socket.inet_ntoa(rest[:4])
    elif atyp == 4:
        host = socket.inet_ntop(socket.AF_INET6, rest[:16])
    else:
        host = rest[:n].decode()
    return host, struct.unpack(">H", rest[n:n + 2])[0]


def dns_query(name):
    qid = random.randint(0, 65535)
    q = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    for part in name.split("."):
        q += bytes([len(part)]) + part.encode()
    q += b"\x00" + struct.pack(">HH", 1, 1)
    return qid, q


def udp_dns(sp, dns_ip="8.8.8.8", name="www.example.com"):
    ctl = socks5_handshake(sp)
    ctl.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
    host, port = recv_reply(ctl)
    if host in ("0.0.0.0", "::"):
        host = "127.0.0.1"
    fam = socket.AF_INET6 if ":" in host else socket.AF_INET
    u = socket.socket(fam, socket.SOCK_DGRAM)
    u.settimeout(3)
    for attempt in range(4):
        qid, q = dns_query(name)
        pkt = b"\x00\x00\x00\x01" + socket.inet_aton(dns_ip) + struct.pack(">H", 53) + q
        u.sendto(pkt, (host, port))
        try:
            while True:
                d, _ = u.recvfrom(65535)
                assert d[:3] == b"\x00\x00\x00", d[:3]
                atyp = d[3]
                off = 4 + (4 if atyp == 1 else 16 if atyp == 4 else 1 + d[4]) + 2
                resp = d[off:]
                rid, flags, qd, an = struct.unpack(">HHHH", resp[:8])
                if rid != qid:
                    continue
                rcode = flags & 0xF
                if rcode == 0 and an > 0:
                    print("udp-dns ok: %d answers (attempt %d)" % (an, attempt + 1))
                    ctl.close()
                    return True
                print("udp-dns bad response rcode=%d an=%d" % (rcode, an))
                break
        except socket.timeout:
            print("udp-dns timeout (attempt %d)" % (attempt + 1))
    ctl.close()
    return False


def echo_server(port):
    class H(socketserver.BaseRequestHandler):
        def handle(self):
            while True:
                d = self.request.recv(65536)
                if not d:
                    break
                self.request.sendall(d)

    class T(socketserver.ThreadingTCPServer):
        allow_reuse_address = True
        daemon_threads = True

    T(("127.0.0.1", port), H).serve_forever()


def tcp_echo(sp, tp, mb=4):
    data = os.urandom(int(mb * 1024 * 1024))
    s = socks5_handshake(sp)
    s.settimeout(30)
    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack(">H", tp))
    recv_reply(s)
    got = bytearray()

    def rd():
        while len(got) < len(data):
            d = s.recv(65536)
            if not d:
                break
            got.extend(d)

    t = threading.Thread(target=rd)
    t.start()
    s.sendall(data)
    t.join(60)
    s.close()
    ok = bytes(got) == data
    print("tcp-echo %s: %d/%d bytes" % ("ok" if ok else "FAIL", len(got), len(data)))
    return ok


if __name__ == "__main__":
    cmd = sys.argv[1]
    if cmd == "udp-dns":
        ok = udp_dns(int(sys.argv[2]), *(sys.argv[3:5]))
    elif cmd == "echo-server":
        echo_server(int(sys.argv[2]))
        ok = True
    elif cmd == "tcp-echo":
        ok = tcp_echo(int(sys.argv[2]), int(sys.argv[3]), float(sys.argv[4]) if len(sys.argv) > 4 else 4)
    else:
        sys.exit("unknown command")
    sys.exit(0 if ok else 1)

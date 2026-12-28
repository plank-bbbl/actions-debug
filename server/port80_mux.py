#!/usr/bin/env python3
"""TCP 80 mux: SSH (uptermd) vs HTTP (front door) on one port.

The Tencent security group only opens TCP 22/80 and 22 is sshd, so the
self-hosted uptermd relay shares port 80 with the HTTP front door.
SSH clients send their identification string ("SSH-2.0-...") immediately
on connect, HTTP clients send a request line; peek at the first bytes
and route accordingly:

  SSH-...  -> uptermd   (127.0.0.1:18085, PROXY protocol v2 header)
  anything -> front door (127.0.0.1:18084, PROXY protocol v1 line,
              parsed by api.py so client IPs / bans / X-Real-IP stay real)

Only the mux listens on 0.0.0.0:80; both backends are loopback-only.
"""
import socket
import struct
import sys
import threading
import time

LISTEN = ("0.0.0.0", 80)
SSH_BACKEND = ("127.0.0.1", 18085)
HTTP_BACKEND = ("127.0.0.1", 18084)
PEEK_TIMEOUT = 10
MAX_CONNS = 1024

sem = threading.Semaphore(MAX_CONNS)


def log(msg):
    print(f"{time.strftime('%H:%M:%S')} {msg}", flush=True)


def peek_prefix(conn):
    """Return up to 4 peeked bytes without consuming them."""
    conn.settimeout(PEEK_TIMEOUT)
    deadline = time.time() + PEEK_TIMEOUT
    data = b""
    while len(data) < 4 and time.time() < deadline:
        try:
            data = conn.recv(4, socket.MSG_PEEK)
        except (socket.timeout, TimeoutError):
            break
        if not data:
            break
        if len(data) < 4:
            time.sleep(0.05)
    return data


def proxy_v1(src, dst):
    return f"PROXY TCP4 {src[0]} {dst[0]} {src[1]} {dst[1]}\r\n".encode()


def proxy_v2(src, dst):
    # HAProxy PROXY protocol v2, TCP over IPv4.
    sig = b"\r\n\r\n\x00\r\nQUIT\n"
    body = socket.inet_aton(src[0]) + socket.inet_aton(dst[0])
    body += struct.pack("!HH", src[1], dst[1])
    return sig + bytes([0x21, 0x11]) + struct.pack("!H", len(body)) + body


def pump(src, dst):
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    try:
        dst.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass


def handle(conn, addr):
    with sem:
        try:
            prefix = peek_prefix(conn)
            if not prefix:
                return
            is_ssh = prefix.startswith(b"SSH-")
            backend = SSH_BACKEND if is_ssh else HTTP_BACKEND
            up = socket.create_connection(backend, timeout=10)
            try:
                dst = conn.getsockname()
                up.sendall(proxy_v2(addr, dst) if is_ssh else proxy_v1(addr, dst))
                conn.settimeout(None)
                up.settimeout(None)
                for s in (conn, up):
                    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                if is_ssh:
                    log(f"ssh {addr[0]}:{addr[1]} -> uptermd")
                t = threading.Thread(target=pump, args=(conn, up), daemon=True)
                t.start()
                pump(up, conn)
                t.join(timeout=5)
            finally:
                up.close()
        except OSError as e:
            log(f"error {addr}: {e}")
        finally:
            conn.close()


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(LISTEN)
    srv.listen(512)
    log(f"port80 mux on {LISTEN}, ssh->{SSH_BACKEND} http->{HTTP_BACKEND}")
    while True:
        conn, addr = srv.accept()
        threading.Thread(target=handle, args=(conn, addr), daemon=True).start()


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Lab probe. Prints one word result so tests can compare outputs.

  probe.py tcp HOST PORT [TIMEOUT]            -> "open <peer>" | "refused" | "timeout"
  probe.py udp HOST PORT [SIZE] [TIMEOUT]     -> "reply <peer> <len>" | "refused" | "timeout"
  probe.py hold HOST PORT SECONDS [SPORT]     -> "held N" | "cut after N" | "refused" | "timeout"
  probe.py tcpsport HOST PORT SPORT           -> like tcp, from a fixed source port
"""
import socket, sys, time

mode, host, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
n = None

def tcp_connect(timeout, sport=None):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if sport:
        s.bind(("0.0.0.0", sport))
    s.settimeout(timeout)
    s.connect((host, port))
    return s

try:
    if mode in ("tcp", "tcpsport"):
        sport = int(sys.argv[4]) if mode == "tcpsport" else None
        t = float(sys.argv[4]) if mode == "tcp" and len(sys.argv) > 4 else 2.0
        s = tcp_connect(t, sport)
        print("open", s.recv(200).decode().strip())
    elif mode == "udp":
        size = int(sys.argv[4]) if len(sys.argv) > 4 else 10
        t = float(sys.argv[5]) if len(sys.argv) > 5 else 2.0
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.IPPROTO_IP, 10, 0)  # IP_MTU_DISCOVER = DONT: allow fragmentation
        s.settimeout(t)
        s.connect((host, port))
        s.send(b"x" * size)
        print("reply", s.recv(65535).split(b"\n")[0].decode())
    elif mode == "hold":
        secs = float(sys.argv[4])
        s = tcp_connect(2.0)
        s.recv(200)
        n, end = 0, time.time() + secs
        while time.time() < end:
            s.sendall(b"x\n")
            s.settimeout(1.5)
            if not s.recv(10):
                print("cut after", n); sys.exit(0)
            n += 1
            time.sleep(0.2)
        print("held", n)
except ConnectionRefusedError:
    print("refused")
except (socket.timeout, TimeoutError):
    print(f"cut after {n}" if n is not None else "timeout")
except OSError as e:
    print(f"cut after {n}" if n is not None else f"error {e}")

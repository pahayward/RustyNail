#!/usr/bin/env python3
"""Lab helper: TCP and UDP servers that reply with the peer address they saw."""
import socket, sys, threading

def serve(c, a):
    try:
        c.sendall(f"{a[0]}\n".encode())
        # keep the connection open while the client sends (long-lived flow tests)
        c.settimeout(30)
        while c.recv(4096):
            c.sendall(b"ok\n")
    except OSError:
        pass
    finally:
        c.close()

def tcp(port):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port)); s.listen(512)
    while True:
        c, a = s.accept()
        threading.Thread(target=serve, args=(c, a), daemon=True).start()

def udp(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", port))
    while True:
        data, a = s.recvfrom(65535)
        reply = f"{a[0]} {len(data)}\n".encode()
        if len(data) > 2000:
            reply += data  # large replies are fragmented on the way back too
        s.sendto(reply, a)

ports = [int(p) for p in sys.argv[1:]] or [9000]
for p in ports:
    threading.Thread(target=tcp, args=(p,), daemon=True).start()
    threading.Thread(target=udp, args=(p + 1,), daemon=True).start()
threading.Event().wait()

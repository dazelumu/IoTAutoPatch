#!/usr/bin/env python3
"""Persistent serial-console bridge. Holds the QEMU unix serial socket open.
Commands: write lines into <W>/cmd.txt (one per line); output accumulates in <W>/console.log.
Stop: write __STOP__ into cmd.txt."""
import socket, sys, time, os
W = sys.argv[1]; SOCK = sys.argv[2]
CMD = os.path.join(W, 'cmd.txt'); LOG = os.path.join(W, 'console.log')
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.connect(SOCK); s.settimeout(0.3)
log = open(LOG, 'ab', 0)
off = 0
if os.path.exists(CMD): os.remove(CMD)
while True:
    try:
        d = s.recv(65536)
        if d: log.write(d)
    except socket.timeout:
        pass
    if os.path.exists(CMD):
        time.sleep(0.2)
        data = open(CMD, 'rb').read()
        if data:
            open(CMD, 'wb').write(b'')
            if b'__STOP__' in data: break
            if b'__CTRL_C__' in data:
                s.sendall(b'\x03'); time.sleep(0.5)
            for line in data.splitlines():
                if line.strip():
                    s.sendall(line.strip() + b'\n'); time.sleep(0.3)
    time.sleep(0.1)
s.close(); log.close()

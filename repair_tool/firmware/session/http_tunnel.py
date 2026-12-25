"""Session HTTP transport: pathname Unix socket relay.

Client bytes (tool side) are relayed verbatim to the daemon inside the
adapter's private network namespace. Every pipeline request is thereby
bound to exactly one session; no host TCP ports are opened.
"""
from __future__ import annotations

import selectors
import json
import socket
import struct
import threading
import time

TUNNEL_MAGIC = b"REPAIR-TUNNEL/1\n"
MAX_RESPONSE = 65536


def patch_l2tp_peer_reply(request_datagram: bytes, template_reply: bytes) -> bytes:
    """Patch tunnel_id and Nr in an L2TPv2 SCCRP reply from a captured SCCRQ."""
    if len(request_datagram) < 12 or len(template_reply) < 12:
        return template_reply
    if not (request_datagram[0] & 0x80) or (request_datagram[1] & 0x0F) != 2:
        return template_reply
    has_len = bool(request_datagram[0] & 0x40)
    has_seq = bool(request_datagram[0] & 0x08)
    offset = 2
    if has_len:
        offset += 2
    offset += 4  # tunnel_id + session_id
    peer_ns = 0
    if has_seq:
        if offset + 4 > len(request_datagram):
            return template_reply
        peer_ns = struct.unpack_from(">H", request_datagram, offset)[0]
        offset += 4
    assigned_tid = None
    pos = offset
    while pos + 6 <= len(request_datagram):
        flags_len = struct.unpack_from(">H", request_datagram, pos)[0]
        avp_len = flags_len & 0x03FF
        if avp_len < 6 or pos + avp_len > len(request_datagram):
            break
        vendor_id, attr_type = struct.unpack_from(">HH", request_datagram, pos + 2)
        if vendor_id == 0 and attr_type == 9 and avp_len >= 8:
            assigned_tid = struct.unpack_from(">H", request_datagram, pos + 6)[0]
            break
        pos += avp_len
    patched = bytearray(template_reply)
    if assigned_tid is not None:
        struct.pack_into(">H", patched, 4, assigned_tid)
    if has_seq:
        struct.pack_into(">H", patched, 10, (peer_ns + 1) & 0xFFFF)
    return bytes(patched)


def framed_delivery(client, connect_upstream, prefix, ports=None,
                    target=("127.0.0.1", 80)):
    """Keep transport metadata off the firmware's unmodified HTTP wire."""
    request = bytearray(prefix)
    deadline = time.monotonic() + 30
    while b"\n" not in request:
        client.settimeout(max(0.001, deadline - time.monotonic()))
        block = client.recv(4096)
        if not block or len(request) + len(block) > 512 * 1024:
            raise ValueError("Invalid framed request")
        request.extend(block)
    envelope = json.loads(request.split(b"\n", 1)[0])
    raw = bytes.fromhex(envelope["request_hex"])
    deadline = min(deadline, float(envelope["deadline"]))
    port = int(envelope.get("port", 0)) if isinstance(envelope.get("port", 0), int) else 0
    if envelope.get("transport") == "udp":
        response = bytearray()
        receive = "upstream_error"
        dst_ip = target[0] if isinstance(target, (tuple, list)) and target else "127.0.0.1"
        dst_port = port or (target[1] if isinstance(target, (tuple, list)) and len(target) > 1 else 1900)
        udp_mode = envelope.get("udp_mode")
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                if udp_mode == "l2tp_peer_reply":
                    udp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    udp.bind((dst_ip, dst_port))
                    udp.settimeout(min(5.0, max(0.2, deadline - time.monotonic())))
                    try:
                        datagram, peer_addr = udp.recvfrom(MAX_RESPONSE)
                        reply_bytes = patch_l2tp_peer_reply(datagram, raw)
                        udp.sendto(reply_bytes, peer_addr)
                        receive = "eof"
                        response.extend(
                            f"HTTP/1.1 200 OK\r\nContent-Length: {len(datagram)}\r\n\r\n".encode("ascii")
                            + datagram)
                    except socket.timeout:
                        receive = "timeout"
                else:
                    udp.settimeout(min(0.8, max(0.05, deadline - time.monotonic())))
                    udp.sendto(raw, (dst_ip, dst_port))
                    try:
                        datagram, _ = udp.recvfrom(MAX_RESPONSE)
                        receive = "eof"
                        if datagram.startswith(b"HTTP/"):
                            response.extend(datagram)
                        else:
                            response.extend(
                                f"HTTP/1.1 200 OK\r\nContent-Length: {len(datagram)}\r\n\r\n".encode("ascii")
                                + datagram)
                    except socket.timeout:
                        # Fire-and-forget UDP triggers such as SSDP M-SEARCH may
                        # dispatch an external CGI without echoing a UDP reply.
                        receive = "eof"
                        response.extend(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
        except OSError as exc:
            receive = "timeout" if isinstance(exc, TimeoutError) else "upstream_error"
        client.settimeout(1)
        client.sendall(json.dumps({"receive": receive,
                                   "response_hex": bytes(response[:MAX_RESPONSE]).hex()}).encode() + b"\n")
        return
    connect = connect_upstream
    if port and ports:
        connect = ports.get(port, connect)
    response = bytearray()
    receive = "upstream_error"
    try:
        upstream = connect()
        with upstream:
            upstream.settimeout(max(0.001, deadline - time.monotonic()))
            upstream.sendall(raw)
            # A complete request has been sent and every supported request
            # carries Connection: close. Half-closing our write side lets a
            # close-delimited HTTP/1.0 response prove EOF instead of being
            # reported as an ambiguous socket timeout after its final byte.
            try:
                upstream.shutdown(socket.SHUT_WR)
            except OSError:
                pass
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError()
                upstream.settimeout(remaining)
                block = upstream.recv(min(4096, MAX_RESPONSE + 1 - len(response)))
                if not block:
                    receive = "eof"
                    break
                response.extend(block)
                if len(response) > MAX_RESPONSE:
                    receive = "size_limit"
                    break
    except OSError as exc:
        receive = "timeout" if isinstance(exc, TimeoutError) else "upstream_error"
    client.settimeout(1)
    client.sendall(json.dumps({"receive": receive,
                               "response_hex": bytes(response[:MAX_RESPONSE]).hex()}).encode() + b"\n")


def relay(left, right, stopped):
    """Copy bytes between connected sockets until shutdown or end of stream."""
    selector = selectors.DefaultSelector()
    selector.register(left, selectors.EVENT_READ, right)
    selector.register(right, selectors.EVENT_READ, left)
    try:
        while not stopped.is_set():
            for key, _ in selector.select(timeout=0.5):
                block = key.fileobj.recv(65536)
                if not block:
                    selector.unregister(key.fileobj)
                    try:
                        key.data.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass
                    if not selector.get_map():
                        return
                    continue
                key.data.sendall(block)
    finally:
        selector.close()


class RelayServer:
    """Own the listener and worker threads for a local session relay."""
    def __init__(self, listener, connect_upstream, ports=None,
                 target=("127.0.0.1", 80)):
        self.listener = listener
        self.connect_upstream = connect_upstream
        self.ports = ports or {}
        self.target = target
        self.stopped = threading.Event()
        self.connections = set()
        self.lock = threading.Lock()

    def start(self):
        """Start listening and launch the accept loop."""
        self.listener.listen(32)
        self.listener.settimeout(0.5)
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self):
        """Accept client sockets while the relay is running."""
        while not self.stopped.is_set():
            try:
                client, _ = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self.handle, args=(client,), daemon=True).start()

    def handle(self, client):
        """Process a client connection and release its sockets on exit."""
        upstream = None
        try:
            client.settimeout(30)
            prefix = bytearray()
            while len(prefix) < len(TUNNEL_MAGIC):
                block = client.recv(len(TUNNEL_MAGIC) - len(prefix))
                if not block:
                    return
                prefix.extend(block)
                if not TUNNEL_MAGIC.startswith(prefix):
                    break
            if bytes(prefix) == TUNNEL_MAGIC:
                framed_delivery(
                    client, self.connect_upstream, b"", self.ports,
                    target=self.target)
                return
            upstream = self.connect_upstream()
            upstream.settimeout(30)
            upstream.sendall(prefix)
            with self.lock:
                self.connections.update((client, upstream))
            relay(client, upstream, self.stopped)
        except (OSError, ValueError, KeyError, TypeError):
            pass
        finally:
            with self.lock:
                self.connections.discard(client)
                if upstream:
                    self.connections.discard(upstream)
            client.close()
            if upstream:
                upstream.close()

    def close(self):
        """Signal shutdown, close the listener and join relay threads."""
        self.stopped.set()
        self.listener.close()
        self.thread.join(timeout=2)
        with self.lock:
            for connection in tuple(self.connections):
                try:
                    connection.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass


def isolated_http_tunnel(path, target=("127.0.0.1", 80), ports=None):
    """HTTP-over-Unix-socket server for this session.

    ``target`` is the guest-side address the relay connects to.  A daemon
    bound with SO_BINDTODEVICE to a vendor interface is only reachable on
    that interface's address, so the supervisor passes it explicitly.
    """
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(str(path))
    def connector(address):
        return lambda: socket.create_connection(address, timeout=3)

    server = RelayServer(
        listener, connector(target),
        {int(number): connector(address)
         for number, address in (ports or {}).items()},
        target=target)
    server.start()
    return server

"""
protocol.py  -  How messages travel over TCP
=============================================

Problem: TCP is a STREAM of bytes, not separate messages. If a client sends
"hello" and "bye" quickly, the other side may receive "hellobye" in one recv(),
or "hel" and "lobye". So we need our own framing:

    [ 4 bytes: length of the body ][ body ]

The body is JSON (a Python dict converted to text).

Layer 1 security: after the Diffie-Hellman handshake, every body is encrypted
with AES-256-CBC using the shared DH key:

    [ 4 bytes length ][ 16 bytes IV ][ AES ciphertext of the JSON ]

So someone sniffing the Wi-Fi (e.g. with Wireshark) sees only random bytes -
not even the usernames or the password at login.
"""

import json
import socket
import struct
import threading

import crypto_utils as cu

MAX_FRAME = 32 * 1024 * 1024  # 32 MB safety limit (an encrypted 3 MB image is about 5.5 MB)


def _recv_exact(sock, size):
    """Keep calling recv() until exactly `size` bytes arrive (or connection closes)."""
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            return None  # the other side closed the connection
        data += chunk
    return data


def send_frame(sock, body: bytes):
    sock.sendall(struct.pack("!I", len(body)) + body)


def recv_frame(sock):
    header = _recv_exact(sock, 4)
    if header is None:
        return None
    (length,) = struct.unpack("!I", header)
    if length > MAX_FRAME:
        raise ValueError("Frame too large")
    return _recv_exact(sock, length)


def send_plain(sock, obj: dict):
    """Only used for the Diffie-Hellman handshake (public values are not secret)."""
    send_frame(sock, json.dumps(obj).encode("utf-8"))


def recv_plain(sock):
    body = recv_frame(sock)
    return None if body is None else json.loads(body.decode("utf-8"))


class SecureChannel:
    """A TCP socket where every packet is AES-encrypted with the Diffie-Hellman key."""

    def __init__(self, sock, key: bytes):
        self.sock = sock
        self.key = key
        self._send_lock = threading.Lock()  # two threads must not write at the same time

    def send(self, obj: dict):
        data = json.dumps(obj).encode("utf-8")
        iv, ciphertext = cu.aes_encrypt(self.key, data)
        with self._send_lock:
            send_frame(self.sock, iv + ciphertext)

    def recv(self):
        body = recv_frame(self.sock)
        if body is None:
            return None
        iv, ciphertext = body[:16], body[16:]
        return json.loads(cu.aes_decrypt(self.key, iv, ciphertext).decode("utf-8"))

    def shutdown(self):
        """Polite goodbye: tells the other side 'I am leaving' and wakes up any
        thread waiting in recv() (it gets empty data, not an error). The thread
        that reads from this socket then closes it."""
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass  # already disconnected

    def close(self):
        self.shutdown()
        self.sock.close()


# ----------------------------- handshakes ---------------------------------

def client_handshake(sock) -> SecureChannel:
    """Client side of Diffie-Hellman."""
    a = cu.dh_generate_private()
    send_plain(sock, {"type": "dh", "public": cu.dh_public(a)})
    reply = recv_plain(sock)
    if not reply or reply.get("type") != "dh":
        raise ConnectionError("Handshake failed")
    return SecureChannel(sock, cu.dh_shared_key(a, int(reply["public"])))


def server_handshake(sock) -> SecureChannel:
    """Server side of Diffie-Hellman."""
    hello = recv_plain(sock)
    if not hello or hello.get("type") != "dh":
        raise ConnectionError("Handshake failed")
    b = cu.dh_generate_private()
    send_plain(sock, {"type": "dh", "public": cu.dh_public(b)})
    return SecureChannel(sock, cu.dh_shared_key(b, int(hello["public"])))

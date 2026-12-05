"""Wire protocol: framing, the authenticated handshake and the secure channel.

Handshake (both sides run the same code):

    1. Each side sends HELLO = MAGIC || ephemeral X25519 public key || identity Ed25519 public key
    2. Both build the same transcript: MAGIC || host HELLO keys || client HELLO keys
    3. Each side signs (its role || SHA-256(transcript)) with its identity key and sends the signature
    4. Each side checks the other's signature. A man-in-the-middle who swaps the
       ephemeral keys changes the transcript, so the signatures no longer verify.
    5. Session keys = HKDF-SHA256(X25519 shared secret, salt = transcript hash),
       split into one key per direction.

After the handshake every message is one AES-256-GCM ciphertext inside a
length-prefixed frame. Nonces are per-direction counters that are never
sent, so a replayed, dropped or reordered message fails to decrypt.
"""

import hashlib
import struct
import threading

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

MAGIC = b"e2ee-chat/v1"
KEY_LEN = 32
MAX_FRAME = 1 << 20  # 1 MiB; anything larger is refused

# Message types (first byte of every decrypted message)
TEXT = 1
FILE_START = 2
FILE_CHUNK = 3
FILE_END = 4
BYE = 5


class ProtocolError(Exception):
    """The peer sent something malformed or unauthenticated."""


class HandshakeError(ProtocolError):
    """The handshake failed, e.g. a bad signature."""


# ---------------------------------------------------------------- framing

def send_frame(sock, data: bytes) -> None:
    if len(data) > MAX_FRAME:
        raise ProtocolError("frame too large")
    sock.sendall(struct.pack(">I", len(data)) + data)


def recv_exact(sock, n: int) -> bytes:
    """TCP is a byte stream: one recv() can return part of a message or
    several messages glued together. Keep reading until we have n bytes."""
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed by peer")
        buf.extend(chunk)
    return bytes(buf)


def recv_frame(sock) -> bytes:
    (length,) = struct.unpack(">I", recv_exact(sock, 4))
    if length > MAX_FRAME:
        raise ProtocolError("frame too large")
    return recv_exact(sock, length)


# ---------------------------------------------------------- secure channel

class SecureChannel:
    """Encrypts and authenticates every message with AES-256-GCM."""

    def __init__(self, sock, send_key: bytes, recv_key: bytes):
        self._sock = sock
        self._send_aead = AESGCM(send_key)
        self._recv_aead = AESGCM(recv_key)
        self._send_counter = 0
        self._recv_counter = 0
        self._send_lock = threading.Lock()

    @staticmethod
    def _nonce(counter: int) -> bytes:
        return b"\x00" * 4 + counter.to_bytes(8, "big")

    def send(self, msg_type: int, payload: bytes = b"") -> None:
        with self._send_lock:
            nonce = self._nonce(self._send_counter)
            self._send_counter += 1
            ciphertext = self._send_aead.encrypt(nonce, bytes([msg_type]) + payload, None)
            send_frame(self._sock, ciphertext)

    def recv(self):
        ciphertext = recv_frame(self._sock)
        try:
            plaintext = self._recv_aead.decrypt(self._nonce(self._recv_counter), ciphertext, None)
        except InvalidTag:
            raise ProtocolError(
                "message failed authentication (tampered, replayed or out of order)"
            ) from None
        self._recv_counter += 1
        if not plaintext:
            raise ProtocolError("empty message")
        return plaintext[0], plaintext[1:]


# --------------------------------------------------------------- handshake

def handshake(sock, identity: Ed25519PrivateKey, role: str):
    """Run the authenticated key exchange.

    Returns (SecureChannel, peer identity public key bytes). The caller must
    still decide whether to trust that identity key (see identity.TrustStore).
    """
    if role not in ("host", "client"):
        raise ValueError("role must be 'host' or 'client'")
    peer_role = "client" if role == "host" else "host"

    ephemeral = X25519PrivateKey.generate()
    my_eph = ephemeral.public_key().public_bytes_raw()
    my_id = identity.public_key().public_bytes_raw()

    # 1. exchange HELLOs
    send_frame(sock, MAGIC + my_eph + my_id)
    hello = recv_frame(sock)
    if len(hello) != len(MAGIC) + 2 * KEY_LEN or not hello.startswith(MAGIC):
        raise HandshakeError("unexpected handshake message (wrong program or version?)")
    peer_eph = hello[len(MAGIC):len(MAGIC) + KEY_LEN]
    peer_id = hello[len(MAGIC) + KEY_LEN:]

    # 2. transcript, always in host-then-client order
    if role == "host":
        transcript = MAGIC + my_eph + my_id + peer_eph + peer_id
    else:
        transcript = MAGIC + peer_eph + peer_id + my_eph + my_id
    transcript_hash = hashlib.sha256(transcript).digest()

    # 3-4. sign our view, verify theirs. The role label stops a signature
    # from being reflected back at its sender.
    send_frame(sock, identity.sign(role.encode() + transcript_hash))
    peer_sig = recv_frame(sock)
    try:
        Ed25519PublicKey.from_public_bytes(peer_id).verify(
            peer_sig, peer_role.encode() + transcript_hash
        )
    except InvalidSignature:
        raise HandshakeError(
            "peer's handshake signature is invalid - possible man-in-the-middle"
        ) from None

    # 5. derive one key per direction
    shared = ephemeral.exchange(X25519PublicKey.from_public_bytes(peer_eph))
    okm = HKDF(
        algorithm=hashes.SHA256(),
        length=2 * KEY_LEN,
        salt=transcript_hash,
        info=b"e2ee-chat/v1 session keys",
    ).derive(shared)
    host_to_client, client_to_host = okm[:KEY_LEN], okm[KEY_LEN:]
    if role == "host":
        channel = SecureChannel(sock, host_to_client, client_to_host)
    else:
        channel = SecureChannel(sock, client_to_host, host_to_client)
    return channel, peer_id

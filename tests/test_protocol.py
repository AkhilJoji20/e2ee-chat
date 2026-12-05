import socket
import threading

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from chat import protocol as p
from chat.identity import TrustStore, fingerprint, load_or_create_identity
from chat.session import receive_loop, safe_filename, send_file, verify_peer


def run_both(host_fn, client_fn):
    """Run two functions on the two ends of a socket pair, return both results."""
    host_sock, client_sock = socket.socketpair()
    results = {}

    def wrap(name, fn, sock):
        try:
            results[name] = fn(sock)
        except Exception as e:  # collected and checked by the test
            results[name] = e

    t = threading.Thread(target=wrap, args=("host", host_fn, host_sock))
    t.start()
    wrap("client", client_fn, client_sock)
    t.join(timeout=5)
    return results["host"], results["client"], host_sock, client_sock


def connected_pair():
    host_id, client_id = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    host, client, hs, cs = run_both(
        lambda s: p.handshake(s, host_id, "host"),
        lambda s: p.handshake(s, client_id, "client"),
    )
    return host, client, host_id, client_id, hs, cs


def test_handshake_and_text_both_directions():
    (h_chan, h_peer), (c_chan, c_peer), host_id, client_id, _, _ = connected_pair()

    assert h_peer == client_id.public_key().public_bytes_raw()
    assert c_peer == host_id.public_key().public_bytes_raw()

    c_chan.send(p.TEXT, b"hello host")
    assert h_chan.recv() == (p.TEXT, b"hello host")
    h_chan.send(p.TEXT, "hi client 👋".encode())
    assert c_chan.recv() == (p.TEXT, "hi client 👋".encode())


def test_man_in_the_middle_swapping_keys_is_detected():
    """Mallory sits between client and host and replaces both ephemeral keys
    with her own. With the old unauthenticated Diffie-Hellman this attack
    worked; now the signatures cover the keys, so both sides abort."""
    client_side, mallory_c = socket.socketpair()
    mallory_h, host_side = socket.socketpair()
    host_id, client_id = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    results = {}

    def mallory():
        m = len(p.MAGIC)
        c_hello = p.recv_frame(mallory_c)
        fake_eph = X25519PrivateKey.generate().public_key().public_bytes_raw()
        p.send_frame(mallory_h, p.MAGIC + fake_eph + c_hello[m + 32:])
        h_hello = p.recv_frame(mallory_h)
        p.send_frame(mallory_c, p.MAGIC + fake_eph + h_hello[m + 32:])
        # pass the signatures through unchanged
        p.send_frame(mallory_h, p.recv_frame(mallory_c))
        p.send_frame(mallory_c, p.recv_frame(mallory_h))

    def side(name, sock, ident, role):
        try:
            results[name] = p.handshake(sock, ident, role)
        except Exception as e:
            results[name] = e

    threads = [
        threading.Thread(target=mallory),
        threading.Thread(target=side, args=("host", host_side, host_id, "host")),
        threading.Thread(target=side, args=("client", client_side, client_id, "client")),
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=5)

    assert isinstance(results["host"], p.HandshakeError)
    assert isinstance(results["client"], p.HandshakeError)


def test_mitm_with_own_identity_is_caught_by_trust_store(tmp_path):
    """If Mallory uses her own identity key, the signatures are valid but the
    fingerprint changes. The client's trust store refuses it."""
    store = TrustStore(tmp_path / "known.json")
    real_server = Ed25519PrivateKey.generate().public_key().public_bytes_raw()
    mallory = Ed25519PrivateKey.generate().public_key().public_bytes_raw()
    me = Ed25519PrivateKey.generate().public_key().public_bytes_raw()

    assert verify_peer(store, "10.0.0.5:9999", me, real_server, ask=lambda _: "y", say=lambda _: None)
    assert verify_peer(store, "10.0.0.5:9999", me, real_server, ask=lambda _: "n", say=lambda _: None)
    assert not verify_peer(store, "10.0.0.5:9999", me, mallory, ask=lambda _: "y", say=lambda _: None)


def test_replayed_message_is_rejected():
    (h_chan, _), (c_chan, _), *_ , hs, cs = connected_pair()
    # capture the raw frame by sending it through a spare socket pair
    spy_a, spy_b = socket.socketpair()
    c_chan._sock = spy_a
    c_chan.send(p.TEXT, b"pay 100 rupees")
    frame = p.recv_frame(spy_b)

    p.send_frame(cs, frame)
    assert h_chan.recv() == (p.TEXT, b"pay 100 rupees")
    p.send_frame(cs, frame)  # same frame again
    with pytest.raises(p.ProtocolError):
        h_chan.recv()


def test_tampered_message_is_rejected():
    (h_chan, _), (c_chan, _), *_ , hs, cs = connected_pair()
    spy_a, spy_b = socket.socketpair()
    c_chan._sock = spy_a
    c_chan.send(p.TEXT, b"hello")
    frame = bytearray(p.recv_frame(spy_b))
    frame[3] ^= 0x01  # flip one bit
    p.send_frame(cs, bytes(frame))
    with pytest.raises(p.ProtocolError):
        h_chan.recv()


def test_reflected_message_is_rejected():
    """Each direction has its own key, so a message can't be bounced back."""
    (h_chan, _), (c_chan, _), *_ , hs, cs = connected_pair()
    spy_a, spy_b = socket.socketpair()
    h_chan._sock = spy_a
    h_chan.send(p.TEXT, b"from host")
    frame = p.recv_frame(spy_b)
    p.send_frame(cs, frame)  # deliver the host's own message back to the host
    h_chan._sock = hs
    with pytest.raises(p.ProtocolError):
        h_chan.recv()


def test_file_transfer_is_encrypted_and_complete(tmp_path):
    (h_chan, _), (c_chan, _), *_ = connected_pair()
    src = tmp_path / "secret.bin"
    data = bytes(range(256)) * 1000  # 256 KB, several chunks
    src.write_bytes(data)
    downloads = tmp_path / "downloads"

    t = threading.Thread(target=receive_loop, args=(h_chan, downloads), kwargs={"say": lambda _: None})
    t.start()
    send_file(c_chan, src)
    c_chan.send(p.BYE)
    t.join(timeout=5)

    assert (downloads / "secret.bin").read_bytes() == data


def test_file_names_cannot_escape_downloads_folder():
    assert safe_filename("../../etc/passwd") == "passwd"
    assert safe_filename("..\\..\\Windows\\evil.dll") == "evil.dll"
    assert safe_filename("..") == "file"
    assert safe_filename("notes.txt") == "notes.txt"


def test_oversized_frame_is_refused():
    a, b = socket.socketpair()
    a.sendall((p.MAX_FRAME + 1).to_bytes(4, "big"))
    with pytest.raises(p.ProtocolError):
        p.recv_frame(b)


def test_identity_is_created_once_and_reloaded(tmp_path):
    path = tmp_path / "keys" / "id.pem"
    first = load_or_create_identity(path)
    second = load_or_create_identity(path)
    a = first.public_key().public_bytes_raw()
    assert a == second.public_key().public_bytes_raw()
    assert len(fingerprint(a).split()) == 8

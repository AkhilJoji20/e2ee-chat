"""Long-term identity keys, fingerprints and the trust store.

Each device has one Ed25519 identity key that stays the same across
sessions. It is used only to sign the handshake, so the other side can be
sure who it is talking to. The fingerprint is a short hash of the public
key that two people can compare over a call or in person.
"""

import hashlib
import json
import os
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def load_or_create_identity(path: Path) -> Ed25519PrivateKey:
    """Load this device's identity key, or create one on first run."""
    path = Path(path)
    if path.exists():
        key = serialization.load_pem_private_key(path.read_bytes(), password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError(f"{path} is not an Ed25519 private key")
        return key

    key = Ed25519PrivateKey.generate()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    try:
        os.chmod(path, 0o600)  # owner read/write only (no effect on Windows)
    except OSError:
        pass
    return key


def public_key_bytes(key: Ed25519PrivateKey) -> bytes:
    return key.public_key().public_bytes_raw()


def fingerprint(public_bytes: bytes) -> str:
    """First 128 bits of SHA-256(public key), shown in groups of 4."""
    digest = hashlib.sha256(public_bytes).hexdigest()[:32].upper()
    return " ".join(digest[i:i + 4] for i in range(0, 32, 4))


class TrustStore:
    """Remembers which identity keys we have decided to trust.

    The client stores keys by server address ("host:port"), the way SSH
    does with known_hosts. If a server's key ever changes, that is treated
    as a possible attack. The host stores trusted client keys without a
    label, because client addresses change all the time.
    """

    NEW, MATCH, MISMATCH = "new", "match", "mismatch"

    def __init__(self, path: Path):
        self.path = Path(path)
        self.peers = {}
        if self.path.exists():
            self.peers = json.loads(self.path.read_text()).get("peers", {})

    def status(self, label, public_bytes: bytes) -> str:
        key_hex = public_bytes.hex()
        if label is None:
            return self.MATCH if key_hex in self.peers.values() else self.NEW
        stored = self.peers.get(label)
        if stored is None:
            return self.NEW
        return self.MATCH if stored == key_hex else self.MISMATCH

    def trust(self, label, public_bytes: bytes) -> None:
        # re-read first so we don't overwrite entries saved by another process
        if self.path.exists():
            self.peers = json.loads(self.path.read_text()).get("peers", {})
        self.peers[label or fingerprint(public_bytes)] = public_bytes.hex()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps({"peers": self.peers}, indent=2))

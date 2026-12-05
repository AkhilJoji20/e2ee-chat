"""Connect to a host and start chatting.

    python client.py 192.168.1.5
    python client.py 192.168.1.5 --port 5000
"""

import argparse
import socket
from pathlib import Path

from chat.identity import TrustStore, load_or_create_identity, public_key_bytes
from chat.protocol import ProtocolError, handshake
from chat.session import run_chat, verify_peer


def main():
    parser = argparse.ArgumentParser(description="e2ee-chat client")
    parser.add_argument("host", help="the host's IP address, e.g. 192.168.1.5")
    parser.add_argument("--port", type=int, default=9999)
    parser.add_argument("--identity", default="keys/client_identity.pem")
    parser.add_argument("--trust-store", default="keys/known_peers.json")
    parser.add_argument("--downloads", default="downloads")
    args = parser.parse_args()

    identity = load_or_create_identity(Path(args.identity))
    store = TrustStore(Path(args.trust_store))

    print(f"Connecting to {args.host}:{args.port}...")
    try:
        sock = socket.create_connection((args.host, args.port), timeout=10)
        sock.settimeout(None)
    except OSError as e:
        print(f"Could not connect: {e}")
        return

    try:
        channel, peer_public = handshake(sock, identity, role="client")
    except (ProtocolError, ConnectionError) as e:
        print(f"Handshake failed: {e}")
        sock.close()
        return

    label = f"{args.host}:{args.port}"
    if not verify_peer(store, label, public_key_bytes(identity), peer_public):
        sock.close()
        return

    print("Secure channel established.")
    run_chat(channel, sock, Path(args.downloads))


if __name__ == "__main__":
    main()

"""Start the chat as the host and wait for one client to connect.

    python host.py              # listens on port 9999
    python host.py --port 5000
"""

import argparse
import socket
from pathlib import Path

from chat.identity import TrustStore, load_or_create_identity, public_key_bytes
from chat.protocol import ProtocolError, handshake
from chat.session import run_chat, verify_peer


def main():
    parser = argparse.ArgumentParser(description="e2ee-chat host")
    parser.add_argument("--bind", default="0.0.0.0", help="address to listen on")
    parser.add_argument("--port", type=int, default=9999)
    parser.add_argument("--identity", default="keys/host_identity.pem")
    parser.add_argument("--trust-store", default="keys/known_peers.json")
    parser.add_argument("--downloads", default="downloads")
    args = parser.parse_args()

    identity = load_or_create_identity(Path(args.identity))
    store = TrustStore(Path(args.trust_store))

    with socket.create_server((args.bind, args.port)) as server:
        print(f"Listening on port {args.port}. Waiting for a client...")
        sock, addr = server.accept()

    print(f"Connection from {addr[0]}:{addr[1]}")
    try:
        channel, peer_public = handshake(sock, identity, role="host")
    except (ProtocolError, ConnectionError) as e:
        print(f"Handshake failed: {e}")
        sock.close()
        return

    if not verify_peer(store, None, public_key_bytes(identity), peer_public):
        sock.close()
        return

    print("Secure channel established.")
    run_chat(channel, sock, Path(args.downloads))


if __name__ == "__main__":
    main()

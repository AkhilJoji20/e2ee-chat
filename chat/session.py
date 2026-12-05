"""The chat session: trust check, sending and receiving text and files."""

import json
import threading
from pathlib import Path

from . import protocol as p
from .identity import TrustStore, fingerprint

CHUNK_SIZE = 64 * 1024


# ------------------------------------------------------------- trust check

def verify_peer(store: TrustStore, label, my_public: bytes, peer_public: bytes,
                ask=input, say=print) -> bool:
    """Decide whether to trust the peer's identity key. Returns True to continue."""
    say(f"Your fingerprint:  {fingerprint(my_public)}")
    say(f"Peer fingerprint:  {fingerprint(peer_public)}")
    status = store.status(label, peer_public)

    if status == TrustStore.MATCH:
        say("Known peer: fingerprint matches the one you trusted before.")
        return True

    if status == TrustStore.MISMATCH:
        say("WARNING: this peer's identity key has CHANGED since last time.")
        say("Someone may be intercepting the connection. Aborting.")
        say(f"If the peer really did reset their keys, remove their entry from {store.path}.")
        return False

    say("New peer. Compare the fingerprints over a call or in person.")
    if ask("Do they match? Trust this peer? [y/N] ").strip().lower() == "y":
        store.trust(label, peer_public)
        return True
    return False


# ------------------------------------------------------------------- files

def safe_filename(name: str) -> str:
    """Keep only the last path part so a peer can't write outside downloads/."""
    base = name.replace("\\", "/").split("/")[-1].strip()
    return base if base not in ("", ".", "..") else "file"


def unique_path(folder: Path, name: str) -> Path:
    target = folder / name
    stem, suffix, n = target.stem, target.suffix, 1
    while target.exists():
        target = folder / f"{stem} ({n}){suffix}"
        n += 1
    return target


def send_file(channel: p.SecureChannel, path: Path) -> None:
    path = Path(path)
    size = path.stat().st_size
    channel.send(p.FILE_START, json.dumps({"name": path.name, "size": size}).encode())
    with path.open("rb") as f:
        while chunk := f.read(CHUNK_SIZE):
            channel.send(p.FILE_CHUNK, chunk)
    channel.send(p.FILE_END)


def receive_loop(channel: p.SecureChannel, downloads: Path, say=print) -> None:
    """Handle incoming messages until the peer says BYE or disconnects."""
    downloads = Path(downloads)
    incoming = None  # (file handle, path, expected size, bytes so far)
    try:
        while True:
            msg_type, payload = channel.recv()

            if msg_type == p.TEXT:
                say(f"peer> {payload.decode('utf-8', errors='replace')}")

            elif msg_type == p.FILE_START:
                if incoming:
                    raise p.ProtocolError("new file started before the last one finished")
                meta = json.loads(payload)
                downloads.mkdir(parents=True, exist_ok=True)
                target = unique_path(downloads, safe_filename(str(meta["name"])))
                incoming = [target.open("wb"), target, int(meta["size"]), 0]
                say(f"[file] receiving {target.name} ({incoming[2]} bytes)...")

            elif msg_type == p.FILE_CHUNK:
                if not incoming:
                    raise p.ProtocolError("file data without a file header")
                incoming[3] += len(payload)
                if incoming[3] > incoming[2]:
                    raise p.ProtocolError("peer sent more file data than announced")
                incoming[0].write(payload)

            elif msg_type == p.FILE_END:
                if not incoming:
                    raise p.ProtocolError("file end without a file header")
                handle, target, expected, got = incoming
                handle.close()
                incoming = None
                if got != expected:
                    raise p.ProtocolError(f"file incomplete: got {got} of {expected} bytes")
                say(f"[file] saved to {target}")

            elif msg_type == p.BYE:
                say("Peer left the chat.")
                return

            else:
                raise p.ProtocolError(f"unknown message type {msg_type}")

    except ConnectionError:
        say("Connection closed.")
    except p.ProtocolError as e:
        say(f"Security error: {e}. Closing the connection.")
    finally:
        if incoming:
            incoming[0].close()


# -------------------------------------------------------------- chat loop

HELP = "Type a message and press Enter. Commands: /send <file path>, /quit"


def run_chat(channel: p.SecureChannel, sock, downloads: Path) -> None:
    peer_gone = threading.Event()

    def receiver():
        receive_loop(channel, downloads)
        peer_gone.set()
        print("(press Enter to exit)")

    threading.Thread(target=receiver, daemon=True).start()
    print(HELP)

    try:
        while not peer_gone.is_set():
            line = input()
            if peer_gone.is_set():
                break
            if not line.strip():
                continue
            if line.strip() in ("/quit", "exit"):
                channel.send(p.BYE)
                break
            if line.startswith("/send "):
                path = Path(line[6:].strip().strip('"'))
                if not path.is_file():
                    print(f"[file] not found: {path}")
                    continue
                print(f"[file] sending {path.name}...")
                send_file(channel, path)
                print("[file] sent")
                continue
            channel.send(p.TEXT, line.encode("utf-8"))
    except (KeyboardInterrupt, EOFError):
        try:
            channel.send(p.BYE)
        except OSError:
            pass
    except OSError:
        print("Connection lost.")
    finally:
        sock.close()

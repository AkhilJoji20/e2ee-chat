# e2ee-chat 🔐

![tests](https://github.com/AkhilJoji20/e2ee-chat/actions/workflows/tests.yml/badge.svg)

A command-line chat between two devices, end-to-end encrypted, with file transfer. Built with Python's `cryptography` library for my Honours in Cryptography and Security.

The two sides agree on fresh keys with **X25519**, prove who they are with **Ed25519** signatures, and encrypt every message and file with **AES-256-GCM**. A man-in-the-middle can't swap the keys without being detected.

## Features

- Authenticated key exchange: ephemeral X25519 keys, with the whole handshake signed by each side's long-term Ed25519 identity key
- Fingerprint check on first contact (like Signal's safety numbers), then trust-on-first-use (like SSH's `known_hosts`)
- AES-256-GCM for all messages **and files**, with a separate key for each direction
- Replay, reorder and tamper protection through counter-based nonces
- Length-prefixed framing, so messages never get split or merged in transit
- Safe file receiving: file names are cleaned so a peer can't write outside `downloads/`
- Test suite that includes a simulated man-in-the-middle attack

## Quick start

```bash
pip install -r requirements.txt

# On the host machine
python host.py

# On the other machine (use the host's local IP from ipconfig / ip a)
python client.py 192.168.1.5
```

On first connection both sides show two fingerprints. Read them to each other over a call or in person. If they match, type `y`.

```
Your fingerprint:  2F16 EC32 DA81 EE91 62EA 1A3B 46DC 9A33
Peer fingerprint:  A8F1 0CA8 A909 7781 D092 7EBD D1CA 1997
New peer. Compare the fingerprints over a call or in person.
Do they match? Trust this peer? [y/N] y
Secure channel established.
```

In the chat:

| Command | What it does |
|---|---|
| any text | sends an encrypted message |
| `/send <path>` | sends an encrypted file (saved in the peer's `downloads/`) |
| `/quit` | leaves the chat |

To try it on one computer, run `python host.py` in one terminal and `python client.py 127.0.0.1` in another.

## How the handshake works

```mermaid
sequenceDiagram
    participant C as Client
    participant H as Host
    C->>H: HELLO: ephemeral X25519 key + Ed25519 identity key
    H->>C: HELLO: ephemeral X25519 key + Ed25519 identity key
    Note over C,H: both compute T = SHA-256(host keys ‖ client keys)
    C->>H: Sign("client" ‖ T)
    H->>C: Sign("host" ‖ T)
    Note over C,H: verify signature, check fingerprint
    Note over C,H: keys = HKDF(X25519 secret, salt = T) → one key per direction
    C-->>H: AES-256-GCM messages and files
```

1. Each side creates a new X25519 key pair for this session and sends the public half along with its long-term identity key.
2. Both build the same transcript of all four keys and hash it.
3. Each side signs the transcript hash with its identity key. The signature includes the signer's role, so it can't be bounced back.
4. Each side checks the other's signature. If someone replaced an ephemeral key on the way, the two transcripts differ and the signature fails.
5. The X25519 shared secret goes through HKDF-SHA256, salted with the transcript hash, giving one AES key for host → client and one for client → host.

Every message after that is `AES-GCM(key, nonce = counter, type ‖ data)` inside a 4-byte length-prefixed frame. The counter isn't sent: each side keeps its own. A replayed, dropped or reordered message decrypts with the wrong nonce and is rejected.

## Security model

**Protects against:**

- **Eavesdropping:** all messages and files are encrypted.
- **Man-in-the-middle key swapping:** the handshake is signed, so swapped keys break the signatures.
- **An attacker using their own identity key:** the fingerprint won't match the one you compared, and on later connections the client refuses a server whose key has changed.
- **Tampering, replay, reordering and reflection:** GCM authentication, counter nonces and per-direction keys.
- **Forward secrecy:** session keys come from throwaway X25519 keys, so a stolen identity key later can't decrypt past chats.

**Doesn't protect against:**

- **Skipping the fingerprint check.** If you type `y` without comparing on first contact, a man-in-the-middle could be trusted. The check only works if you actually do it.
- **A compromised device.** Identity keys are stored unencrypted in `keys/`. Anyone with access to that folder can impersonate you.
- **Traffic analysis.** Message sizes and timing are visible, and identity public keys are sent in the clear.
- **Group chat.** It's one host and one client at a time.

This is a learning project, not a replacement for Signal.

## Project structure

```
chat/
  identity.py   identity keys, fingerprints, trust store
  protocol.py   framing, handshake, encrypted channel
  session.py    trust prompt, chat loop, file transfer
host.py         run as host
client.py       run as client
tests/          pytest suite, including a MITM attack simulation
```

## Running the tests

```bash
pip install pytest
pytest -q
```

## What changed from v1

The first version used unauthenticated finite-field Diffie-Hellman, which a man-in-the-middle could break by swapping keys. It also sent files unencrypted and had no message framing. v2 rewrites the handshake and transport to fix all three.

## License

MIT

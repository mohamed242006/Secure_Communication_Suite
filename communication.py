"""
Internet Services Security Module
=================================

Applies all the other modules to protect data sent between two parties
(Alice and Bob) over an untrusted network.

Protocol used:

  1. Authentication  : each party logs in with a password (authentication.py).
  2. Keys            : each party has an RSA key pair (key_management.py).
  3. Key exchange    : Alice creates a random AES session key, encrypts it with
                       Bob's RSA PUBLIC key (RSA-OAEP) and sends it. Only Bob's
                       private key can recover it.
  4. Sending         : for every message Alice computes its SHA-256 hash, puts
                       the message and the hash together, and encrypts both with
                       AES-EAX (new nonce every time).
  5. Receiving       : Bob decrypts with the session key (the EAX tag is checked),
                       recomputes the SHA-256 hash and compares it with the one
                       that was sent.

The "network" is simulated by the Channel class inside one program: it simply
carries JSON packets from sender to receiver and lets us show what an
eavesdropper would see, or change a packet on purpose to show that tampering
is detected.
"""

import base64
import json
import os
import tempfile

import aes_module
import authentication
import hashing_module
import key_management


def _b64(data):
    return base64.b64encode(data).decode("ascii")


def _unb64(text):
    return base64.b64decode(text, validate=True)


# ---------------------------------------------------------------------------
# Packets (what is actually sent over the network)
# ---------------------------------------------------------------------------

def create_key_exchange_packet(sender, session_key, recipient_public_key):
    """Build a packet carrying an AES session key encrypted with RSA-OAEP."""
    encrypted_key = key_management.wrap_key(session_key, recipient_public_key)
    return json.dumps({
        "type": "key_exchange",
        "sender": sender,
        "encrypted_key": _b64(encrypted_key),
    })


def open_key_exchange_packet(packet, private_key):
    """Read a key-exchange packet and return (sender, session_key)."""
    try:
        data = json.loads(packet)
        encrypted_key = _unb64(data["encrypted_key"])
        sender = data["sender"]
    except (ValueError, KeyError, TypeError):
        raise ValueError("Malformed key exchange packet.")
    return sender, key_management.unwrap_key(encrypted_key, private_key)


def create_message_packet(sender, session_key, message):
    """
    Build an encrypted message packet.

    The SHA-256 hash of the message is placed next to the message and both are
    encrypted, so the hash is not visible to an eavesdropper.
    """
    payload = json.dumps({
        "message": message,
        "sha256": hashing_module.sha256_hash(message),
    })
    nonce, ciphertext, tag = aes_module.encrypt(session_key, payload)
    return json.dumps({
        "type": "message",
        "sender": sender,
        "nonce": _b64(nonce),
        "ciphertext": _b64(ciphertext),
        "tag": _b64(tag),
    })


def open_message_packet(packet, session_key):
    """
    Decrypt a message packet and check its integrity.

    Returns (sender, message, sha256_hash).
    Raises ValueError if the packet was modified (AES-EAX tag check fails)
    or if the SHA-256 hash does not match the message.
    """
    try:
        data = json.loads(packet)
        sender = data["sender"]
        nonce = _unb64(data["nonce"])
        ciphertext = _unb64(data["ciphertext"])
        tag = _unb64(data["tag"])
    except (ValueError, KeyError, TypeError):
        raise ValueError("Malformed message packet.")

    plaintext = aes_module.decrypt(session_key, nonce, ciphertext, tag)
    try:
        payload = json.loads(plaintext.decode("utf-8"))
        message, received_hash = payload["message"], payload["sha256"]
    except (ValueError, KeyError, TypeError):
        raise ValueError("Malformed message payload.")

    if not hashing_module.verify_integrity(message, received_hash):
        raise ValueError("Integrity check failed: SHA-256 hash does not match.")
    return sender, message, received_hash


# ---------------------------------------------------------------------------
# Simulated network and communication parties
# ---------------------------------------------------------------------------

class Channel:
    """A simple simulated network link: a list of packets in transit."""

    def __init__(self):
        self.packets = []

    def send(self, packet):
        self.packets.append(packet)

    def receive(self):
        if not self.packets:
            raise ValueError("No packet waiting on the channel.")
        return self.packets.pop(0)


class Party:
    """One side of the conversation (for example Alice or Bob)."""

    def __init__(self, username, users_file, keys_dir):
        self.username = username
        self.users_file = users_file
        self.keys_dir = keys_dir
        self.private_key = None
        self.public_key = None
        self.session_key = None

    def login(self, password):
        """Authenticate, then create the RSA keys if needed and unlock them."""
        if not authentication.login(self.username, password, self.users_file):
            raise ValueError(f"Authentication failed for '{self.username}'.")
        if not key_management.has_keys(self.username, self.keys_dir):
            key_management.generate_user_keys(self.username, password, self.keys_dir)
        self.private_key = key_management.load_private_key(self.username, password, self.keys_dir)
        self.public_key = key_management.load_public_key(self.username, self.keys_dir)

    def start_session(self, partner_name, channel):
        """Create a new AES session key and send it to the partner using RSA."""
        self.session_key = key_management.generate_aes_key()
        partner_public_key = key_management.load_public_key(partner_name, self.keys_dir)
        channel.send(create_key_exchange_packet(self.username, self.session_key, partner_public_key))

    def accept_session(self, channel):
        """Receive the AES session key sent by the partner."""
        sender, self.session_key = open_key_exchange_packet(channel.receive(), self.private_key)
        return sender

    def send_message(self, message, channel):
        if self.session_key is None:
            raise ValueError("No session key: exchange a key first.")
        channel.send(create_message_packet(self.username, self.session_key, message))

    def receive_message(self, channel):
        """Returns (sender, message, sha256_hash). Raises ValueError if tampered."""
        if self.session_key is None:
            raise ValueError("No session key: exchange a key first.")
        return open_message_packet(channel.receive(), self.session_key)


# ---------------------------------------------------------------------------
# Demonstration
# ---------------------------------------------------------------------------

def _tamper(packet):
    """Simulate an attacker flipping one bit of the ciphertext in transit."""
    data = json.loads(packet)
    ciphertext = bytearray(_unb64(data["ciphertext"]))
    ciphertext[0] ^= 0x01
    data["ciphertext"] = _b64(bytes(ciphertext))
    return json.dumps(data)


def run_demo(messages=None, show=print):
    """
    Run a full secure communication session between Alice and Bob.

    A temporary folder is used for the demo users and keys, so the real
    data/ and keys/ folders are not changed.
    Returns a dict with the results (used by the tests).
    """
    if messages is None:
        messages = ["Hello Bob, this is Alice.", "The meeting is at 10:00 in room 3."]
    results = {"received": [], "tampering_detected": False}

    with tempfile.TemporaryDirectory() as work_dir:
        users_file = os.path.join(work_dir, "users.json")
        keys_dir = os.path.join(work_dir, "keys")
        channel = Channel()

        show("\n=== Step 1: Registration and authentication ===")
        alice = Party("alice", users_file, keys_dir)
        bob = Party("bob", users_file, keys_dir)
        authentication.register_user("alice", "alice-password", users_file)
        authentication.register_user("bob", "bob-password", users_file)
        show("Registered users 'alice' and 'bob' (passwords stored as salted PBKDF2 hashes).")
        authentication_ok = authentication.login("alice", "wrong-password", users_file)
        show(f"Login attempt as alice with a wrong password -> {'accepted' if authentication_ok else 'rejected'}")

        show("\n=== Step 2: Key generation ===")
        alice.login("alice-password")
        bob.login("bob-password")
        show("Alice and Bob logged in successfully.")
        show("Each now has a 2048-bit RSA key pair; private keys are stored encrypted.")

        show("\n=== Step 3: AES key exchange using RSA-OAEP ===")
        alice.start_session("bob", channel)
        show(f"Alice created a random AES-256 session key: {alice.session_key.hex()}")
        show("Packet on the network (key encrypted with Bob's public key):")
        show("  " + channel.packets[0][:110] + "...")
        sender = bob.accept_session(channel)
        show(f"Bob decrypted the session key from '{sender}': {bob.session_key.hex()}")
        results["keys_match"] = alice.session_key == bob.session_key
        show(f"Both parties now share the same key: {results['keys_match']}")

        show("\n=== Step 4: Sending encrypted messages (AES-EAX + SHA-256) ===")
        for message in messages:
            alice.send_message(message, channel)
            show(f"Alice sends: {message!r}")
            show("  Eavesdropper sees: " + channel.packets[-1][:110] + "...")
            sender, received, digest = bob.receive_message(channel)
            results["received"].append(received)
            show(f"  Bob decrypts from '{sender}': {received!r}")
            show(f"  SHA-256 verified: {digest}")

        show("\n=== Step 5: Attacker modifies a message in transit ===")
        alice.send_message("Transfer 100 EGP to account 1234.", channel)
        channel.packets[-1] = _tamper(channel.packets[-1])
        show("One bit of the ciphertext was flipped on the network.")
        try:
            bob.receive_message(channel)
            show("Bob accepted the modified message (this should not happen).")
        except ValueError as error:
            results["tampering_detected"] = True
            show(f"Bob rejected the message: {error}")

        show("\nDemo finished. Temporary demo users and keys were deleted.")
    return results

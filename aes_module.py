"""
Block Cipher Module (AES)
=========================

Symmetric encryption using AES in EAX mode.

Why EAX?
  EAX is an *authenticated* encryption mode. Besides hiding the message
  (confidentiality), it produces a 16-byte authentication "tag". When we
  decrypt, the tag is checked: if even one bit of the ciphertext was changed,
  or the wrong key is used, decryption fails instead of returning garbage.

Nonce rule:
  Every call to encrypt() creates a NEW cipher object, so PyCryptodome picks
  a NEW random 16-byte nonce. A nonce is never reused with the same key.
"""

import base64
import threading

from Crypto.Cipher import AES

AES_KEY_SIZE = 32   # 32 bytes = AES-256
NONCE_SIZE = 16     # EAX default nonce length in PyCryptodome
TAG_SIZE = 16       # EAX authentication tag length


def _check_key(key):
    """Make sure the key is a valid AES key (16, 24 or 32 bytes)."""
    if not isinstance(key, bytes) or len(key) not in (16, 24, 32):
        raise ValueError("AES key must be 16, 24 or 32 bytes long.")


def encrypt(key, plaintext):
    """
    Encrypt plaintext with AES-EAX.

    plaintext can be bytes or str (str is encoded as UTF-8).
    Returns a tuple (nonce, ciphertext, tag). All three are needed to decrypt.
    """
    _check_key(key)
    if isinstance(plaintext, str):
        plaintext = plaintext.encode("utf-8")
    if not isinstance(plaintext, bytes):
        raise TypeError("Plaintext must be str or bytes.")

    cipher = AES.new(key, AES.MODE_EAX)          # new cipher -> new random nonce
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    return cipher.nonce, ciphertext, tag


def decrypt(key, nonce, ciphertext, tag):
    """
    Decrypt and verify an AES-EAX message.

    Returns the plaintext as bytes.
    Raises ValueError if the key is wrong or the data was modified.
    """
    _check_key(key)
    cipher = AES.new(key, AES.MODE_EAX, nonce=nonce)
    try:
        return cipher.decrypt_and_verify(ciphertext, tag)
    except ValueError:
        raise ValueError("Decryption failed: wrong key or the message was modified.")


def encrypt_to_text(key, message):
    """
    Encrypt a text message and return one printable Base64 string.

    Layout of the decoded bytes:  nonce (16) | tag (16) | ciphertext
    This makes it easy to copy/paste an encrypted message in the CLI.
    """
    nonce, ciphertext, tag = encrypt(key, message)
    return base64.b64encode(nonce + tag + ciphertext).decode("ascii")


def decrypt_from_text(key, token):
    """Reverse of encrypt_to_text(): returns the original text message."""
    try:
        raw = base64.b64decode(token.strip(), validate=True)
    except ValueError:
        raise ValueError("Invalid encrypted text: it is not valid Base64.")

    if len(raw) < NONCE_SIZE + TAG_SIZE:
        raise ValueError("Invalid encrypted text: it is too short.")

    nonce = raw[:NONCE_SIZE]
    tag = raw[NONCE_SIZE:NONCE_SIZE + TAG_SIZE]
    ciphertext = raw[NONCE_SIZE + TAG_SIZE:]
    return decrypt(key, nonce, ciphertext, tag).decode("utf-8")


class EncryptionWorker(threading.Thread):
    """
    Worker thread based on the skeleton code from the project specification.

    It takes plaintext messages from plaintext_queue, encrypts them with AES,
    and puts (nonce, ciphertext, tag) into ciphertext_queue.

    Differences from the skeleton (both needed for correctness):
      1. The key is passed in, because the receiver must know the same key
         (in our project it is exchanged using RSA).
      2. A new AES cipher is created for every message. The skeleton reused one
         cipher object, which would reuse the nonce (insecure), and PyCryptodome
         does not allow encrypting again after encrypt_and_digest() anyway.

    Put None into plaintext_queue to stop the worker. The worker then puts
    None into ciphertext_queue so the reader knows that all messages are done.
    """

    def __init__(self, plaintext_queue, ciphertext_queue, key):
        super().__init__()
        _check_key(key)
        self.plaintext_queue = plaintext_queue
        self.ciphertext_queue = ciphertext_queue
        self.key = key

    def run(self):
        while True:
            plaintext = self.plaintext_queue.get()
            if plaintext is None:
                self.ciphertext_queue.put(None)
                break
            nonce, ciphertext, tag = encrypt(self.key, plaintext)
            self.ciphertext_queue.put((nonce, ciphertext, tag))

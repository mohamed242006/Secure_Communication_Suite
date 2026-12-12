"""
Public Key Cryptosystem Module (RSA)
====================================

Asymmetric encryption using RSA with OAEP padding.

In this project RSA is used to share AES keys securely:
  - The receiver publishes their PUBLIC key.
  - The sender encrypts the (small) AES key with that public key.
  - Only the receiver, who owns the matching PRIVATE key, can decrypt it.

OAEP (Optimal Asymmetric Encryption Padding) adds randomness to every
encryption, so encrypting the same key twice gives different ciphertexts.
"Textbook" RSA without padding is not secure and is not used here.
"""

from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA

RSA_KEY_SIZE = 2048   # bits


def generate_rsa_keypair(bits=RSA_KEY_SIZE):
    """Generate a new RSA key pair. Returns (private_key, public_key)."""
    private_key = RSA.generate(bits)
    public_key = private_key.publickey()
    return private_key, public_key


def rsa_encrypt(public_key, data):
    """
    Encrypt a small piece of data (e.g. an AES key) with an RSA public key.

    With a 2048-bit key and OAEP-SHA256 the data can be at most 190 bytes,
    which is plenty for a 32-byte AES key.
    """
    cipher = PKCS1_OAEP.new(public_key, hashAlgo=SHA256)
    try:
        return cipher.encrypt(data)
    except ValueError:
        raise ValueError("Data is too long to be encrypted with this RSA key.")


def rsa_decrypt(private_key, ciphertext):
    """Decrypt RSA-OAEP ciphertext with the RSA private key."""
    if not private_key.has_private():
        raise ValueError("A private key is required for decryption.")
    cipher = PKCS1_OAEP.new(private_key, hashAlgo=SHA256)
    try:
        return cipher.decrypt(ciphertext)
    except ValueError:
        raise ValueError("RSA decryption failed: wrong private key or corrupted data.")


def export_public_key(public_key):
    """Convert a public key to PEM bytes (safe to share with anyone)."""
    return public_key.export_key(format="PEM")


def import_public_key(pem_data):
    """Load a public key from PEM bytes/str."""
    try:
        return RSA.import_key(pem_data)
    except (ValueError, IndexError, TypeError):
        raise ValueError("Invalid RSA public key.")

"""
Key Management Module
=====================

Generation, storage, loading and distribution of cryptographic keys.

Files kept in the keys/ folder for a user called <user>:

  <user>_public.pem    RSA public key (plain PEM, safe to share).
  <user>_private.pem   RSA private key, ENCRYPTED with the user's password
                       (PKCS#8, PBKDF2-HMAC-SHA256 + AES-256-CBC).
  <user>_aes.bin       The user's AES key, ENCRYPTED ("wrapped") with the
                       user's own RSA public key, so it is never on disk
                       in plain form.
  <sender>_to_<recipient>.bin
                       An AES key that <sender> shared with <recipient>,
                       wrapped with <recipient>'s RSA public key. Only the
                       recipient's private key can unwrap it.

Basic security practices used:
  - Keys come from a cryptographically secure random generator
    (Crypto.Random.get_random_bytes / RSA.generate).
  - No secret key is stored unencrypted.
  - Private key files are created with permissions 600 (owner only),
    where the operating system supports it.
"""

import os

from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes

import rsa_module
from aes_module import AES_KEY_SIZE

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
KEYS_DIR = os.path.join(BASE_DIR, "keys")

# Algorithm used to encrypt the private key file with the user's password.
PRIVATE_KEY_PROTECTION = "PBKDF2WithHMAC-SHA256AndAES256-CBC"


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

def _path(keys_dir, filename):
    return os.path.join(keys_dir, filename)


def _write_file(path, data, private=False):
    """Write bytes to a file. Private files get owner-only permissions."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(data)
    if private:
        os.chmod(path, 0o600)


def _read_file(path, description):
    if not os.path.exists(path):
        raise FileNotFoundError(f"{description} not found ({os.path.basename(path)}).")
    with open(path, "rb") as f:
        return f.read()


# ---------------------------------------------------------------------------
# Key generation
# ---------------------------------------------------------------------------

def generate_aes_key(size=AES_KEY_SIZE):
    """Generate a random AES key (default 32 bytes = AES-256)."""
    if size not in (16, 24, 32):
        raise ValueError("AES key size must be 16, 24 or 32 bytes.")
    return get_random_bytes(size)


def generate_user_keys(username, password, keys_dir=KEYS_DIR):
    """
    Create a full key set for a user and store it:
      - a new RSA key pair (private key protected by the password),
      - a new AES key (wrapped with the new RSA public key).
    Existing keys of this user are replaced.
    Returns (private_key, public_key, aes_key).
    """
    private_key, public_key = rsa_module.generate_rsa_keypair()
    save_private_key(username, private_key, password, keys_dir)
    save_public_key(username, public_key, keys_dir)

    aes_key = generate_aes_key()
    save_aes_key(username, aes_key, public_key, keys_dir)
    return private_key, public_key, aes_key


def has_keys(username, keys_dir=KEYS_DIR):
    """True if the user already has an RSA key pair and an AES key stored."""
    return all(
        os.path.exists(_path(keys_dir, f"{username}{suffix}"))
        for suffix in ("_private.pem", "_public.pem", "_aes.bin")
    )


# ---------------------------------------------------------------------------
# RSA key storage
# ---------------------------------------------------------------------------

def save_private_key(username, private_key, password, keys_dir=KEYS_DIR):
    """Store the RSA private key encrypted with the user's password."""
    pem = private_key.export_key(
        format="PEM",
        passphrase=password,
        pkcs=8,
        protection=PRIVATE_KEY_PROTECTION,
    )
    _write_file(_path(keys_dir, f"{username}_private.pem"), pem, private=True)


def load_private_key(username, password, keys_dir=KEYS_DIR):
    """Load and decrypt the user's RSA private key. Raises ValueError on a wrong password."""
    pem = _read_file(_path(keys_dir, f"{username}_private.pem"), "Private key")
    try:
        return RSA.import_key(pem, passphrase=password)
    except ValueError:
        raise ValueError("Could not unlock the private key: wrong password or corrupted file.")


def save_public_key(username, public_key, keys_dir=KEYS_DIR):
    """Store the RSA public key as plain PEM (public keys are not secret)."""
    pem = rsa_module.export_public_key(public_key)
    _write_file(_path(keys_dir, f"{username}_public.pem"), pem)


def load_public_key(username, keys_dir=KEYS_DIR):
    """Load a user's RSA public key."""
    pem = _read_file(_path(keys_dir, f"{username}_public.pem"), f"Public key of '{username}'")
    return rsa_module.import_public_key(pem)


# ---------------------------------------------------------------------------
# AES key storage (wrapped with RSA)
# ---------------------------------------------------------------------------

def wrap_key(aes_key, public_key):
    """Encrypt an AES key with an RSA public key (RSA-OAEP)."""
    return rsa_module.rsa_encrypt(public_key, aes_key)


def unwrap_key(wrapped_key, private_key):
    """Decrypt an RSA-wrapped AES key with the RSA private key."""
    aes_key = rsa_module.rsa_decrypt(private_key, wrapped_key)
    if len(aes_key) not in (16, 24, 32):
        raise ValueError("The unwrapped data is not a valid AES key.")
    return aes_key


def save_aes_key(username, aes_key, public_key, keys_dir=KEYS_DIR):
    """Store the user's AES key, wrapped with the user's own RSA public key."""
    _write_file(_path(keys_dir, f"{username}_aes.bin"), wrap_key(aes_key, public_key), private=True)


def load_aes_key(username, private_key, keys_dir=KEYS_DIR):
    """Load the user's AES key and unwrap it with the user's RSA private key."""
    wrapped = _read_file(_path(keys_dir, f"{username}_aes.bin"), "AES key")
    return unwrap_key(wrapped, private_key)


# ---------------------------------------------------------------------------
# Key distribution between users
# ---------------------------------------------------------------------------

def share_aes_key(sender, recipient, aes_key, keys_dir=KEYS_DIR):
    """
    Send an AES key from sender to recipient.

    The key is encrypted with the RECIPIENT's public key and saved as
    <sender>_to_<recipient>.bin. Anyone can read this file, but only the
    recipient's private key can decrypt it.
    Returns the wrapped key bytes.
    """
    recipient_public_key = load_public_key(recipient, keys_dir)
    wrapped = wrap_key(aes_key, recipient_public_key)
    _write_file(_path(keys_dir, f"{sender}_to_{recipient}.bin"), wrapped)
    return wrapped


def receive_aes_key(sender, recipient, recipient_private_key, keys_dir=KEYS_DIR):
    """Read the key file shared by sender and unwrap it with the recipient's private key."""
    wrapped = _read_file(
        _path(keys_dir, f"{sender}_to_{recipient}.bin"),
        f"Shared key from '{sender}'",
    )
    return unwrap_key(wrapped, recipient_private_key)

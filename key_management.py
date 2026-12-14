import os

from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes

import rsa_module
from aes_module import AES_KEY_SIZE

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
KEYS_DIR = os.path.join(BASE_DIR, "keys")

# Algorithm used to encrypt the private key file with the user's password.
PRIVATE_KEY_PROTECTION = "PBKDF2WithHMAC-SHA256AndAES256-CBC"



# Small helpers


def _path(keys_dir, filename):
    return os.path.join(keys_dir, filename)


def _write_file(path, data, private=False):
    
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



# Key generation

def generate_aes_key(size=AES_KEY_SIZE):
    #Generate a random AES key (default 32 bytes = AES-256).
    if size not in (16, 24, 32):
        raise ValueError("AES key size must be 16, 24 or 32 bytes.")
    return get_random_bytes(size)


def generate_user_keys(username, password, keys_dir=KEYS_DIR):
    
    private_key, public_key = rsa_module.generate_rsa_keypair()
    save_private_key(username, private_key, password, keys_dir)
    save_public_key(username, public_key, keys_dir)

    aes_key = generate_aes_key()
    save_aes_key(username, aes_key, public_key, keys_dir)
    return private_key, public_key, aes_key


def has_keys(username, keys_dir=KEYS_DIR):

    return all(
        os.path.exists(_path(keys_dir, f"{username}{suffix}"))
        for suffix in ("_private.pem", "_public.pem", "_aes.bin")
    )



# RSA key storage


def save_private_key(username, private_key, password, keys_dir=KEYS_DIR):
   
    pem = private_key.export_key(
        format="PEM",
        passphrase=password,
        pkcs=8,
        protection=PRIVATE_KEY_PROTECTION,
    )
    _write_file(_path(keys_dir, f"{username}_private.pem"), pem, private=True)


def load_private_key(username, password, keys_dir=KEYS_DIR):
   
    pem = _read_file(_path(keys_dir, f"{username}_private.pem"), "Private key")
    try:
        return RSA.import_key(pem, passphrase=password)
    except ValueError:
        raise ValueError("Could not unlock the private key: wrong password or corrupted file.")


def save_public_key(username, public_key, keys_dir=KEYS_DIR):

    pem = rsa_module.export_public_key(public_key)
    _write_file(_path(keys_dir, f"{username}_public.pem"), pem)


def load_public_key(username, keys_dir=KEYS_DIR):

    pem = _read_file(_path(keys_dir, f"{username}_public.pem"), f"Public key of '{username}'")
    return rsa_module.import_public_key(pem)



# AES key storage (wrapped with RSA)


def wrap_key(aes_key, public_key):
    #Encrypt an AES key with an RSA public key (RSA-OAEP).
    return rsa_module.rsa_encrypt(public_key, aes_key)


def unwrap_key(wrapped_key, private_key):
 #  Decrypt an RSA-wrapped AES key with the RSA private key.
    aes_key = rsa_module.rsa_decrypt(private_key, wrapped_key)
    if len(aes_key) not in (16, 24, 32):
        raise ValueError("The unwrapped data is not a valid AES key.")
    return aes_key


def save_aes_key(username, aes_key, public_key, keys_dir=KEYS_DIR):
  # Store the user's AES key, wrapped with the user's own RSA public key.
    _write_file(_path(keys_dir, f"{username}_aes.bin"), wrap_key(aes_key, public_key), private=True)


def load_aes_key(username, private_key, keys_dir=KEYS_DIR):
    #Load the user's AES key and unwrap it with the user's RSA private key.
    wrapped = _read_file(_path(keys_dir, f"{username}_aes.bin"), "AES key")
    return unwrap_key(wrapped, private_key)


# Key distribution between users

def share_aes_key(sender, recipient, aes_key, keys_dir=KEYS_DIR):
   
    recipient_public_key = load_public_key(recipient, keys_dir)
    wrapped = wrap_key(aes_key, recipient_public_key)
    _write_file(_path(keys_dir, f"{sender}_to_{recipient}.bin"), wrapped)
    return wrapped


def receive_aes_key(sender, recipient, recipient_private_key, keys_dir=KEYS_DIR):
  
    wrapped = _read_file(
        _path(keys_dir, f"{sender}_to_{recipient}.bin"),
        f"Shared key from '{sender}'",
    )
    return unwrap_key(wrapped, recipient_private_key)

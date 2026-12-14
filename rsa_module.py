from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA

RSA_KEY_SIZE = 2048   # bits


def generate_rsa_keypair(bits=RSA_KEY_SIZE):
    #Generate a new RSA key pair. Returns (private_key, public_key).
    private_key = RSA.generate(bits)
    public_key = private_key.publickey()
    return private_key, public_key


def rsa_encrypt(public_key, data):
 
    cipher = PKCS1_OAEP.new(public_key, hashAlgo=SHA256)
    try:
        return cipher.encrypt(data)
    except ValueError:
        raise ValueError("Data is too long to be encrypted with this RSA key.")


def rsa_decrypt(private_key, ciphertext):
#    Decrypt RSA-OAEP ciphertext with the RSA private key.
    if not private_key.has_private():
        raise ValueError("A private key is required for decryption.")
    cipher = PKCS1_OAEP.new(private_key, hashAlgo=SHA256)
    try:
        return cipher.decrypt(ciphertext)
    except ValueError:
        raise ValueError("RSA decryption failed: wrong private key or corrupted data.")


def export_public_key(public_key):
 #   Convert a public key to PEM bytes (safe to share with anyone).
    return public_key.export_key(format="PEM")


def import_public_key(pem_data):
    #Load a public key from PEM bytes/str.
    try:
        return RSA.import_key(pem_data)
    except (ValueError, IndexError, TypeError):
        raise ValueError("Invalid RSA public key.")

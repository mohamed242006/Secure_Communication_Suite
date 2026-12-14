import base64
import threading

from Crypto.Cipher import AES

AES_KEY_SIZE = 32   # 32 bytes = AES-256
NONCE_SIZE = 16     # EAX default nonce length in PyCryptodome
TAG_SIZE = 16       # EAX authentication tag length


def _check_key(key):
    #Make sure the key is a valid AES key (16, 24 or 32 bytes).
    if not isinstance(key, bytes) or len(key) not in (16, 24, 32):
        raise ValueError("AES key must be 16, 24 or 32 bytes long.")


def encrypt(key, plaintext):
    
    _check_key(key)
    if isinstance(plaintext, str):
        plaintext = plaintext.encode("utf-8")
    if not isinstance(plaintext, bytes):
        raise TypeError("Plaintext must be str or bytes.")

    cipher = AES.new(key, AES.MODE_EAX)          # new cipher -> new random nonce
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    return cipher.nonce, ciphertext, tag


def decrypt(key, nonce, ciphertext, tag):
  
    _check_key(key)
    cipher = AES.new(key, AES.MODE_EAX, nonce=nonce)
    try:
        return cipher.decrypt_and_verify(ciphertext, tag)
    except ValueError:
        raise ValueError("Decryption failed: wrong key or the message was modified.")


def encrypt_to_text(key, message):
   
    nonce, ciphertext, tag = encrypt(key, message)
    return base64.b64encode(nonce + tag + ciphertext).decode("ascii")


def decrypt_from_text(key, token):
   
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

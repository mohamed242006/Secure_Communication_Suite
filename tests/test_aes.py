"""Tests for the Block Cipher Module (AES-EAX)."""
import os
import queue
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import aes_module
from key_management import generate_aes_key


class TestAES(unittest.TestCase):
    def setUp(self):
        self.key = generate_aes_key()

    def test_encrypt_decrypt_roundtrip(self):
        nonce, ciphertext, tag = aes_module.encrypt(self.key, "Secret message")
        self.assertNotEqual(ciphertext, b"Secret message")
        self.assertEqual(aes_module.decrypt(self.key, nonce, ciphertext, tag), b"Secret message")

    def test_text_roundtrip(self):
        token = aes_module.encrypt_to_text(self.key, "Hello, World!")
        self.assertEqual(aes_module.decrypt_from_text(self.key, token), "Hello, World!")

    def test_new_nonce_every_time(self):
        nonce1, ct1, _ = aes_module.encrypt(self.key, "same text")
        nonce2, ct2, _ = aes_module.encrypt(self.key, "same text")
        self.assertNotEqual(nonce1, nonce2)
        self.assertNotEqual(ct1, ct2)

    def test_wrong_key_fails(self):
        nonce, ciphertext, tag = aes_module.encrypt(self.key, "data")
        with self.assertRaises(ValueError):
            aes_module.decrypt(generate_aes_key(), nonce, ciphertext, tag)

    def test_modified_ciphertext_fails(self):
        nonce, ciphertext, tag = aes_module.encrypt(self.key, "data")
        modified = bytes([ciphertext[0] ^ 1]) + ciphertext[1:]
        with self.assertRaises(ValueError):
            aes_module.decrypt(self.key, nonce, modified, tag)

    def test_invalid_key_length(self):
        with self.assertRaises(ValueError):
            aes_module.encrypt(b"short", "data")

    def test_invalid_text_input(self):
        with self.assertRaises(ValueError):
            aes_module.decrypt_from_text(self.key, "not base64 !!!")
        with self.assertRaises(ValueError):
            aes_module.decrypt_from_text(self.key, "YWJj")  # valid Base64 but too short

    def test_encryption_worker_thread(self):
        plaintext_queue, ciphertext_queue = queue.Queue(), queue.Queue()
        worker = aes_module.EncryptionWorker(plaintext_queue, ciphertext_queue, self.key)
        worker.start()
        for msg in [b"one", b"two", b"three"]:
            plaintext_queue.put(msg)
        plaintext_queue.put(None)
        worker.join(timeout=5)

        results = []
        while (item := ciphertext_queue.get()) is not None:
            results.append(aes_module.decrypt(self.key, *item))
        self.assertEqual(results, [b"one", b"two", b"three"])


if __name__ == "__main__":
    unittest.main()

"""Tests for the Public Key Cryptosystem Module (RSA-OAEP)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import rsa_module
from key_management import generate_aes_key


class TestRSA(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.private_key, cls.public_key = rsa_module.generate_rsa_keypair()

    def test_key_generation(self):
        self.assertEqual(self.private_key.size_in_bits(), 2048)
        self.assertTrue(self.private_key.has_private())
        self.assertFalse(self.public_key.has_private())

    def test_encrypt_decrypt_aes_key(self):
        aes_key = generate_aes_key()
        encrypted = rsa_module.rsa_encrypt(self.public_key, aes_key)
        self.assertNotEqual(encrypted, aes_key)
        self.assertEqual(rsa_module.rsa_decrypt(self.private_key, encrypted), aes_key)

    def test_oaep_is_randomized(self):
        aes_key = generate_aes_key()
        self.assertNotEqual(rsa_module.rsa_encrypt(self.public_key, aes_key),
                            rsa_module.rsa_encrypt(self.public_key, aes_key))

    def test_wrong_private_key_fails(self):
        other_private, _ = rsa_module.generate_rsa_keypair()
        encrypted = rsa_module.rsa_encrypt(self.public_key, generate_aes_key())
        with self.assertRaises(ValueError):
            rsa_module.rsa_decrypt(other_private, encrypted)

    def test_public_key_cannot_decrypt(self):
        encrypted = rsa_module.rsa_encrypt(self.public_key, generate_aes_key())
        with self.assertRaises(ValueError):
            rsa_module.rsa_decrypt(self.public_key, encrypted)

    def test_data_too_long(self):
        with self.assertRaises(ValueError):
            rsa_module.rsa_encrypt(self.public_key, b"x" * 300)

    def test_public_key_export_import(self):
        pem = rsa_module.export_public_key(self.public_key)
        self.assertEqual(rsa_module.import_public_key(pem), self.public_key)
        with self.assertRaises(ValueError):
            rsa_module.import_public_key(b"not a key")


if __name__ == "__main__":
    unittest.main()

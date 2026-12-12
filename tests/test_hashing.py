"""Tests for the Hashing Module (SHA-256)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import hashing_module


class TestHashing(unittest.TestCase):
    def test_known_sha256_value(self):
        # Official SHA-256 test vector for "abc" (FIPS 180-2).
        self.assertEqual(
            hashing_module.sha256_hash("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        )

    def test_hash_length(self):
        self.assertEqual(len(hashing_module.sha256_hash("any message")), 64)

    def test_str_and_bytes_give_same_hash(self):
        self.assertEqual(hashing_module.sha256_hash("hello"), hashing_module.sha256_hash(b"hello"))

    def test_verify_unchanged_message(self):
        digest = hashing_module.sha256_hash("Meet at 10:00")
        self.assertTrue(hashing_module.verify_integrity("Meet at 10:00", digest))
        self.assertTrue(hashing_module.verify_integrity("Meet at 10:00", digest.upper()))

    def test_detect_modified_message(self):
        digest = hashing_module.sha256_hash("Meet at 10:00")
        self.assertFalse(hashing_module.verify_integrity("Meet at 11:00", digest))

    def test_invalid_input_type(self):
        with self.assertRaises(TypeError):
            hashing_module.sha256_hash(12345)


if __name__ == "__main__":
    unittest.main()

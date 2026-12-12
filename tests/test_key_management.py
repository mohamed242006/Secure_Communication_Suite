"""Tests for the Key Management Module."""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import key_management


class TestKeyManagement(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.keys_dir = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def test_generate_aes_key(self):
        key1, key2 = key_management.generate_aes_key(), key_management.generate_aes_key()
        self.assertEqual(len(key1), 32)
        self.assertNotEqual(key1, key2)
        with self.assertRaises(ValueError):
            key_management.generate_aes_key(10)

    def test_store_and_load_user_keys(self):
        private_key, public_key, aes_key = key_management.generate_user_keys(
            "alice", "alice-password", self.keys_dir)
        self.assertTrue(key_management.has_keys("alice", self.keys_dir))

        loaded_private = key_management.load_private_key("alice", "alice-password", self.keys_dir)
        self.assertEqual(loaded_private, private_key)
        self.assertEqual(key_management.load_public_key("alice", self.keys_dir), public_key)
        self.assertEqual(key_management.load_aes_key("alice", loaded_private, self.keys_dir), aes_key)

    def test_keys_not_stored_in_plain_form(self):
        _, _, aes_key = key_management.generate_user_keys("alice", "alice-password", self.keys_dir)
        with open(os.path.join(self.keys_dir, "alice_private.pem"), "rb") as f:
            self.assertIn(b"ENCRYPTED PRIVATE KEY", f.read())
        with open(os.path.join(self.keys_dir, "alice_aes.bin"), "rb") as f:
            self.assertNotIn(aes_key, f.read())

    def test_wrong_password_cannot_unlock_private_key(self):
        key_management.generate_user_keys("alice", "alice-password", self.keys_dir)
        with self.assertRaises(ValueError):
            key_management.load_private_key("alice", "wrong-password", self.keys_dir)

    def test_missing_key_file(self):
        with self.assertRaises(FileNotFoundError):
            key_management.load_public_key("nobody", self.keys_dir)

    def test_distribute_aes_key_with_rsa(self):
        _, _, alice_aes = key_management.generate_user_keys("alice", "alice-password", self.keys_dir)
        bob_private, _, _ = key_management.generate_user_keys("bob", "bob-password", self.keys_dir)
        eve_private, _, _ = key_management.generate_user_keys("eve", "eve-password", self.keys_dir)

        key_management.share_aes_key("alice", "bob", alice_aes, self.keys_dir)
        received = key_management.receive_aes_key("alice", "bob", bob_private, self.keys_dir)
        self.assertEqual(received, alice_aes)

        # Eve cannot open a key that was sent to Bob.
        with self.assertRaises(ValueError):
            key_management.receive_aes_key("alice", "bob", eve_private, self.keys_dir)


if __name__ == "__main__":
    unittest.main()

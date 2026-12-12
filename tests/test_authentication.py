"""Tests for the Authentication Module (salted PBKDF2 passwords)."""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import authentication


class TestAuthentication(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.users_file = os.path.join(self.tmp.name, "users.json")

    def tearDown(self):
        self.tmp.cleanup()

    def test_register_and_login(self):
        authentication.register_user("alice", "correct-password", self.users_file)
        self.assertTrue(authentication.login("alice", "correct-password", self.users_file))

    def test_wrong_password_rejected(self):
        authentication.register_user("alice", "correct-password", self.users_file)
        self.assertFalse(authentication.login("alice", "wrong-password", self.users_file))

    def test_unknown_user_rejected(self):
        self.assertFalse(authentication.login("nobody", "whatever123", self.users_file))

    def test_password_not_stored_in_plain_text(self):
        authentication.register_user("alice", "correct-password", self.users_file)
        with open(self.users_file, encoding="utf-8") as f:
            content = f.read()
        self.assertNotIn("correct-password", content)
        record = json.loads(content)["alice"]
        self.assertEqual(set(record), {"salt", "password_hash", "iterations"})

    def test_same_password_different_hashes(self):
        authentication.register_user("alice", "same-password", self.users_file)
        authentication.register_user("bob", "same-password", self.users_file)
        with open(self.users_file, encoding="utf-8") as f:
            users = json.load(f)
        self.assertNotEqual(users["alice"]["salt"], users["bob"]["salt"])
        self.assertNotEqual(users["alice"]["password_hash"], users["bob"]["password_hash"])

    def test_duplicate_username_rejected(self):
        authentication.register_user("alice", "password-one", self.users_file)
        with self.assertRaises(ValueError):
            authentication.register_user("alice", "password-two", self.users_file)

    def test_invalid_registration_input(self):
        with self.assertRaises(ValueError):
            authentication.register_user("bob", "short", self.users_file)
        with self.assertRaises(ValueError):
            authentication.register_user("../bad", "long-enough-password", self.users_file)


if __name__ == "__main__":
    unittest.main()

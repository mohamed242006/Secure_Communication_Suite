"""Integration tests for the Internet Services Security Module."""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import aes_module
import authentication
import communication


class TestSecureCommunication(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.users_file = os.path.join(self.tmp.name, "users.json")
        self.keys_dir = os.path.join(self.tmp.name, "keys")
        authentication.register_user("alice", "alice-password", self.users_file)
        authentication.register_user("bob", "bob-password", self.users_file)
        self.alice = communication.Party("alice", self.users_file, self.keys_dir)
        self.bob = communication.Party("bob", self.users_file, self.keys_dir)
        self.alice.login("alice-password")
        self.bob.login("bob-password")
        self.channel = communication.Channel()

    def tearDown(self):
        self.tmp.cleanup()

    def exchange_key(self):
        self.alice.start_session("bob", self.channel)
        self.assertEqual(self.bob.accept_session(self.channel), "alice")

    def test_login_with_wrong_password_fails(self):
        party = communication.Party("alice", self.users_file, self.keys_dir)
        with self.assertRaises(ValueError):
            party.login("wrong-password")

    def test_key_exchange(self):
        self.exchange_key()
        self.assertEqual(self.alice.session_key, self.bob.session_key)

    def test_full_secure_communication(self):
        self.exchange_key()
        self.alice.send_message("Hello Bob!", self.channel)
        packet = self.channel.packets[0]
        self.assertNotIn("Hello Bob!", packet)          # eavesdropper cannot read it

        sender, message, digest = self.bob.receive_message(self.channel)
        self.assertEqual((sender, message), ("alice", "Hello Bob!"))
        self.assertEqual(len(digest), 64)

        # Bob can reply with the same session key.
        self.bob.send_message("Hi Alice!", self.channel)
        self.assertEqual(self.alice.receive_message(self.channel)[1], "Hi Alice!")

    def test_tampered_message_detected(self):
        self.exchange_key()
        self.alice.send_message("Pay 100", self.channel)
        self.channel.packets[0] = communication._tamper(self.channel.packets[0])
        with self.assertRaises(ValueError):
            self.bob.receive_message(self.channel)

    def test_hash_mismatch_detected(self):
        """Even with a valid AES tag, a wrong SHA-256 hash inside is rejected."""
        self.exchange_key()
        bad_payload = json.dumps({"message": "Pay 100", "sha256": "0" * 64})
        nonce, ciphertext, tag = aes_module.encrypt(self.alice.session_key, bad_payload)
        packet = json.dumps({
            "type": "message", "sender": "alice",
            "nonce": communication._b64(nonce),
            "ciphertext": communication._b64(ciphertext),
            "tag": communication._b64(tag),
        })
        with self.assertRaisesRegex(ValueError, "Integrity check failed"):
            communication.open_message_packet(packet, self.bob.session_key)

    def test_send_without_session_key(self):
        with self.assertRaises(ValueError):
            self.alice.send_message("hello", self.channel)

    def test_demo_runs(self):
        results = communication.run_demo(messages=["msg 1", "msg 2"], show=lambda *_: None)
        self.assertTrue(results["keys_match"])
        self.assertEqual(results["received"], ["msg 1", "msg 2"])
        self.assertTrue(results["tampering_detected"])


if __name__ == "__main__":
    unittest.main()

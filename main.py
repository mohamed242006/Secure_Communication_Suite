"""
Secure Communication Suite - command-line interface.

Run with:  python main.py
"""

from getpass import getpass

import aes_module
import authentication
import communication
import hashing_module
import key_management

MENU = """
========== Secure Communication Suite ==========
 Logged in as: {user}

  1. Register a new account
  2. Login
  3. Generate my keys (RSA key pair + AES key)
  4. Encrypt a message (AES)
  5. Decrypt a message (AES)
  6. Generate SHA-256 hash of a message
  7. Verify message integrity (SHA-256)
  8. Send my AES key to another user (RSA)
  9. Receive an AES key from another user (RSA)
 10. Demonstrate secure communication (Alice & Bob)
  0. Exit
================================================"""


class Session:
    """Remembers who is logged in during this run of the program."""

    def __init__(self):
        self.username = None
        self.password = None     # kept in memory only, needed to unlock the private key

    def require_login(self):
        if self.username is None:
            raise ValueError("Please login first (option 2).")

    def require_keys(self):
        self.require_login()
        if not key_management.has_keys(self.username):
            raise ValueError("You have no keys yet. Generate them first (option 3).")

    def private_key(self):
        self.require_keys()
        return key_management.load_private_key(self.username, self.password)

    def aes_key(self):
        return key_management.load_aes_key(self.username, self.private_key())


def ask(prompt):
    """Read a non-empty line from the user."""
    value = input(prompt).strip()
    if not value:
        raise ValueError("Input cannot be empty.")
    return value


# ---------------------------------------------------------------------------
# Menu actions
# ---------------------------------------------------------------------------

def register(session):
    username = ask("Choose a username: ")
    password = getpass("Choose a password (min 8 characters): ")
    if password != getpass("Repeat the password: "):
        raise ValueError("Passwords do not match.")
    authentication.register_user(username, password)
    print(f"User '{username}' registered successfully.")


def login(session):
    username = ask("Username: ")
    password = getpass("Password: ")
    if not authentication.login(username, password):
        raise ValueError("Invalid username or password.")
    session.username, session.password = username, password
    print(f"Welcome, {username}!")
    if not key_management.has_keys(username):
        print("Tip: you have no keys yet. Use option 3 to generate them.")


def generate_keys(session):
    session.require_login()
    if key_management.has_keys(session.username):
        answer = input("You already have keys. Replace them? (y/n): ").strip().lower()
        if answer != "y":
            print("Keys were not changed.")
            return
    print("Generating a 2048-bit RSA key pair and an AES-256 key...")
    key_management.generate_user_keys(session.username, session.password)
    print("Keys generated and stored in the keys/ folder:")
    print(f"  {session.username}_public.pem   (RSA public key)")
    print(f"  {session.username}_private.pem  (RSA private key, encrypted with your password)")
    print(f"  {session.username}_aes.bin      (AES key, encrypted with your RSA public key)")


def encrypt_message(session):
    key = session.aes_key()
    message = ask("Message to encrypt: ")
    print("Encrypted message (copy all of it):")
    print(aes_module.encrypt_to_text(key, message))


def decrypt_message(session):
    key = session.aes_key()
    token = ask("Encrypted message: ")
    print("Decrypted message:", aes_module.decrypt_from_text(key, token))


def generate_hash(session):
    message = ask("Message: ")
    print("SHA-256:", hashing_module.sha256_hash(message))


def verify_hash(session):
    message = ask("Received message: ")
    expected = ask("Expected SHA-256 hash: ")
    if hashing_module.verify_integrity(message, expected):
        print("OK: the message is unchanged (hashes match).")
    else:
        print("WARNING: the message was modified (hashes do not match)!")


def send_aes_key(session):
    session.require_keys()
    recipient = ask("Send your AES key to which user? ")
    authentication.validate_username(recipient)
    if recipient == session.username:
        raise ValueError("You cannot send a key to yourself.")
    wrapped = key_management.share_aes_key(session.username, recipient, session.aes_key())
    print(f"Your AES key was encrypted with {recipient}'s RSA public key (RSA-OAEP).")
    print(f"Saved as keys/{session.username}_to_{recipient}.bin")
    print(f"Encrypted key ({len(wrapped)} bytes): {wrapped.hex()[:64]}...")
    print(f"{recipient} can now use option 9 to receive it.")


def receive_aes_key(session):
    session.require_keys()
    sender = ask("Receive an AES key from which user? ")
    authentication.validate_username(sender)
    private_key = session.private_key()
    aes_key = key_management.receive_aes_key(sender, session.username, private_key)
    print(f"The AES key from '{sender}' was decrypted with your RSA private key.")
    answer = input("Use it as your AES key so you can exchange messages? (y/n): ").strip().lower()
    if answer != "y":
        print("Your AES key was not changed.")
        return
    public_key = key_management.load_public_key(session.username)
    key_management.save_aes_key(session.username, aes_key, public_key)
    print(f"Done. You and '{sender}' now share the same AES key.")


def demo(session):
    results = communication.run_demo()
    ok = results["keys_match"] and results["tampering_detected"]
    print("Result:", "secure communication worked as expected." if ok else "something went wrong.")


ACTIONS = {
    "1": register,
    "2": login,
    "3": generate_keys,
    "4": encrypt_message,
    "5": decrypt_message,
    "6": generate_hash,
    "7": verify_hash,
    "8": send_aes_key,
    "9": receive_aes_key,
    "10": demo,
}


def main():
    session = Session()
    while True:
        print(MENU.format(user=session.username or "(nobody)"))
        try:
            choice = input("Choose an option: ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nGoodbye!")
            break

        if choice == "0":
            print("Goodbye!")
            break
        action = ACTIONS.get(choice)
        if action is None:
            print("Invalid option, please try again.")
            continue

        try:
            action(session)
        except (ValueError, TypeError, FileNotFoundError) as error:
            print("Error:", error)
        except (EOFError, KeyboardInterrupt):
            print("\nCancelled.")


if __name__ == "__main__":
    main()

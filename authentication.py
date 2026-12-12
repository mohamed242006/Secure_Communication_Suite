"""
Authentication Module (password-based)
======================================

User registration and login.

Passwords are NEVER stored as plain text. For each user we store:
  - a random 16-byte salt, and
  - PBKDF2-HMAC-SHA256(password, salt, 200,000 iterations).

The salt makes every stored hash unique (two users with the same password get
different hashes), and the many iterations make password guessing slow.
To log in, we recompute the hash with the stored salt and compare.
"""

import hashlib
import hmac
import json
import os
import re

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
USERS_FILE = os.path.join(BASE_DIR, "data", "users.json")

PBKDF2_ITERATIONS = 200_000
SALT_SIZE = 16
MIN_PASSWORD_LENGTH = 8

# Usernames are also used in key file names, so only allow safe characters.
USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9_]{3,20}$")


def validate_username(username):
    """Raise ValueError if the username is not 3-20 letters, digits or '_'."""
    if not isinstance(username, str) or not USERNAME_PATTERN.match(username):
        raise ValueError("Username must be 3-20 characters: letters, digits or '_'.")


def hash_password(password, salt, iterations=PBKDF2_ITERATIONS):
    """Return the salted PBKDF2-HMAC-SHA256 hash of the password (bytes)."""
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)


def _load_users(users_file):
    if not os.path.exists(users_file):
        return {}
    with open(users_file, "r", encoding="utf-8") as f:
        return json.load(f)


def _save_users(users, users_file):
    os.makedirs(os.path.dirname(users_file), exist_ok=True)
    with open(users_file, "w", encoding="utf-8") as f:
        json.dump(users, f, indent=2)


def user_exists(username, users_file=USERS_FILE):
    return username in _load_users(users_file)


def register_user(username, password, users_file=USERS_FILE):
    """
    Register a new user.
    Raises ValueError if the username is invalid/taken or the password is too short.
    """
    validate_username(username)
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValueError(f"Password must be at least {MIN_PASSWORD_LENGTH} characters.")

    users = _load_users(users_file)
    if username in users:
        raise ValueError("Username already exists.")

    salt = os.urandom(SALT_SIZE)
    users[username] = {
        "salt": salt.hex(),
        "password_hash": hash_password(password, salt).hex(),
        "iterations": PBKDF2_ITERATIONS,
    }
    _save_users(users, users_file)


def login(username, password, users_file=USERS_FILE):
    """
    Check a username/password pair.
    Returns True if correct, False otherwise (unknown user or wrong password).
    """
    record = _load_users(users_file).get(username)
    if record is None:
        return False

    salt = bytes.fromhex(record["salt"])
    expected = bytes.fromhex(record["password_hash"])
    actual = hash_password(password, salt, record["iterations"])
    return hmac.compare_digest(actual, expected)

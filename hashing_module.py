"""
Hashing Module (SHA-256)
========================

Data integrity using SHA-256.

A hash function turns any message into a fixed 256-bit (64 hex characters)
"fingerprint". Changing even one character of the message produces a
completely different hash, so comparing hashes tells us whether a message
was modified.
"""

import hashlib
import hmac


def sha256_hash(data):
    """Return the SHA-256 hash of data (str or bytes) as a hex string."""
    if isinstance(data, str):
        data = data.encode("utf-8")
    if not isinstance(data, bytes):
        raise TypeError("Data must be str or bytes.")
    return hashlib.sha256(data).hexdigest()


def verify_integrity(data, expected_hash):
    """
    Check that data still matches the hash that was computed earlier.

    Returns True if the message is unchanged, False if it was modified.
    hmac.compare_digest is used so the comparison takes the same time
    whether the hashes differ at the first or the last character.
    """
    actual_hash = sha256_hash(data)
    expected = expected_hash.strip().lower()
    return hmac.compare_digest(actual_hash.encode(), expected.encode())

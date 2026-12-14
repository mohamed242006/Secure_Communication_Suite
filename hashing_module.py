import hashlib
import hmac


def sha256_hash(data):

    if isinstance(data, str):
        data = data.encode("utf-8")
    if not isinstance(data, bytes):
        raise TypeError("Data must be str or bytes.")
    return hashlib.sha256(data).hexdigest()


def verify_integrity(data, expected_hash):
   
    actual_hash = sha256_hash(data)
    expected = expected_hash.strip().lower()
    return hmac.compare_digest(actual_hash.encode(), expected.encode())

# Secure Communication Suite: A Cryptography Application in Python

**Course:** CSE461 – Cryptography and Security
**University:** Ain Shams University, Faculty of Engineering, Computer and Systems Engineering Dept.
**Semester:** Fall 2026

## 1. Project Description

The Secure Communication Suite is a command-line Python application that brings
several cryptographic techniques together:

- **AES** (block cipher) for symmetric encryption of messages,
- **RSA** (public key cryptosystem) for sharing AES keys securely,
- **SHA-256** (hashing) for message integrity checks,
- **key management** for generating, storing, loading and distributing keys,
- **password-based authentication** for user registration and login.

These parts are combined in an internet services security module, which shows
how two parties (Alice and Bob) can protect data **in transit** (encrypted
packets) and **at rest** (encrypted key files and hashed passwords).

## 2. Objectives

1. Encrypt and decrypt messages with an authenticated AES mode.
2. Use RSA to send an AES key securely to a communication partner.
3. Detect modified messages using SHA-256.
4. Generate keys securely and never store a secret key in plain form.
5. Authenticate users with salted password hashing and no plain-text passwords.
6. Use all of the above together in one secure communication session.

## 3. Technologies Used

| Item | Used for |
|------|----------|
| Python 3.8+ (tested with Python 3.14) | Programming language |
| PyCryptodome (tested with 4.7.0) | AES-EAX, RSA key generation, RSA-OAEP, encrypted private key files, secure random bytes |
| `hashlib` (standard library) | SHA-256, PBKDF2-HMAC-SHA256 |
| `hmac` (standard library) | Constant-time comparison of hashes |
| `threading`, `queue` (standard library) | `EncryptionWorker` thread from the skeleton code |
| `unittest` (standard library) | Test cases |

## 4. Folder Structure

```
SecureCommunicationSuite/
├── main.py               # Menu-driven command-line interface
├── aes_module.py         # Block Cipher Module (AES-EAX)
├── rsa_module.py         # Public Key Cryptosystem Module (RSA-OAEP)
├── hashing_module.py     # Hashing Module (SHA-256)
├── key_management.py     # Key Management Module
├── authentication.py     # Authentication Module (salted PBKDF2)
├── communication.py      # Internet Services Security Module (Alice & Bob)
├── requirements.txt
├── README.md
├── keys/                 # Users' key files (created at runtime)
├── data/                 # users.json (created at runtime)
└── tests/                # Test cases for every module
    ├── test_aes.py
    ├── test_rsa.py
    ├── test_hashing.py
    ├── test_key_management.py
    ├── test_authentication.py
    └── test_communication.py
```

## 5. System Design (Phase 1)

### 5.1 Components and how they depend on each other

```
                    main.py  (command-line menu)
                       │
     ┌─────────────────┼──────────────────────────┐
     │                 │                          │
authentication.py  key_management.py        communication.py
 (login/register)   (generate/store/share)  (Alice ↔ Bob session)
     │                 │        │                 │
     │            rsa_module.py │      uses all of the modules
     │                     aes_module.py          │
     └──────────── hashing_module.py ─────────────┘
```

### 5.2 Cryptographic techniques chosen

| Requirement | Choice | Reason |
|-------------|--------|--------|
| Block cipher | **AES-256 in EAX mode** | AES is the current standard (DES has a 56-bit key and is broken by brute force). EAX is *authenticated* encryption: it gives confidentiality plus a 16-byte tag that detects any change to the ciphertext. |
| Public key | **RSA-2048 with OAEP (SHA-256)** | RSA is widely taught and supported. OAEP adds randomness and padding; "textbook" RSA without padding is insecure. |
| Hashing | **SHA-256** | MD5 has known collisions and is no longer considered secure. |
| Password storage | **PBKDF2-HMAC-SHA256, 16-byte random salt, 200,000 iterations** | The salt gives every user a different hash, and the iterations make password guessing slow. |
| Random keys | `Crypto.Random.get_random_bytes`, `os.urandom` | Cryptographically secure random number generators. |

### 5.3 Module responsibilities

**`aes_module.py`: Block Cipher Module**
- `encrypt(key, plaintext)` returns `(nonce, ciphertext, tag)`. A **new random nonce** is created on every call, so a nonce is never reused with the same key.
- `decrypt(key, nonce, ciphertext, tag)` checks the tag and raises `ValueError` if the key is wrong or the data was modified.
- `encrypt_to_text` / `decrypt_from_text` pack `nonce | tag | ciphertext` into one Base64 string for copying in the CLI.
- `EncryptionWorker` is the threaded worker from the project skeleton. It was changed in two ways: the key is passed in so the receiver can share it, and a new cipher is created for each message, because the skeleton reused one cipher object, which would reuse the nonce.

**`rsa_module.py`: Public Key Cryptosystem Module**
- `generate_rsa_keypair()` creates a 2048-bit key pair.
- `rsa_encrypt(public_key, data)` / `rsa_decrypt(private_key, data)` use RSA-OAEP with SHA-256. They are used to encrypt AES keys.
- `export_public_key` / `import_public_key` convert keys to and from PEM.

**`hashing_module.py`: Hashing Module**
- `sha256_hash(data)` returns the 64-character hex SHA-256 digest.
- `verify_integrity(data, expected_hash)` returns `True` if the message is unchanged and `False` if it was modified.

**`key_management.py`: Key Management Module**
- **Generation:** `generate_aes_key()` and `generate_user_keys()`, which creates an RSA pair and an AES key for a user.
- **Storage:** these files are kept in `keys/`:
  - `<user>_public.pem` is the RSA public key in plain PEM. Public keys are not secret.
  - `<user>_private.pem` is the RSA private key, **encrypted with the user's password** (PKCS#8, PBKDF2-HMAC-SHA256 + AES-256-CBC).
  - `<user>_aes.bin` is the AES key, **encrypted with the user's own RSA public key**.
  - Secret files get permission `600` (owner only) where the OS supports it.
- **Loading:** `load_private_key`, `load_public_key` and `load_aes_key`. A wrong password raises an error.
- **Distribution:** `share_aes_key(sender, recipient, ...)` encrypts an AES key with the recipient's public key and writes `<sender>_to_<recipient>.bin`. `receive_aes_key(...)` decrypts it with the recipient's private key.

**`authentication.py`: Authentication Module**
- `register_user(username, password)` stores the salt, the PBKDF2 hash and the iteration count in `data/users.json`. The password itself is never stored.
- `login(username, password)` recomputes the hash with the stored salt and compares the hashes in constant time.
- Usernames must be 3–20 letters, digits or `_`, and passwords must be at least 8 characters.

**`communication.py`: Internet Services Security Module**
- `Party` represents a user (Alice or Bob) who logs in, loads keys, exchanges a session key and sends or receives messages.
- `Channel` is a simulated network link. It holds the JSON packets "on the wire", so the demo can show what an eavesdropper sees and can modify a packet on purpose.
- `run_demo()` runs the full scenario in a temporary folder, so your real `data/` and `keys/` are not touched.

### 5.4 Secure communication protocol

```
Alice                                                     Bob
  │  1. login (password → PBKDF2 check)                    │  1. login
  │  2. load RSA keys (private key unlocked by password)   │  2. load RSA keys
  │                                                        │
  │  3. session_key = random 32 bytes                      │
  │     E = RSA-OAEP(Bob_public, session_key)              │
  │ ───────── {"type":"key_exchange", E} ────────────────► │  session_key = RSA-OAEP⁻¹(Bob_private, E)
  │                                                        │
  │  4. h = SHA-256(message)                               │
  │     (nonce, C, tag) = AES-EAX(session_key, message‖h)  │
  │ ───────── {"type":"message", nonce, C, tag} ─────────► │  5. decrypt + check EAX tag
  │                                                        │     recompute SHA-256, compare with h
```

The SHA-256 hash is sent **inside** the encrypted payload. A hash on its own
does not stop an active attacker, who could change the message and simply
recompute the hash. Protection against tampering comes from the AES-EAX tag,
which needs the secret key. The SHA-256 check is an additional integrity check
on the decrypted message, as the project requires.

### 5.5 Limitations (scope of a course project)

- The network is simulated inside one process. No real sockets are used.
- Public keys are trusted as they are found in `keys/`. There are no certificates, so a real deployment would need a way to confirm who owns a public key.
- All users share the same `keys/` and `data/` folders on one machine.

## 6. Installation

```bash
cd SecureCommunicationSuite
python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

## 7. Running the Application

```bash
python main.py
```

Menu:

```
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
```

Options 3, 4, 5, 8 and 9 require a login. Options 6, 7 and 10 work without one.

## 8. How to Use: Example Walkthrough

1. **Register two users:** option 1 → `alice`, then option 1 → `bob`.
2. **Create keys for each user:** option 2 (login as `alice`) → option 3. Then option 2 (login as `bob`) → option 3.
3. **Alice shares her AES key with Bob:** login as `alice` → option 8 → `bob`.
   The key is encrypted with Bob's RSA public key and saved as `keys/alice_to_bob.bin`.
4. **Alice encrypts a message:** option 4 → `Meet me at 10`. Copy the Base64 output.
5. **Bob receives the key:** login as `bob` → option 9 → `alice` → `y`.
6. **Bob decrypts the message:** option 5 → paste the Base64 text → `Meet me at 10`.
   If even one character of the text is changed, decryption fails with
   *"Decryption failed: wrong key or the message was modified."*
7. **Integrity check with a hash:** option 6 creates a SHA-256 hash. Option 7
   compares a received message with that hash and reports whether it was modified.

### Secure communication demo (option 10)

This is the actual output, shortened:

```
=== Step 1: Registration and authentication ===
Registered users 'alice' and 'bob' (passwords stored as salted PBKDF2 hashes).
Login attempt as alice with a wrong password -> rejected

=== Step 3: AES key exchange using RSA-OAEP ===
Alice created a random AES-256 session key: 9b062e46...
Packet on the network (key encrypted with Bob's public key):
  {"type": "key_exchange", "sender": "alice", "encrypted_key": "gzfAen6m8Cbw...
Bob decrypted the session key from 'alice': 9b062e46...
Both parties now share the same key: True

=== Step 4: Sending encrypted messages (AES-EAX + SHA-256) ===
Alice sends: 'Hello Bob, this is Alice.'
  Eavesdropper sees: {"type": "message", "sender": "alice", "nonce": "QrzxpQlL...", "ciphertext": "2ZCK5B+X...
  Bob decrypts from 'alice': 'Hello Bob, this is Alice.'
  SHA-256 verified: 2930f1078a91b53a0d2be8d9b6e9290ba68cccf77768c2a48e1c38e1558c2e96

=== Step 5: Attacker modifies a message in transit ===
One bit of the ciphertext was flipped on the network.
Bob rejected the message: Decryption failed: wrong key or the message was modified.
```

## 9. Testing

Run all tests from the project folder:

```bash
python -m unittest discover -s tests -v
```

| Test file | What is tested |
|-----------|----------------|
| `test_aes.py` | Encrypt/decrypt round trip, new nonce on every call, wrong key rejected, modified ciphertext rejected, invalid key/input, `EncryptionWorker` thread |
| `test_rsa.py` | 2048-bit key generation, RSA-OAEP encryption/decryption of AES keys, randomized OAEP, wrong private key rejected, too-long data, PEM export/import |
| `test_hashing.py` | Official SHA-256 test vector ("abc"), unchanged message verified, modified message detected, invalid input |
| `test_authentication.py` | Registration and login, wrong password and unknown user rejected, no plain-text password in storage, different salts and hashes for equal passwords, duplicate and invalid usernames |
| `test_key_management.py` | AES key generation, storing and loading all keys, private key and AES key not stored in plain form, wrong password cannot unlock the private key, RSA key distribution (a third user cannot unwrap a key sent to someone else) |
| `test_communication.py` | Full Alice ↔ Bob session, key exchange, eavesdropper cannot read the packet, tampered packet rejected, SHA-256 mismatch rejected, full demo run |

Result of the last run: **41 tests, all passed** (`Ran 41 tests ... OK`, about 5–7 seconds, mostly spent generating RSA keys).

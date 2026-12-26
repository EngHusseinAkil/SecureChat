"""
crypto_utils.py  -  All the cryptography used by SecureChat
============================================================

Methods from the course that are used here:

  1. Diffie-Hellman key exchange (Lab 9)
        Client and server agree on a shared secret over an insecure network.
        That secret protects the client <-> server connection (layer 1).

  2. SHA-256 hashing (Lab 10)
        - turns the Diffie-Hellman secret into a 256-bit AES key
        - PBKDF2-SHA256 turns the password into an auth key + an AES key ON THE
          CLIENT (the password itself is never sent)
        - the server stores only a salted hash of the auth key
        - makes a digest of every encrypted message for the digital signature

  3. RSA (Lab 7/8/9) - our own implementation, same idea as the lab code
        - every user has an RSA key pair (public key shared, private key kept)
        - the AES key of every message is encrypted with the receiver's PUBLIC key
        - the sender SIGNS the SHA-256 hash of the ENCRYPTED message with his PRIVATE key

  4. AES (Lab 6/9) - CBC mode, from the pycryptodome library (same as the lab)
        - encrypts the actual message text (end-to-end, layer 2)
        - encrypts every packet between client and server (layer 1)

  5. Base64 encoding (Lab 10 - encoding vs encryption vs hashing)
        - turns encrypted bytes into text so they can be put inside JSON
"""

import base64
import hashlib
import json
import secrets

import sys

try:
    from Crypto.Cipher import AES
    from Crypto.Random import get_random_bytes
    from Crypto.Util.Padding import pad, unpad
except ImportError:
    try:  # same library, other package name (pycryptodomex)
        from Cryptodome.Cipher import AES
        from Cryptodome.Random import get_random_bytes
        from Cryptodome.Util.Padding import pad, unpad
    except ImportError:
        AES = None
if AES is None:
    print("\n*** The 'pycryptodome' library is missing for this Python:")
    print(f"    {sys.executable}")
    print("    Install it with:")
    print(f'    "{sys.executable}" -m pip install pycryptodome\n')
    raise SystemExit(1)


# ---------------------------------------------------------------------------
# 1. Base64 helpers (ENCODING - not encryption, anyone can reverse it)
# ---------------------------------------------------------------------------

def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"))


# ---------------------------------------------------------------------------
# 2. SHA-256 hashing
# ---------------------------------------------------------------------------

def sha256_bytes(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def hash_password(password: str, salt: bytes = None):
    """Salted password hash.

    The salt is random bytes added to the password so two users with the same
    password get different hashes. SHA-256 is repeated 100,000 times (PBKDF2)
    to make brute-force guessing slow.
    Returns (salt_b64, hash_hex).
    """
    if salt is None:
        salt = get_random_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 100_000)
    return b64e(salt), digest.hex()


def check_password(password: str, salt_b64: str, hash_hex: str) -> bool:
    _, new_hash = hash_password(password, b64d(salt_b64))
    return secrets.compare_digest(new_hash, hash_hex)


def derive_password_keys(username: str, password: str):
    """Turn the password into TWO different keys ON THE CLIENT (the password itself
    is never sent anywhere):

      auth_key -> sent to the server to prove who you are (the server stores
                  only a salted hash of it, see hash_password)
      enc_key  -> NEVER sent; a 256-bit AES key that encrypts your RSA private
                  key, so the server can store it but cannot use it

    Different salts ("auth" / "enc") give two unrelated keys from one password.
    Returns (auth_key_hex, enc_key_bytes).
    """
    pw = password.encode("utf-8")
    auth = hashlib.pbkdf2_hmac("sha256", pw, f"securechat-auth:{username}".encode(), 100_000)
    enc = hashlib.pbkdf2_hmac("sha256", pw, f"securechat-enc:{username}".encode(), 100_000)
    return auth.hex(), enc


# ---------------------------------------------------------------------------
# 3. Diffie-Hellman key exchange
# ---------------------------------------------------------------------------
# In the lab we used n = 37, g = 13 (tiny, only for understanding).
# Here we use the standard 2048-bit prime from RFC 3526 (group 14), g = 2.

DH_PRIME = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74"
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437"
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05"
    "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB"
    "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718"
    "3995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF",
    16,
)
DH_GENERATOR = 2


def dh_generate_private():
    """Random secret number x (1 < x < p-1). Never sent on the network."""
    return secrets.randbelow(DH_PRIME - 3) + 2


def dh_public(private: int) -> int:
    """Public value = g^x mod p. This one is sent on the network."""
    return pow(DH_GENERATOR, private, DH_PRIME)


def dh_shared_key(my_private: int, other_public: int) -> bytes:
    """Shared secret = (other_public)^x mod p, then SHA-256 -> 32-byte AES-256 key."""
    if not 1 < other_public < DH_PRIME - 1:
        raise ValueError("Invalid Diffie-Hellman public value")
    shared = pow(other_public, my_private, DH_PRIME)
    return sha256_bytes(shared.to_bytes((DH_PRIME.bit_length() + 7) // 8, "big"))


# ---------------------------------------------------------------------------
# 4. RSA (our own implementation - same steps as the lab)
# ---------------------------------------------------------------------------
# Difference from the lab: the lab used small primes (1,000 - 100,000) which
# can be broken in milliseconds. Here every prime is 512 bits (n = 1024 bits)
# and we test primality with Miller-Rabin because trial division would be far
# too slow for numbers this big.

RSA_BITS = 1024
RSA_E = 65537  # the standard public exponent (prime, so gcd(e, phi) is easy)

SMALL_PRIMES = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71]


def gcd(a, b):
    """Euclid's algorithm (Lab 5)."""
    while b != 0:
        a, b = b, a % b
    return a


def modular_inverse(a, m):
    """Extended Euclidean algorithm (Lab 7): returns x such that a*x = 1 (mod m)."""
    old_r, r = a, m
    old_x, x = 1, 0
    while r != 0:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_x, x = x, old_x - q * x
    if old_r != 1:
        raise ValueError("No modular inverse: numbers are not coprime")
    return old_x % m


def is_prime(n, rounds=40):
    """Miller-Rabin probabilistic primality test."""
    if n < 2:
        return False
    for p in SMALL_PRIMES:
        if n % p == 0:
            return n == p
    # write n-1 = 2^s * d with d odd
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False  # definitely composite
    return True  # prime with probability > 1 - 4^-40


def generate_large_prime(bits):
    while True:
        # force the top bit (so it really has `bits` bits) and the low bit (odd)
        candidate = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if is_prime(candidate):
            return candidate


def generate_rsa_keys(bits=RSA_BITS):
    """Returns (private_key, public_key) = ((d, n), (e, n))  - same format as the lab."""
    while True:
        p = generate_large_prime(bits // 2)
        q = generate_large_prime(bits // 2)
        if p == q:
            continue
        n = p * q                    # the trapdoor: easy to multiply, hard to factor
        phi = (p - 1) * (q - 1)      # Euler's totient
        if gcd(RSA_E, phi) == 1:
            d = modular_inverse(RSA_E, phi)
            return (d, n), (RSA_E, n)


def rsa_encrypt_int(number: int, public_key) -> int:
    e, n = public_key
    return pow(number, e, n)


def rsa_decrypt_int(number: int, private_key) -> int:
    d, n = private_key
    return pow(number, d, n)


def encrypt_private_key(private_key, enc_key: bytes) -> dict:
    """AES-256 encrypt the RSA private key (d, n) with the password-derived key."""
    d, n = private_key
    iv, ct = aes_encrypt(enc_key, f"{d}:{n}".encode("ascii"))
    return {"iv": b64e(iv), "ciphertext": b64e(ct)}


def decrypt_private_key(blob: dict, enc_key: bytes):
    d, n = aes_decrypt(enc_key, b64d(blob["iv"]), b64d(blob["ciphertext"])).decode("ascii").split(":")
    return int(d), int(n)


def key_fingerprint(public_key) -> str:
    """Short SHA-256 fingerprint of a public key, so users can compare keys."""
    e, n = public_key
    h = sha256_hex(f"{e}:{n}")[:32].upper()
    return " ".join(h[i:i + 4] for i in range(0, 32, 4))


def valid_public_key(key) -> bool:
    """Reject keys that would make the encryption or the signatures useless (for example e = 1)."""
    return (isinstance(key, (list, tuple)) and len(key) == 2 and all(type(x) is int for x in key)
            and key[0] == RSA_E and key[1].bit_length() >= RSA_BITS - 2 and key[1] % 2 == 1)


# ---------------------------------------------------------------------------
# 5. Digital signature = SHA-256 + RSA
# ---------------------------------------------------------------------------

def sign(data: bytes, private_key) -> int:
    """Hash the data, then 'encrypt' the hash with the PRIVATE key."""
    d, n = private_key
    h = int.from_bytes(sha256_bytes(data), "big") % n
    return pow(h, d, n)


def verify(data: bytes, signature: int, public_key) -> bool:
    """Anyone with the PUBLIC key can check: signature^e mod n == hash(data)."""
    e, n = public_key
    if type(signature) is not int or not 0 < signature < n:
        return False
    h = int.from_bytes(sha256_bytes(data), "big") % n
    return pow(signature, e, n) == h


# ---------------------------------------------------------------------------
# 6. AES (CBC mode, like Lab 9)
# ---------------------------------------------------------------------------

def aes_encrypt(key: bytes, plaintext: bytes):
    cipher = AES.new(key, AES.MODE_CBC)          # a fresh random IV every time
    ciphertext = cipher.encrypt(pad(plaintext, AES.block_size))
    return cipher.iv, ciphertext


def aes_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    cipher = AES.new(key, AES.MODE_CBC, iv)
    return unpad(cipher.decrypt(ciphertext), AES.block_size)


# ---------------------------------------------------------------------------
# 7. End-to-end message encryption (hybrid encryption: RSA + AES + SHA-256)
# ---------------------------------------------------------------------------

SIGNATURE_VERSION = 2


def signed_bytes(payload: dict, sender: str, to: str) -> bytes:
    """Exactly what the signature covers.

    It is the ENCRYPTED message, so the signature tells the server nothing about
    the text (version 1 signed the text itself, and the server could test guesses
    such as "ok" against it). It also covers who sent it and to which chat, so the
    server cannot move a message to another sender or another chat.
    """
    fields = [sender, to, payload["iv"], payload["ciphertext"], sorted(payload["keys"].items())]
    return b"SecureChat message v2\n" + json.dumps(fields, separators=(",", ":")).encode("ascii")


def check_signature(payload: dict, sender: str, to: str, saved_key) -> str:
    """saved_key: the sender's key saved on THIS computer, never one attached to the message.

    Returns "ok", "bad", or "old" (a message from before version 2: its signature
    does not say who it was for, so it is never shown as verified).
    """
    try:
        if "v" not in payload:
            return "old"
        if payload["v"] != SIGNATURE_VERSION or saved_key is None:
            return "bad"
        return "ok" if verify(signed_bytes(payload, sender, to), payload["signature"], saved_key) else "bad"
    except (KeyError, TypeError, AttributeError, ValueError):
        return "bad"


def encrypt_message(text: str, sender_private_key, recipients: dict, sender: str, to: str) -> dict:
    """
    recipients = {username: public_key};  to = friend name or group id

    1. make a new random AES-128 key for this message
    2. encrypt the text with AES-CBC
    3. encrypt the AES key with the RSA public key of EACH recipient
    4. sign SHA-256(encrypted message + sender + chat) with the sender's RSA private key
    """
    aes_key = get_random_bytes(16)
    iv, ciphertext = aes_encrypt(aes_key, text.encode("utf-8"))
    key_as_int = int.from_bytes(aes_key, "big")
    encrypted_keys = {
        user: rsa_encrypt_int(key_as_int, pub) for user, pub in recipients.items()
    }
    payload = {
        "v": SIGNATURE_VERSION,
        "iv": b64e(iv),
        "ciphertext": b64e(ciphertext),
        "keys": encrypted_keys,
    }
    payload["signature"] = sign(signed_bytes(payload, sender, to), sender_private_key)
    return payload


def decrypt_message(payload: dict, my_username: str, my_private_key) -> str:
    """Reverse of encrypt_message. The signature is checked separately (check_signature)."""
    encrypted_key = payload["keys"][my_username]
    key_as_int = rsa_decrypt_int(encrypted_key, my_private_key)
    aes_key = key_as_int.to_bytes(16, "big")
    return aes_decrypt(aes_key, b64d(payload["iv"]), b64d(payload["ciphertext"])).decode("utf-8")

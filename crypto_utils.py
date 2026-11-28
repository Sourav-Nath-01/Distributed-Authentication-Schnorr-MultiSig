"""
crypto_utils.py
Cryptographic core for the Kerberos-inspired Schnorr multi-signature system.

All Schnorr (asymmetric) operations are implemented manually using Python's
built-in arbitrary-precision integers. Only AES block cipher primitives from
the 'cryptography' package are used (symmetric only).
"""

import os
import hashlib
import json
import base64
import random
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend


# ---------------------------------------------------------------------------
# A. Manual Modular Arithmetic
# ---------------------------------------------------------------------------

def mod_exp(base: int, exp: int, mod: int) -> int:
    """Binary (square-and-multiply) modular exponentiation."""
    result = 1
    base = base % mod
    while exp > 0:
        if exp & 1:
            result = (result * base) % mod
        exp >>= 1
        base = (base * base) % mod
    return result


def mod_inverse(a: int, m: int) -> int:
    """
    Modular inverse via the Extended Euclidean Algorithm.
    Returns x such that a*x ≡ 1 (mod m).
    Raises ValueError if the inverse does not exist.
    """
    if m == 1:
        return 0
    m0, x0, x1 = m, 0, 1
    while a > 1:
        q = a // m
        m, a = a % m, m
        x0, x1 = x1 - q * x0, x0
    return x1 + m0 if x1 < 0 else x1


# ---------------------------------------------------------------------------
# Prime Generation (Miller-Rabin)
# ---------------------------------------------------------------------------

def _miller_rabin(n: int, k: int = 40) -> bool:
    """Probabilistic primality test (Miller-Rabin, k rounds)."""
    if n < 2:
        return False
    if n in (2, 3):
        return True
    if n % 2 == 0:
        return False
    # Write n-1 as 2^r * s
    r, s = 0, n - 1
    while s % 2 == 0:
        r += 1
        s //= 2
    for _ in range(k):
        a = random.randrange(2, n - 1)
        x = mod_exp(a, s, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = mod_exp(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def generate_safe_prime(bits: int = 256):
    """
    Generate a safe prime p = 2q + 1 where both p and q are prime.
    Returns (p, q).
    """
    while True:
        # Generate a random (bits-1)-bit prime q
        q = random.getrandbits(bits - 1)
        q |= (1 << (bits - 2)) | 1          # ensure high bit and odd
        if not _miller_rabin(q):
            continue
        p = 2 * q + 1
        if _miller_rabin(p):
            return p, q


# ---------------------------------------------------------------------------
# B. Schnorr Multi-Signature (2-of-3)
# ---------------------------------------------------------------------------

def generate_schnorr_params(bits: int = 256):
    """
    Generate global Schnorr parameters (p, q, g).
    p is a safe prime, q = (p-1)/2, g is a generator of the prime-order subgroup.
    """
    p, q = generate_safe_prime(bits)
    # Find a generator g of the subgroup of order q
    while True:
        h = random.randrange(2, p - 1)
        g = mod_exp(h, 2, p)          # g = h^((p-1)/q) = h^2 for safe primes
        if g != 1:
            break
    return p, q, g


def schnorr_keygen(p: int, q: int, g: int):
    """
    Generate a Schnorr key pair.
    Returns (x, y) where x is the private key and y = g^x mod p is the public key.
    """
    x = random.randrange(1, q)
    y = mod_exp(g, x, p)
    return x, y


def schnorr_sign(m: str, ID: str, x: int, p: int, q: int, g: int):
    """
    Sign message m under identity ID with private key x.

    Each call generates a fresh random nonce k ∈ Z_q.
      R_i  = g^k  mod p
      e_i  = SHA256(m || R_i || ID_i)
      s_i  = k + e_i * x  mod q

    Returns: (str(R), str(s))
    """
    k = random.randrange(1, q)
    R = mod_exp(g, k, p)
    e_bytes = hashlib.sha256(f"{m}{R}{ID}".encode('utf-8')).digest()
    e = int.from_bytes(e_bytes, 'big')
    s = (k + e * x) % q
    return str(R), str(s)


def schnorr_verify(m: str, ID: str, R_str: str, s_str: str,
                   y: int, p: int, q: int, g: int) -> bool:
    """
    Verify a Schnorr signature (R, s) for message m and identity ID.

    Recompute e = SHA256(m || R || ID).
    Accept iff  g^s ≡ R · y^e  (mod p).
    """
    R = int(R_str)
    s = int(s_str)
    e_bytes = hashlib.sha256(f"{m}{R}{ID}".encode('utf-8')).digest()
    e = int.from_bytes(e_bytes, 'big')
    lhs = mod_exp(g, s, p)
    rhs = (R * mod_exp(y, e, p)) % p
    return lhs == rhs


# ---------------------------------------------------------------------------
# C. Symmetric Encryption  (AES-256-CBC + manual PKCS#7)
# ---------------------------------------------------------------------------

def pkcs7_pad(data: bytes, block_size: int = 16) -> bytes:
    """Apply PKCS#7 padding to reach a multiple of block_size."""
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len] * pad_len)


def pkcs7_unpad(data: bytes, block_size: int = 16) -> bytes:
    """Remove and validate PKCS#7 padding."""
    if not data:
        raise ValueError("Empty data")
    pad_len = data[-1]
    if pad_len < 1 or pad_len > block_size:
        raise ValueError(f"Invalid padding byte: {pad_len}")
    for byte in data[-pad_len:]:
        if byte != pad_len:
            raise ValueError("Inconsistent padding bytes")
    return data[:-pad_len]


def aes_cbc_encrypt(key: bytes, plaintext: bytes) -> bytes:
    """
    Encrypt plaintext with AES-256-CBC using a random IV.
    Output: IV (16 bytes) || ciphertext.
    """
    iv = os.urandom(16)
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    enc = cipher.encryptor()
    padded = pkcs7_pad(plaintext)
    return iv + enc.update(padded) + enc.finalize()


def aes_cbc_decrypt(key: bytes, data: bytes) -> bytes:
    """
    Decrypt AES-256-CBC ciphertext (IV prepended).
    Raises ValueError on bad padding.
    """
    if len(data) < 32:
        raise ValueError("Ciphertext too short")
    iv, ciphertext = data[:16], data[16:]
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    dec = cipher.decryptor()
    padded = dec.update(ciphertext) + dec.finalize()
    return pkcs7_unpad(padded)


def det_aes_cbc_encrypt(key: bytes, plaintext: bytes) -> bytes:
    """
    Deterministic AES-256-CBC (zero IV) so that independent nodes
    encrypt the *same* session key material to the *same* ciphertext,
    allowing the client to collect ticket_payloads from any node.
    """
    iv = b'\x00' * 16
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    enc = cipher.encryptor()
    padded = pkcs7_pad(plaintext)
    return iv + enc.update(padded) + enc.finalize()


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def get_base_ticket_json(ticket_dict: dict) -> str:
    """
    Return a canonical JSON string of the ticket with an empty signatures list.
    This is the message m that every authority signs/verifies.
    """
    copy = dict(ticket_dict)
    copy['signatures'] = []
    return json.dumps(copy, sort_keys=True)

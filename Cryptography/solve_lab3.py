#!/usr/bin/env python3
"""
Lab 3 - Asymmetric Encryption : complete solver
================================================

Usage:
    python3 solve_lab3.py [path/to/Lab3-Asymmetric-Encryption]

Needs Python 3.8+ and ONE AES library (only Question 5 uses it):
    pip install cryptography        (or)        pip install pycryptodome

Everything else uses only the Python standard library, so you can see
exactly what the maths is doing (no magic black boxes).
"""

import hashlib
import sys
from math import gcd, isqrt
from pathlib import Path

# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------

def read_params(path):
    """Read lines like 'n = 1234' or 'iv = abcd...' into a dictionary."""
    params = {}
    for line in Path(path).read_text().splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            params[key.strip()] = value.strip()
    return params


def int_to_text(number):
    """Turn a big integer back into readable text (RSA messages are numbers)."""
    length = (number.bit_length() + 7) // 8
    return number.to_bytes(length, "big").decode()


def integer_nth_root(x, k):
    """
    Exact integer k-th root of x using binary search.
    (Python's x ** (1/3) uses floats and breaks on huge numbers.)
    """
    lo, hi = 0, 1 << (x.bit_length() // k + 1)
    while lo < hi:
        mid = (lo + hi) // 2
        if mid ** k < x:
            lo = mid + 1
        else:
            hi = mid
    return lo


def extended_gcd(a, b):
    """Return (g, x, y) such that a*x + b*y = g = gcd(a, b)."""
    if b == 0:
        return a, 1, 0
    g, x, y = extended_gcd(b, a % b)
    return g, y, x - (a // b) * y


def rsa_decrypt_with_factors(c, e, p, q):
    """Classic RSA decryption once you know the two secret primes."""
    n = p * q
    phi = (p - 1) * (q - 1)          # Euler's totient
    d = pow(e, -1, phi)              # private key: modular inverse of e
    return pow(c, d, n)              # m = c^d mod n


# --------------------------------------------------------------------------
# Question 1 - RSA 101 : p and q are handed to us
# --------------------------------------------------------------------------

def solve_q1(folder):
    d = read_params(folder / "question-1" / "rsa101.txt")
    p, q, e, c = (int(d[k]) for k in ("p", "q", "e", "c"))
    m = rsa_decrypt_with_factors(c, e, p, q)
    return int_to_text(m)


# --------------------------------------------------------------------------
# Question 2 - Tiny exponent (e = 3) and no padding : just take a cube root
# --------------------------------------------------------------------------

def solve_q2(folder):
    d = read_params(folder / "question-2" / "public.txt")
    c = int(d["c"])
    e = int(d["e"])                  # 3
    m = integer_nth_root(c, e)       # message^3 never wrapped around n!
    assert m ** e == c, "cube root was not exact - attack does not apply"
    return int_to_text(m)


# --------------------------------------------------------------------------
# Question 3 - Primes too close together : Fermat factorisation
# --------------------------------------------------------------------------

def fermat_factor(n, max_steps=1_000_000):
    """
    Write n = a^2 - b^2 = (a-b)(a+b).
    If p and q are close, a is just above sqrt(n) and b is tiny.
    """
    a = isqrt(n)
    if a * a < n:
        a += 1
    for _ in range(max_steps):
        b2 = a * a - n
        b = isqrt(b2)
        if b * b == b2:
            return a - b, a + b
        a += 1
    raise ValueError("Fermat failed - primes are not close enough")


def solve_q3(folder):
    d = read_params(folder / "question-3" / "public.txt")
    n, e, c = (int(d[k]) for k in ("n", "e", "c"))
    p, q = fermat_factor(n)
    m = rsa_decrypt_with_factors(c, e, p, q)
    return int_to_text(m)


# --------------------------------------------------------------------------
# Question 4 - Same message, same n, two different e : common modulus attack
# --------------------------------------------------------------------------

def solve_q4(folder):
    d = read_params(folder / "question-4" / "intercept.txt")
    n = int(d["n"])
    e1, c1 = int(d["e1"]), int(d["c1"])
    e2, c2 = int(d["e2"]), int(d["c2"])

    g, a, b = extended_gcd(e1, e2)   # a*e1 + b*e2 = 1
    assert g == 1, "exponents must be coprime for this attack"

    # One of a, b is negative -> use the modular inverse of that ciphertext.
    if a < 0:
        c1, a = pow(c1, -1, n), -a
    if b < 0:
        c2, b = pow(c2, -1, n), -b

    m = (pow(c1, a, n) * pow(c2, b, n)) % n   # = m^(a*e1 + b*e2) = m^1
    return int_to_text(m)


# --------------------------------------------------------------------------
# Question 5 - Diffie-Hellman with a tiny prime, then AES-CBC
# --------------------------------------------------------------------------

def discrete_log_bruteforce(g, target, p):
    """Find x with g^x = target (mod p) by trying 1, 2, 3, ... (p is tiny)."""
    value = 1
    for x in range(1, p):
        value = (value * g) % p
        if value == target:
            return x
    raise ValueError("no solution")


def aes_cbc_decrypt(key, iv, ciphertext):
    try:                                           # preferred: 'cryptography'
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
        return dec.update(ciphertext) + dec.finalize()
    except ImportError:                            # fallback: 'pycryptodome'
        from Crypto.Cipher import AES
        return AES.new(key, AES.MODE_CBC, iv).decrypt(ciphertext)


def remove_pkcs7(data):
    """AES works in 16-byte blocks; the last block is padded with N bytes of value N."""
    return data[: -data[-1]]


def solve_q5(folder):
    d = read_params(folder / "question-5" / "exchange.txt")
    p, g, A, B = (int(d[k]) for k in ("p", "g", "A", "B"))
    iv = bytes.fromhex(d["iv"])
    ciphertext = bytes.fromhex(d["ciphertext"])

    a = discrete_log_bruteforce(g, A, p)      # Alice's secret exponent
    shared_secret = pow(B, a, p)              # = g^(a*b) mod p

    # Key derivation used by the challenge: SHA-256 of the decimal string,
    # first 16 bytes -> AES-128 key.
    key = hashlib.sha256(str(shared_secret).encode()).digest()[:16]
    plaintext = remove_pkcs7(aes_cbc_decrypt(key, iv, ciphertext))
    return plaintext.decode()


# --------------------------------------------------------------------------

def main():
    folder = Path(sys.argv[1] if len(sys.argv) > 1 else "Lab3-Asymmetric-Encryption")
    solvers = [
        ("Q1  RSA 101 (p and q given)", solve_q1),
        ("Q2  Small exponent e = 3   ", solve_q2),
        ("Q3  Close primes (Fermat)  ", solve_q3),
        ("Q4  Common modulus attack  ", solve_q4),
        ("Q5  Diffie-Hellman + AES   ", solve_q5),
    ]
    for name, fn in solvers:
        try:
            print(f"{name} -> {fn(folder)}")
        except Exception as exc:                  # keep going if one fails
            print(f"{name} -> FAILED: {exc}")


if __name__ == "__main__":
    main()

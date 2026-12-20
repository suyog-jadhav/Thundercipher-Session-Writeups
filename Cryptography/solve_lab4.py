#!/usr/bin/env python3
"""
Lab 4 - Hashing and Signatures : complete solver
=================================================

Usage:
    python3 solve_lab4.py [path/to/Lab4-Hashing-and-Signatures]

Needs the 'cryptography' package for Questions 4 and 5:
    pip install cryptography
"""

import base64
import hashlib
import hmac
import itertools
import string
import sys
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def read_params(path):
    params = {}
    for line in Path(path).read_text().splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            params[key.strip()] = value.strip()
    return params


# A small built-in password list. Real tools (hashcat/John) ship millions of
# entries from leaked password dumps (e.g. rockyou.txt); this short list is
# only enough to demonstrate the idea here.
COMMON_PASSWORDS = """
123456 password 123456789 12345678 12345 1234567 qwerty abc123 111111
dragon baseball football letmein monkey shadow master qwertyuiop
mustang michael 654321 superman trustno1 jordan jennifer zxcvbnm asdfgh
hunter buster soccer harley batman andrew tigger sunshine iloveyou
charlie robert thomas hockey ranger daniel starwars
george computer michelle jessica pepper zxcvbn 555555 11111111
freedom 777777 pass maggie aaaaaa ginger princess joshua cheese
amanda summer love ashley nicole chelsea biteme matthew access yankees
dallas austin thunder taylor
captain hammer raiders sniper buddy phoenix joseph diamond liverpool
florida rockyou admin1 adobe123 photoshop sharon smokey
""".split()


# --------------------------------------------------------------------------
# Question 1 - Identify a hash's algorithm by its length, then crack it
#              (common, unsalted passwords fall to a plain wordlist).
# --------------------------------------------------------------------------

HASH_ALGOS_BY_HEX_LENGTH = {32: hashlib.md5, 40: hashlib.sha1, 64: hashlib.sha256}


def solve_q1(folder):
    results = []
    for line in (folder / "question-1" / "hashes.txt").read_text().splitlines():
        if ":" not in line:
            continue
        label, digest = (p.strip() for p in line.split(":", 1))
        algo = HASH_ALGOS_BY_HEX_LENGTH[len(digest)]
        cracked = None
        for word in COMMON_PASSWORDS:
            if algo(word.encode()).hexdigest() == digest:
                cracked = word
                break
        results.append((label, algo.__name__.replace("openssl_", ""), digest, cracked))
    return results


# --------------------------------------------------------------------------
# Question 2 - Salted hash with a numeric PIN (the salt is used as literal
#              ASCII text here, not decoded from hex - always check both!)
# --------------------------------------------------------------------------

def solve_q2(folder):
    d = read_params(folder / "question-2" / "shadow.txt")
    salt_text = d["salt"].encode()           # used AS TEXT, not hex-decoded
    target = d["hash"]

    for length in range(1, 9):
        for number in range(10 ** length):
            pin = str(number).zfill(length).encode()
            if hashlib.sha256(salt_text + pin).hexdigest() == target:
                return pin.decode()
    raise ValueError("PIN not found up to 8 digits")


# --------------------------------------------------------------------------
# Question 3 - HMAC-SHA256 "cookie" signed with a very short, brute-forceable
#              key. Once we have the key we can forge a new, higher-privilege
#              cookie with a perfectly valid signature.
# --------------------------------------------------------------------------

def crack_hmac_key(message, target_hex, alphabet, max_length=4):
    target = bytes.fromhex(target_hex)
    for length in range(1, max_length + 1):
        for tup in itertools.product(alphabet, repeat=length):
            key = "".join(tup).encode()
            if hmac.new(key, message, hashlib.sha256).digest() == target:
                return key
    return None


def solve_q3(folder):
    d = read_params(folder / "question-3" / "cookie.txt")
    message = d["message"].encode()
    target = d["hmac_sha256"]

    alphabet = string.ascii_lowercase + string.digits + "_"
    key = crack_hmac_key(message, target, alphabet)
    if key is None:
        raise ValueError("key not found within the search budget")

    forged_message = message.replace(b"role=guest", b"role=admin")
    forged_tag = hmac.new(key, forged_message, hashlib.sha256).hexdigest()
    return key.decode(), forged_message.decode(), forged_tag


# --------------------------------------------------------------------------
# Question 4 - RSA signature verification: only ONE of eight "orders" carries
#              a genuine signature from the real private key.
# --------------------------------------------------------------------------

def solve_q4(folder):
    public_key = serialization.load_pem_public_key(
        (folder / "question-4" / "public_key.pem").read_bytes()
    )
    messages_dir = folder / "question-4" / "messages"

    verified = []
    for i in range(1, 9):
        message = (messages_dir / f"order_{i}.txt").read_bytes()
        signature = base64.b64decode((messages_dir / f"order_{i}.sig").read_bytes())
        try:
            public_key.verify(signature, message, padding.PKCS1v15(), hashes.SHA256())
            verified.append((i, message.decode()))
        except Exception:
            pass
    return verified


# --------------------------------------------------------------------------
# Question 5 - ECDSA (secp256k1) nonce reuse: two signatures that share the
#              same r value leak the private key with simple algebra.
# --------------------------------------------------------------------------

# secp256k1 domain parameters (standard, public constants - not secret!)
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
A_COEFF = 0
GX = 55066263022277343669578718895168534326250603453777594175500187360389116729240
GY = 32670510020758816978083085130507043184471273380659243275938904335757337482424


def ec_add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    if p1[0] == p2[0] and (p1[1] + p2[1]) % P == 0:
        return None
    if p1 == p2:
        slope = (3 * p1[0] * p1[0] + A_COEFF) * pow(2 * p1[1], -1, P) % P
    else:
        slope = (p2[1] - p1[1]) * pow((p2[0] - p1[0]) % P, -1, P) % P
    x3 = (slope * slope - p1[0] - p2[0]) % P
    y3 = (slope * (p1[0] - x3) - p1[1]) % P
    return (x3, y3)


def ec_multiply(k, point):
    result = None
    while k:
        if k & 1:
            result = ec_add(result, point)
        point = ec_add(point, point)
        k >>= 1
    return result


def recover_private_key_from_nonce_reuse(z1, r1, s1, z2, r2, s2):
    assert r1 == r2, "this attack needs two signatures with the SAME r"
    k = ((z1 - z2) * pow((s1 - s2) % N, -1, N)) % N          # the reused nonce
    d = ((s1 * k - z1) * pow(r1, -1, N)) % N                  # the private key
    return d, k


def solve_q5(folder):
    d = read_params(folder / "question-5" / "signatures.txt")
    Qx, Qy = int(d["Qx"], 16), int(d["Qy"], 16)
    r1, s1 = int(d["r1"], 16), int(d["s1"], 16)
    r2, s2 = int(d["r2"], 16), int(d["s2"], 16)
    z1 = int.from_bytes(hashlib.sha256(d["message1"].encode()).digest(), "big") % N
    z2 = int.from_bytes(hashlib.sha256(d["message2"].encode()).digest(), "big") % N

    private_key, nonce = recover_private_key_from_nonce_reuse(z1, r1, s1, z2, r2, s2)

    # sanity check: does private_key * G really equal the published public key?
    check = ec_multiply(private_key, (GX, GY))
    assert check == (Qx, Qy), "recovered key does not match the public key!"

    # decrypt the flag: AES-128-CBC, key = SHA-256(private key bytes)[:16]
    blob = (folder / "question-5" / "flag.enc").read_bytes()
    iv, ciphertext = blob[:16], blob[16:]
    aes_key = hashlib.sha256(private_key.to_bytes(32, "big")).digest()[:16]
    decryptor = Cipher(algorithms.AES(aes_key), modes.CBC(iv)).decryptor()
    plain = decryptor.update(ciphertext) + decryptor.finalize()
    message = plain[: -plain[-1]].decode()

    return private_key, nonce, message


# --------------------------------------------------------------------------

def main():
    folder = Path(sys.argv[1] if len(sys.argv) > 1 else "Lab4-Hashing-and-Signatures")

    print("Q1  Identify + crack weak hashes:")
    for label, algo, digest, cracked in solve_q1(folder):
        print(f"      hash {label} ({algo}, {len(digest)*4} bits) -> {cracked}")

    pin = solve_q2(folder)
    print(f"Q2  Salted PIN cracking               -> PIN = {pin}")

    key, forged_msg, forged_tag = solve_q3(folder)
    print(f"Q3  HMAC key brute force (key={key!r})")
    print(f"      forged cookie : {forged_msg}")
    print(f"      forged tag    : {forged_tag}")

    verified = solve_q4(folder)
    print("Q4  RSA signature verification:")
    for i, message in verified:
        print(f"      order_{i}.txt is GENUINE -> {message}")

    private_key, nonce, message = solve_q5(folder)
    print("Q5  ECDSA nonce-reuse attack:")
    print(f"      recovered nonce k  = {hex(nonce)}")
    print(f"      recovered priv key = {hex(private_key)}")
    print(f"      decrypted flag     -> {message}")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""
Lab 6 - Crypto Attacks and Implementation Mistakes : complete solver
=====================================================================

Usage:
    python3 solve_lab6.py [path/to/Lab6-Crypto-Attacks]           # Questions 1-3
    python3 solve_lab6.py --q4 <host> <port>                      # live CBC bit-flip service
    python3 solve_lab6.py --q5 <host> <port>                      # live padding-oracle service

Needs:
    pip install cryptography
"""

import datetime
import socket
import sys
from math import isqrt
from pathlib import Path

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def read_params(path):
    params = {}
    for line in Path(path).read_text().splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            params[key.strip()] = value.strip()
    return params


# --------------------------------------------------------------------------
# Question 1 - Hastad's broadcast attack: e=3, same message sent to three
#              recipients under three different moduli with no padding.
# --------------------------------------------------------------------------

def extended_gcd(a, b):
    if b == 0:
        return a, 1, 0
    g, x, y = extended_gcd(b, a % b)
    return g, y, x - (a // b) * y


def crt(residues, moduli):
    total_modulus = 1
    for m in moduli:
        total_modulus *= m
    result = 0
    for r, m in zip(residues, moduli):
        partial = total_modulus // m
        _, inverse, _ = extended_gcd(partial, m)
        result += r * partial * inverse
    return result % total_modulus


def integer_cube_root(x):
    lo, hi = 0, 1 << (x.bit_length() // 3 + 1)
    while lo < hi:
        mid = (lo + hi) // 2
        if mid ** 3 < x:
            lo = mid + 1
        else:
            hi = mid
    return lo


def solve_q1(folder):
    d = read_params(folder / "question-1" / "broadcast.txt")
    n = [int(d["n1"]), int(d["n2"]), int(d["n3"])]
    c = [int(d["c1"]), int(d["c2"]), int(d["c3"])]

    combined = crt(c, n)           # combined ≡ m^3 (mod n1*n2*n3)
    m = integer_cube_root(combined)
    assert m ** 3 == combined, "cube root was not exact"
    return m.to_bytes((m.bit_length() + 7) // 8, "big").decode()


# --------------------------------------------------------------------------
# Question 2 - Wiener's attack: a huge public exponent e implies a small,
#              guessable private exponent d, recoverable via continued
#              fractions of e/n.
# --------------------------------------------------------------------------

def continued_fraction(numerator, denominator):
    terms = []
    while denominator:
        q = numerator // denominator
        terms.append(q)
        numerator, denominator = denominator, numerator - q * denominator
    return terms


def convergents(terms):
    nums, dens = [], []
    for i, term in enumerate(terms):
        if i == 0:
            n, d = term, 1
        elif i == 1:
            n, d = term * terms[0] + 1, term
        else:
            n, d = term * nums[-1] + nums[-2], term * dens[-1] + dens[-2]
        nums.append(n)
        dens.append(d)
    return list(zip(nums, dens))


def wiener_attack(e, n):
    for k, d in convergents(continued_fraction(e, n)):
        if k == 0 or (e * d - 1) % k != 0:
            continue
        phi = (e * d - 1) // k
        # p and q are the roots of x^2 - (n - phi + 1) x + n = 0
        b = n - phi + 1
        discriminant = b * b - 4 * n
        if discriminant < 0:
            continue
        root = isqrt(discriminant)
        if root * root == discriminant and (b - root) % 2 == 0:
            return d
    return None


def solve_q2(folder):
    d = read_params(folder / "question-2" / "public.txt")
    n, e, c = int(d["n"]), int(d["e"]), int(d["c"])

    private_d = wiener_attack(e, n)
    if private_d is None:
        raise ValueError("Wiener's attack did not find a small d")

    m = pow(c, private_d, n)
    return m.to_bytes((m.bit_length() + 7) // 8, "big").decode()


# --------------------------------------------------------------------------
# Question 3 - Python's random module (Mersenne Twister) was seeded with
#              int(time.time()). server.log narrows the seed to a one-hour
#              window, small enough to brute force completely.
# --------------------------------------------------------------------------

def pkcs7_unpad_if_valid(data):
    if not data:
        return None
    pad_len = data[-1]
    if 1 <= pad_len <= 16 and data[-pad_len:] == bytes([pad_len]) * pad_len:
        return data[:-pad_len]
    return None


def solve_q3(folder):
    import random  # imported here: only needed for this reproduction attack

    ciphertext = bytes.fromhex((folder / "question-3" / "output.txt").read_text().strip())
    log_text = (folder / "question-3" / "server.log").read_text()

    # Pull the two UTC timestamps out of server.log to bound the search window.
    import re

    timestamps = re.findall(r"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) UTC", log_text)
    start = int(
        datetime.datetime.strptime(timestamps[0], "%Y-%m-%d %H:%M:%S")
        .replace(tzinfo=datetime.timezone.utc)
        .timestamp()
    )
    end = int(
        datetime.datetime.strptime(timestamps[1], "%Y-%m-%d %H:%M:%S")
        .replace(tzinfo=datetime.timezone.utc)
        .timestamp()
    )

    for seed in range(start, end + 1):
        random.seed(seed)
        key = random.getrandbits(128).to_bytes(16, "big")
        iv = random.getrandbits(128).to_bytes(16, "big")
        decryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
        plaintext = decryptor.update(ciphertext) + decryptor.finalize()
        unpadded = pkcs7_unpad_if_valid(plaintext)
        if unpadded and unpadded.startswith(b"ThunderCipher{"):
            return seed, unpadded.decode()

    raise ValueError("no seed in the server.log window produced the flag")


# --------------------------------------------------------------------------
# Question 4 (live service) - CBC bit-flipping. The server encrypts
# "role=guest;uid=1003;team=thunder" and hands us IV||ciphertext. "guest"
# and "admin" are both 5 letters, and both fall inside the FIRST ciphertext
# block - so flipping the matching bytes of the IV flips only that word in
# the first plaintext block, without touching (or needing to predict) any
# other block.
# --------------------------------------------------------------------------

PROFILE_TEMPLATE = b"role=guest;uid=1003;team=thunder"


def solve_q4(host, port):
    sock = socket.create_connection((host, port), timeout=10)
    f = sock.makefile("rwb")

    f.readline()                                    # banner
    f.readline()                                    # "Your session token..."
    token = bytes.fromhex(f.readline().decode().strip())
    f.readline()                                    # "Only role=admin may..."

    iv, ciphertext = bytearray(token[:16]), token[16:]

    old_word, new_word = b"guest", b"admin"
    start = PROFILE_TEMPLATE.index(old_word)
    for i in range(len(old_word)):
        iv[start + i] ^= old_word[i] ^ new_word[i]

    forged = bytes(iv) + ciphertext
    f.write((forged.hex() + "\n").encode())
    f.flush()
    return f.readline().decode().strip()


# --------------------------------------------------------------------------
# Question 5 (live service) - Classic CBC padding-oracle attack (Vaudenay).
# The server tells us only VALID/INVALID for any IV||ciphertext we send. We
# use that single bit of information, 256 guesses at a time, to recover the
# entire plaintext one byte at a time - without ever knowing the AES key.
# --------------------------------------------------------------------------

class PaddingOracle:
    def __init__(self, host, port):
        self.sock = socket.create_connection((host, port), timeout=10)
        self.file = self.sock.makefile("rwb")

    def readline(self):
        return self.file.readline().decode().strip()

    def is_valid(self, blob):
        self.file.write((blob.hex() + "\n").encode())
        self.file.flush()
        return self.readline() == "VALID"


def decrypt_block_with_oracle(oracle, prev_block, target_block):
    intermediate = bytearray(16)   # AES-decrypt(target_block) before XOR-ing with prev_block
    plaintext = bytearray(16)

    for pad_val in range(1, 17):
        pos = 16 - pad_val
        found = None

        for guess in range(256):
            fake_prev = bytearray(16)
            fake_prev[pos] = guess
            for i in range(pos + 1, 16):
                fake_prev[i] = intermediate[i] ^ pad_val

            if not oracle.is_valid(bytes(fake_prev) + target_block):
                continue

            if pad_val == 1:
                # Rule out the rare false positive where this also happens
                # to look like a valid, longer 0x02 0x02 padding.
                check = bytearray(fake_prev)
                check[pos - 1] ^= 0xFF
                if not oracle.is_valid(bytes(check) + target_block):
                    continue

            found = guess
            break

        if found is None:
            raise RuntimeError(f"oracle gave no valid byte at position {pos}")

        intermediate[pos] = found ^ pad_val
        plaintext[pos] = intermediate[pos] ^ prev_block[pos]

    return bytes(plaintext)


def solve_q5(host, port):
    oracle = PaddingOracle(host, port)
    oracle.readline()                                      # banner
    oracle.readline()                                      # "Encrypted prophecy..."
    blob = bytes.fromhex(oracle.readline())
    oracle.readline()                                       # "Send any IV||ciphertext..."

    iv, ciphertext = blob[:16], blob[16:]
    blocks = [iv] + [ciphertext[i : i + 16] for i in range(0, len(ciphertext), 16)]

    plaintext = b""
    for i in range(1, len(blocks)):
        plaintext += decrypt_block_with_oracle(oracle, blocks[i - 1], blocks[i])

    pad_len = plaintext[-1]
    return plaintext[:-pad_len].decode()


# --------------------------------------------------------------------------

def main():
    if len(sys.argv) >= 2 and sys.argv[1] == "--q4":
        host, port = sys.argv[2], int(sys.argv[3])
        print("Q4  CBC bit-flipping ->", solve_q4(host, port))
        return
    if len(sys.argv) >= 2 and sys.argv[1] == "--q5":
        host, port = sys.argv[2], int(sys.argv[3])
        print("Q5  CBC padding-oracle attack ->", solve_q5(host, port))
        return

    folder = Path(sys.argv[1] if len(sys.argv) > 1 else "Lab6-Crypto-Attacks")

    print("Q1  Hastad's broadcast attack (e=3) ->", solve_q1(folder))
    print("Q2  Wiener's attack (small d)       ->", solve_q2(folder))

    seed, flag = solve_q3(folder)
    print(f"Q3  Mersenne Twister seed = {seed} -> {flag}")

    print()
    print("Q4 and Q5 are live network services. Run separately, e.g.:")
    print("    python3 solve_lab6.py --q4 <host> 1337")
    print("    python3 solve_lab6.py --q5 <host> 1338")


if __name__ == "__main__":
    main()

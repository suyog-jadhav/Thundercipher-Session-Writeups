#!/usr/bin/env python3
"""
Lab 2 - Symmetric Encryption : complete solver
================================================

Usage:
    python3 solve_lab2.py [path/to/Lab2-Symmetric-Encryption]

Needs ONE AES library (only Questions 4 and 5 use it):
    pip install cryptography
"""

import collections
import hashlib
import sys
from pathlib import Path

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


# --------------------------------------------------------------------------
# Question 1 - Single-byte XOR "encryption"
# --------------------------------------------------------------------------

def solve_q1(folder):
    ct = bytes.fromhex((folder / "question-1" / "ciphertext.hex").read_text().strip())
    # Several keys can make every byte "printable"; score each candidate by how
    # much it looks like English (lots of letters/spaces) and keep the best one.
    candidates = []
    for key in range(256):
        plain = bytes(b ^ key for b in ct)
        if all(32 <= c < 127 for c in plain):          # every byte looks printable
            candidates.append((key, plain))
    for key, plain in candidates:                      # the flag text is unmistakable
        if b"ThunderCipher{" in plain:
            return plain.decode(), key
    if candidates:                                      # fallback: just return the first
        key, plain = candidates[0]
        return plain.decode(), key
    raise ValueError("no single-byte key produced printable text")


# --------------------------------------------------------------------------
# Question 2 - Detect AES-ECB mode (no decryption possible or required)
# --------------------------------------------------------------------------

def solve_q2(folder):
    """
    AES in ECB mode encrypts every 16-byte block independently, so identical
    plaintext blocks ALWAYS produce identical ciphertext blocks. We just look
    for a ciphertext with repeated 16-byte blocks - that line is the one
    using ECB. We can detect it; we cannot decrypt it without the key, and
    that gap is exactly the lesson of this question.
    """
    lines = [
        bytes.fromhex(line.strip())
        for line in (folder / "question-2" / "ciphertexts.txt").read_text().splitlines()
        if line.strip()
    ]
    for line_no, line in enumerate(lines, start=1):
        blocks = [line[i : i + 16] for i in range(0, len(line), 16)]
        counts = collections.Counter(blocks)
        repeats = counts.most_common(1)[0][1]
        if repeats > 1:
            return line_no, repeats, len(blocks)
    return None


# --------------------------------------------------------------------------
# Question 3 - Repeating-key XOR broken via a known-plaintext crib
# --------------------------------------------------------------------------

def solve_q3(folder, crib=b"ThunderCipher{"):
    ct = bytes.fromhex((folder / "question-3" / "ciphertext.hex").read_text().strip())
    keystream_start = bytes(c ^ p for c, p in zip(ct, crib))

    # the keystream itself repeats; find the short repeating unit
    for length in range(1, len(keystream_start) + 1):
        unit = keystream_start[:length]
        if (unit * (len(keystream_start) // length + 1))[: len(keystream_start)] == keystream_start:
            key = unit
            break
    plain = bytes(c ^ key[i % len(key)] for i, c in enumerate(ct))
    return plain.decode(), key


# --------------------------------------------------------------------------
# Question 4 - AES-CBC vault locked with a weak 4-digit PIN
# --------------------------------------------------------------------------

def looks_like_valid_plaintext(data):
    """
    Checks PKCS#7 padding AND that the unpadded bytes are printable text.
    Padding alone has a 1-in-256 chance of looking valid by pure luck, so we
    also require the message itself to be readable - that combination is
    what makes this a reliable "did we find the right PIN?" test.
    """
    if not data:
        return False
    pad_len = data[-1]
    if not (1 <= pad_len <= 16 and data[-pad_len:] == bytes([pad_len]) * pad_len):
        return False
    message = data[:-pad_len]
    return bool(message) and all(32 <= b < 127 for b in message)


def solve_q4(folder):
    blob = (folder / "question-4" / "vault.bin").read_bytes()
    iv, ciphertext = blob[:16], blob[16:]

    for pin_number in range(10000):
        pin = f"{pin_number:04d}"
        key = hashlib.sha256(pin.encode()).digest()[:16]
        decryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
        plain = decryptor.update(ciphertext) + decryptor.finalize()
        if looks_like_valid_plaintext(plain):
            pad_len = plain[-1]
            return plain[:-pad_len].decode(), pin
    raise ValueError("no 4-digit PIN worked")


# --------------------------------------------------------------------------
# Question 5 - CTR/stream nonce reuse: two-time pad
# --------------------------------------------------------------------------

def solve_q5(folder):
    known_plain = (folder / "question-5" / "announcement.txt").read_bytes()
    known_cipher = (folder / "question-5" / "announcement.enc").read_bytes()
    target_cipher = (folder / "question-5" / "secret.enc").read_bytes()

    keystream = bytes(p ^ c for p, c in zip(known_plain, known_cipher))
    secret = bytes(c ^ k for c, k in zip(target_cipher, keystream))
    return secret.decode()


# --------------------------------------------------------------------------

def main():
    folder = Path(sys.argv[1] if len(sys.argv) > 1 else "Lab2-Symmetric-Encryption")

    text, key = solve_q1(folder)
    print(f"Q1  Single-byte XOR (key=0x{key:02x})      -> {text}")

    result = solve_q2(folder)
    if result:
        line_no, repeats, total_blocks = result
        print(
            f"Q2  AES-ECB detection                -> line {line_no} has "
            f"{repeats} identical blocks out of {total_blocks} "
            "(ECB mode spotted; key unknown and unneeded)"
        )

    text, key = solve_q3(folder)
    print(f"Q3  Known-plaintext XOR (key={key!r}) -> {text}")

    text, pin = solve_q4(folder)
    print(f"Q4  AES-CBC weak PIN (PIN={pin})     -> {text}")

    text = solve_q5(folder)
    print(f"Q5  CTR nonce reuse                  -> {text}")


if __name__ == "__main__":
    main()

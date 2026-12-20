#!/usr/bin/env python3
"""
Lab 1 - Classical Ciphers : complete solver
============================================

Usage:
    python3 solve_lab1.py [path/to/Lab1-Classical-Ciphers]

Pure standard library. No extra packages needed.
"""

import base64
import collections
import math
import random
import re
import string
import sys
from pathlib import Path


# --------------------------------------------------------------------------
# Question 1 - Base64 (an encoding, not encryption)
# --------------------------------------------------------------------------

def solve_q1(folder):
    text = (folder / "question-1" / "transmission.txt").read_text()
    # the base64 blob is the one "word" containing only base64 characters
    b64 = re.search(r"[A-Za-z0-9+/=]{20,}", text).group()
    return base64.b64decode(b64).decode()


# --------------------------------------------------------------------------
# Question 2 - Three layers: binary -> hex -> base64
# --------------------------------------------------------------------------

def solve_q2(folder):
    bits = (folder / "question-2" / "layers.txt").read_text().split()
    hex_text = "".join(chr(int(b, 2)) for b in bits)   # binary -> ASCII hex text
    raw = bytes.fromhex(hex_text)                       # hex text -> raw bytes
    return base64.b64decode(raw).decode()                # those bytes are base64 text


# --------------------------------------------------------------------------
# Question 3 - Caesar cipher: try all 26 shifts, keep the one that reads as English
# --------------------------------------------------------------------------

def caesar_shift(text, key):
    out = []
    for ch in text:
        if ch.isalpha():
            base = ord("A") if ch.isupper() else ord("a")
            out.append(chr((ord(ch) - base + key) % 26 + base))
        else:
            out.append(ch)
    return "".join(out)


def solve_q3(folder):
    ct = (folder / "question-3" / "message.txt").read_text()
    for key in range(26):
        candidate = caesar_shift(ct, key)
        if "ThunderCipher{" in candidate:
            return candidate
    raise ValueError("no shift produced a flag")


# --------------------------------------------------------------------------
# Question 4 - Vigenere cipher: recover the key from a known "ThunderCipher"
#              crib, then decrypt the whole note.
# --------------------------------------------------------------------------

def vigenere(text, key, decrypt=True):
    out = []
    ki = 0
    for ch in text:
        if ch.isalpha():
            base = ord("A") if ch.isupper() else ord("a")
            shift = ord(key[ki % len(key)].lower()) - ord("a")
            if decrypt:
                shift = -shift
            out.append(chr((ord(ch) - base + shift) % 26 + base))
            ki += 1
        else:
            out.append(ch)
    return "".join(out)


def recover_vigenere_key(ciphertext, crib_cipher, crib_plain):
    """key[i] = ciphertext_letter[i] - plaintext_letter[i]  (mod 26)."""
    key_letters = []
    for c, p in zip(crib_cipher, crib_plain):
        key_letters.append(chr((ord(c.lower()) - ord(p.lower())) % 26 + ord("a")))
    return "".join(key_letters)


def find_period(key_stream):
    """key_stream looks like 'tormstormstor...' - find its shortest period length."""
    for length in range(1, len(key_stream) + 1):
        unit = key_stream[:length]
        if (unit * (len(key_stream) // length + 1))[: len(key_stream)] == key_stream:
            return length
    return len(key_stream)


def realign_key(key_stream, period, offset):
    """
    key_stream[j] is really K[(offset + j) mod period] for the TRUE key K
    (the crib starts `offset` letters into the message, not at position 0).
    Rebuild K so it is aligned to the very first letter of the ciphertext.
    """
    key = [""] * period
    for j, ch in enumerate(key_stream):
        key[(offset + j) % period] = ch
    return "".join(key)


def solve_q4(folder):
    ct = (folder / "question-4" / "note.txt").read_text()

    # Locate the mangled "ThunderCipher" right before the opening brace,
    # and count how many letters come before it (needed to fix the key's phase).
    m = re.search(r"([A-Za-z]{13})\{", ct)
    crib_cipher = m.group(1)
    crib_plain = "ThunderCipher"
    offset = sum(1 for c in ct[: m.start(1)] if c.isalpha())

    raw_key_stream = recover_vigenere_key(ct, crib_cipher, crib_plain)
    period = find_period(raw_key_stream)
    key = realign_key(raw_key_stream, period, offset)

    return vigenere(ct, key, decrypt=True), key


# --------------------------------------------------------------------------
# Question 5 - Simple substitution cipher: break it with frequency-informed
#              hill-climbing (quadgram scoring), seeded with a known crib.
# --------------------------------------------------------------------------

# A short built-in English corpus (from the Python standard library's own
# documentation text) is enough to build a quadgram model - no internet or
# extra files required.
import pydoc_data.topics as _topics  # small built-in corpus of English text


def build_quadgram_model():
    corpus = re.sub("[^A-Z]", "", " ".join(_topics.topics.values()).upper())
    counts = collections.Counter(corpus[i : i + 4] for i in range(len(corpus) - 3))
    total = sum(counts.values())
    floor = math.log10(0.01 / total)
    return {gram: math.log10(c / total) for gram, c in counts.items()}, floor


def score_text(letters, model, floor):
    return sum(model.get(letters[i : i + 4], floor) for i in range(len(letters) - 3))


def apply_key(letters, key):
    """key: cipher-letter -> plain-letter."""
    return "".join(key[c] for c in letters)


def crack_substitution(ciphertext, crib_map, seed_count=8, iterations=4000):
    model, floor = build_quadgram_model()
    letters_only = re.sub("[^A-Z]", "", ciphertext.upper())
    alphabet = string.ascii_uppercase

    best_overall = (-1e18, None)
    for seed in range(seed_count):
        rnd = random.Random(seed)
        free_cipher = [c for c in alphabet if c not in crib_map]
        free_plain = [p for p in alphabet if p not in crib_map.values()]
        rnd.shuffle(free_plain)

        key = dict(crib_map)
        key.update(zip(free_cipher, free_plain))

        best_score = score_text(apply_key(letters_only, key), model, floor)
        stall = 0
        while stall < iterations:
            a, b = rnd.sample(free_cipher, 2)
            key[a], key[b] = key[b], key[a]
            new_score = score_text(apply_key(letters_only, key), model, floor)
            if new_score > best_score:
                best_score, stall = new_score, 0
            else:
                key[a], key[b] = key[b], key[a]   # undo
                stall += 1

        if best_score > best_overall[0]:
            best_overall = (best_score, dict(key))

    return best_overall[1]


def decrypt_with_key(ciphertext, key):
    out = []
    for ch in ciphertext:
        if ch.isalpha():
            plain = key[ch.upper()]
            out.append(plain if ch.isupper() else plain.lower())
        else:
            out.append(ch)
    return "".join(out)


def solve_q5(folder):
    ct = (folder / "question-5" / "report.txt").read_text()
    # crib: the mangled word right before "{" decrypts to "ThunderCipher"
    mangled = re.search(r"([A-Za-z]{13})\{", ct).group(1)
    crib_map = dict(zip(mangled.upper(), "THUNDERCIPHER".upper()))
    key = crack_substitution(ct, crib_map)
    return decrypt_with_key(ct, key)


# --------------------------------------------------------------------------

def main():
    folder = Path(sys.argv[1] if len(sys.argv) > 1 else "Lab1-Classical-Ciphers")

    print("Q1  Base64                  ->", solve_q1(folder))
    print("Q2  Binary + hex + base64   ->", solve_q2(folder))
    print("Q3  Caesar cipher           ->", solve_q3(folder))

    q4_text, q4_key = solve_q4(folder)
    print(f"Q4  Vigenere (key='{q4_key}')   -> {q4_text}")

    print("Q5  Substitution (hill-climb) ->", solve_q5(folder))


if __name__ == "__main__":
    main()

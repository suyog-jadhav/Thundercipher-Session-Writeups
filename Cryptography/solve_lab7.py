#!/usr/bin/env python3
"""
Lab 7 - Final Challenge : complete solver
===========================================

Usage:
    python3 solve_lab7.py [path/to/Lab7-Final-Challenge]

Needs:
    pip install cryptography sympy
"""

import base64
import codecs
import collections
import re
import string
import sys
from pathlib import Path

import sympy
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def read_params(path):
    params = {}
    for line in Path(path).read_text().splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            params[key.strip()] = value.strip()
    return params


def integer_nth_root(x, k):
    """Exact integer k-th root via binary search (no float precision loss)."""
    lo, hi = 0, 1 << (x.bit_length() // k + 1)
    while lo < hi:
        mid = (lo + hi) // 2
        if mid ** k < x:
            lo = mid + 1
        else:
            hi = mid
    return lo


# --------------------------------------------------------------------------
# Question 1 - "Matryoshka": peel seven nested layers of encoding, each one
#              a different standard transform, with no labels telling you
#              which is which.
# --------------------------------------------------------------------------

def solve_q1(folder):
    """
    The layers turn out to be, outermost first:
      Base64 -> Ascii85 -> reversed string -> Base32 -> hex -> ROT13 -> Base64
    We don't hard-code that order - we try each known transform at every
    step and keep whichever one produces plausible output, so the same
    approach would work even if the exact layer order were shuffled.
    """
    blob = (folder / "question-1" / "matryoshka.txt").read_text().strip()

    def looks_textish(data):
        try:
            text = data.decode()
        except Exception:
            return False
        if not text:
            return False
        printable = sum(32 <= ord(c) < 127 or c in "\n\r\t" for c in text)
        return printable / len(text) > 0.9

    def try_transforms(text):
        """Return a list of (name, result_bytes) for every transform that succeeds."""
        results = []
        for name, fn in [
            ("base64", lambda s: base64.b64decode(s + "=" * (-len(s) % 4))),
            ("ascii85", base64.a85decode),
            ("base32", lambda s: base64.b32decode(s + "=" * (-len(s) % 8))),
            ("hex", bytes.fromhex),
        ]:
            try:
                out = fn(text)
                if looks_textish(out):
                    results.append((name, out))
            except Exception:
                continue
        return results

    layer = blob
    history = []
    for _ in range(20):
        if "ThunderCipher{" in layer:
            return layer, history

        text = layer.strip()
        decoded = try_transforms(text)
        if decoded:
            name, out = decoded[0]
            layer = out.decode()
            history.append(name)
            continue

        # No standard decode worked - try the two remaining transforms:
        # reversing the string, and ROT13.
        reversed_text = text[::-1]
        if try_transforms(reversed_text) or "ThunderCipher{" in reversed_text:
            layer = reversed_text
            history.append("reverse")
            continue

        rotated = codecs.decode(text, "rot_13")
        layer = rotated
        history.append("rot13")

    raise ValueError("ran out of layers without finding a flag")


# --------------------------------------------------------------------------
# Question 2 - "The intern's RSA": the modulus looks like ordinary RSA, but
#              it was built by multiplying together many small primes
#              instead of two large ones, so general-purpose factoring
#              (not a two-prime-specific trick like Fermat) finds it fast.
# --------------------------------------------------------------------------

def solve_q2(folder):
    d = read_params(folder / "question-2" / "public.txt")
    n, e, c = int(d["n"]), int(d["e"]), int(d["c"])

    factors = sympy.factorint(n, limit=10 ** 7)
    primes = list(factors.keys())
    assert all(power == 1 for power in factors.values()), "expected distinct primes"

    product = 1
    for p in primes:
        product *= p
    assert product == n, "factorization does not reconstruct n"

    phi = 1
    for p in primes:
        phi *= p - 1

    d_priv = pow(e, -1, phi)
    m = pow(c, d_priv, n)
    return len(primes), m.to_bytes((m.bit_length() + 7) // 8, "big").decode()


# --------------------------------------------------------------------------
# Question 3 - A custom stream cipher built on a Linear Congruential
#              Generator (LCG). The modulus M is public; a, c and the seed
#              are secret - but a few known plaintext bytes let us solve
#              for all three directly with simple algebra.
# --------------------------------------------------------------------------

def recover_lcg_parameters(states, modulus):
    """
    Given three consecutive LCG outputs s1, s2, s3 (where s_{i+1} = a*s_i + c mod M),
    solve for a and c:
        s2 - s1 = a*(s1 - s0)  -- but we only have s1,s2,s3, so use:
        s3 - s2 = a*(s2 - s1)  =>  a = (s3-s2) * (s2-s1)^-1  mod M
        c = s2 - a*s1          mod M
    """
    s1, s2, s3 = states
    a = ((s3 - s2) * pow((s2 - s1) % modulus, -1, modulus)) % modulus
    c = (s2 - a * s1) % modulus
    return a, c


def lcg_keystream(seed, a, c, modulus):
    s = seed
    while True:
        s = (a * s + c) % modulus
        yield s.to_bytes(4, "big")


def solve_q3(folder):
    modulus = 2 ** 31 - 1
    ciphertext = bytes.fromhex((folder / "question-3" / "ciphertext.hex").read_text().strip())

    crib = b"ThunderCipher{"                          # every flag starts this way
    keystream_prefix = bytes(c ^ p for c, p in zip(ciphertext, crib))
    states = [int.from_bytes(keystream_prefix[i : i + 4], "big") for i in range(0, 12, 4)]

    a, c = recover_lcg_parameters(states, modulus)

    # The first ciphertext block came from the FIRST generator output, i.e.
    # states[0] = (a*seed + c) mod M, so we can solve backwards for the seed.
    seed = ((states[0] - c) * pow(a, -1, modulus)) % modulus

    ks = lcg_keystream(seed, a, c, modulus)
    plaintext = b""
    for i in range(0, len(ciphertext), 4):
        block = ciphertext[i : i + 4]
        plaintext += bytes(p ^ k for p, k in zip(block, next(ks)))

    return a, c, seed, plaintext.decode()


# --------------------------------------------------------------------------
# Question 4 - "The Thunder Vault": a three-stage chain.
#   Stage A: decrypt memo.enc (Base64-wrapped Vigenere cipher) to read
#            instructions left by the vault's creator.
#   Stage B: those instructions reveal the AES key was RSA "wrapped" with
#            e=3 and NO padding - so unwrapping it is just an integer cube root.
#   Stage C: use that AES key to decrypt vault.bin (AES-128-CBC) and read
#            the final flag.
# --------------------------------------------------------------------------

def index_of_coincidence(text):
    n = len(text)
    counts = collections.Counter(text)
    if n < 2:
        return 0
    return sum(k * (k - 1) for k in counts.values()) / (n * (n - 1))


def best_vigenere_key_length(letters, max_length=20):
    scores = {}
    for length in range(1, max_length + 1):
        groups = [letters[i::length] for i in range(length)]
        scores[length] = sum(index_of_coincidence(g) for g in groups) / length
    # English text gives an IC around 0.065-0.070; pick the length closest to that
    return max(scores, key=scores.get)


ENGLISH_FREQ = {
    "E": 12.7, "T": 9.1, "A": 8.2, "O": 7.5, "I": 7.0, "N": 6.7, "S": 6.3,
    "H": 6.1, "R": 6.0, "D": 4.3, "L": 4.0, "C": 2.8, "U": 2.8, "M": 2.4,
    "W": 2.4, "F": 2.2, "G": 2.0, "Y": 2.0, "P": 1.9, "B": 1.5, "V": 1.0,
    "K": 0.8, "J": 0.15, "X": 0.15, "Q": 0.1, "Z": 0.07,
}


def crack_vigenere_key(letters, key_length):
    """
    A rough first guess per key letter, from single-letter frequency alone.
    On a short ciphertext (like this one) this often gets most, but not all,
    letters right - refine_key_with_quadgrams() below fixes the rest.
    """
    key = []
    for i in range(key_length):
        column = letters[i::key_length]
        counts = collections.Counter(column)
        best_shift = max(
            range(26),
            key=lambda shift: sum(
                count * ENGLISH_FREQ.get(chr((ord(ch) - 65 - shift) % 26 + 65), 0)
                for ch, count in counts.items()
            ),
        )
        key.append(chr(best_shift + 65))
    return "".join(key)


def build_quadgram_model():
    """A tiny built-in English quadgram model (same trick as Lab 1's
    substitution-cipher solver) - no internet or extra data file needed."""
    import math
    import pydoc_data.topics as topics

    corpus = re.sub("[^A-Z]", "", " ".join(topics.topics.values()).upper())
    counts = collections.Counter(corpus[i : i + 4] for i in range(len(corpus) - 3))
    total = sum(counts.values())
    floor = math.log10(0.01 / total)
    return {gram: math.log10(c / total) for gram, c in counts.items()}, floor


def score_letters(letters, model, floor):
    return sum(model.get(letters[i : i + 4], floor) for i in range(len(letters) - 3))


def refine_key_with_quadgrams(letters, key, model, floor):
    """
    Single-letter frequency gives a good starting point but can land one or
    two key letters wrong on a short message. Refine by trying all 26
    possibilities for each key position in turn, keeping whichever gives the
    best quadgram score - a coordinate-ascent search, repeated to convergence.
    """
    key = list(key)
    decrypted = vigenere_decrypt(letters, "".join(key))
    best_total = score_letters(decrypted, model, floor)

    for _ in range(10):                      # a handful of passes is always enough
        pass_improved = False
        for i in range(len(key)):
            best_letter, best_score = key[i], best_total
            for candidate in string.ascii_uppercase:
                if candidate == key[i]:
                    continue
                key[i] = candidate
                decrypted = vigenere_decrypt(letters, "".join(key))
                score = score_letters(decrypted, model, floor)
                if score > best_score:
                    best_score, best_letter = score, candidate
            key[i] = best_letter
            if best_score > best_total:
                best_total = best_score
                pass_improved = True
        if not pass_improved:
            break
    return "".join(key)


def vigenere_decrypt(text, key):
    out, key_index = [], 0
    for ch in text:
        if ch.isalpha():
            base = ord("A") if ch.isupper() else ord("a")
            shift = ord(key[key_index % len(key)].upper()) - 65
            out.append(chr((ord(ch) - base - shift) % 26 + base))
            key_index += 1
        else:
            out.append(ch)
    return "".join(out)


def solve_q4(folder):
    # --- Stage A: decrypt the memo ---
    ciphertext_text = base64.b64decode((folder / "question-4" / "memo.enc").read_text().strip()).decode()
    letters_only = re.sub("[^A-Za-z]", "", ciphertext_text).upper()

    key_length = best_vigenere_key_length(letters_only)
    key = crack_vigenere_key(letters_only, key_length)

    model, floor = build_quadgram_model()
    key = refine_key_with_quadgrams(letters_only, key, model, floor)

    memo = vigenere_decrypt(ciphertext_text, key)

    # --- Stage B: unwrap the AES key (textbook RSA, e=3, no padding) ---
    wrap = read_params(folder / "question-4" / "rsa_wrap.txt")
    e, wrapped_key = int(wrap["e"]), int(wrap["wrapped_key"])
    aes_key_int = integer_nth_root(wrapped_key, e)
    assert aes_key_int ** e == wrapped_key, "cube root was not exact"
    aes_key = aes_key_int.to_bytes(16, "big")

    # --- Stage C: decrypt the vault ---
    blob = (folder / "question-4" / "vault.bin").read_bytes()
    iv, body = blob[:16], blob[16:]
    decryptor = Cipher(algorithms.AES(aes_key), modes.CBC(iv)).decryptor()
    plaintext = decryptor.update(body) + decryptor.finalize()
    pad_len = plaintext[-1]
    vault_message = plaintext[:-pad_len].decode()

    return key, memo, aes_key.hex(), vault_message


# --------------------------------------------------------------------------

def main():
    folder = Path(sys.argv[1] if len(sys.argv) > 1 else "Lab7-Final-Challenge")

    flag, layers = solve_q1(folder)
    print(f"Q1  Matryoshka ({' -> '.join(layers)}) -> {flag}")

    num_primes, flag = solve_q2(folder)
    print(f"Q2  Multi-prime RSA ({num_primes} primes found) -> {flag}")

    a, c, seed, plaintext = solve_q3(folder)
    print(f"Q3  LCG stream cipher (a={a}, c={c}, seed={seed})")
    print(f"      -> {plaintext}")

    key, memo, aes_key_hex, flag = solve_q4(folder)
    print(f"Q4  The Thunder Vault")
    print(f"      Vigenere key  = {key!r}")
    print(f"      Memo          : {memo.splitlines()[0]} ...")
    print(f"      AES key       = {aes_key_hex}")
    print(f"      -> {flag}")


if __name__ == "__main__":
    main()

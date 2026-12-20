[← Cryptography Index](../README.md) · [‹ Prev: Lab 1](../Lab1-Classical-Ciphers/README.md) · [Next: Lab 3 ›](../Lab3-Asymmetric-Encryption/README.md)

## Results at a Glance

| # | Challenge | Weakness | Flag |
|:-:|-----------|----------|------|
| 1 | Single-byte XOR | 1-byte keyspace | `ThunderCipher{s1ngl3_byt3_x0r_1s_w34k}` |
| 2 | AES-ECB detection | Repeated plaintext blocks leak | *(none — detection only, by design)* |
| 3 | Repeating-key XOR | Known-plaintext crib | `ThunderCipher{kn0wn_pl41nt3xt_br34ks_x0r}` |
| 4 | AES-CBC | 4-digit PIN as key | `ThunderCipher{4_d1g1t_p1n_1s_n0t_4_k3y}` |
| 5 | Stream cipher | Reused nonce/keystream | `ThunderCipher{n0nc3_r3us3_k1lls_ctr_m0d3}` |

## Running the Solver

```bash
cd ..
pip install -r requirements.txt
python3 solve_lab2.py Lab2-Symmetric-Encryption
```

---

# Lab 2 — Symmetric Encryption

![Lab](https://img.shields.io/badge/lab-2%20of%204-orange)
![Focus](https://img.shields.io/badge/focus-XOR%20%7C%20AES%20%7C%20stream%20ciphers-orange)

Symmetric encryption uses **one shared secret key** to both encrypt and decrypt — fast, but every mistake here (weak keys, reused keystreams, wrong modes) tends to be catastrophic.

<br>

## 2.1 Single-byte XOR

![Difficulty](https://img.shields.io/badge/difficulty-trivial-brightgreen)

> [!NOTE]
> **Style: the smallest possible keyspace.** If a "cipher" only has 256 possible keys, it isn't a cipher — it's a puzzle.

### How XOR encryption works

`XOR` (exclusive or) flips bits: `1 XOR 1 = 0`, `1 XOR 0 = 1`. Crucially, **XOR undoes itself**: `(m XOR k) XOR k = m`. Encrypting with a single repeated byte key means every byte of ciphertext was produced by XORing the matching plaintext byte with that *same* one byte.

### Why 256 keys is nothing

A single-byte key can only be one of 256 values (`0x00` to `0xFF`). A computer tries all of them in microseconds and keeps the one where the result looks like readable text.

### The code

```python
ciphertext = bytes.fromhex(Path('question-1/ciphertext.hex').read_text().strip())

for key in range(256):
    plaintext = bytes(b ^ key for b in ciphertext)
    if all(32 <= c < 127 for c in plaintext):      # every byte printable?
        print(key, plaintext)
```

> [!TIP]
> More than one key can produce all-printable output by coincidence. The solver keeps the candidate that actually contains `ThunderCipher{` — a sure sign, not a guess.

### Flag

```text
ThunderCipher{s1ngl3_byt3_x0r_1s_w34k}
```

### Lesson

A repeating single-byte key gives an attacker only 256 guesses — trivial for any computer. Real symmetric ciphers (AES) use keys with `2^128` or more possibilities, putting brute force completely out of reach.

<br>

## 2.2 Detecting AES-ECB (no flag, by design)

![Difficulty](https://img.shields.io/badge/difficulty-medium-yellow)
![Outcome](https://img.shields.io/badge/outcome-detection%20only-lightgrey)

> [!WARNING]
> **Style: an honest non-solution.** This is the one challenge in these three labs where we can't recover a flag — and that gap *is* the lesson.

### What we're given

60 hex-encoded ciphertexts, all 96 bytes (6 AES blocks) long.

### How ECB mode works, and why it leaks

**ECB (Electronic Codebook)** mode encrypts each 16-byte block independently with the same key: `Cᵢ = AES_Encrypt(key, Pᵢ)`. That means:

> **Identical plaintext blocks always produce identical ciphertext blocks.**

If a message happens to repeat a 16-byte chunk (padding, a repeated phrase, a repeated image region — this is the famous ["ECB penguin"](https://en.wikipedia.org/wiki/Block_cipher_mode_of_operation#Electronic_codebook_(ECB)) effect), the pattern shows straight through the encryption, even though each block's *contents* stay hidden.

```mermaid
flowchart LR
    subgraph ECB["ECB mode (BAD for repeating data)"]
        P1["Plaintext block A"] -->|"AES(key)"| C1["Ciphertext block X"]
        P2["Plaintext block A"] -->|"AES(key)"| C2["Ciphertext block X"]
        P3["Plaintext block B"] -->|"AES(key)"| C3["Ciphertext block Y"]
    end
    style C1 fill:#f8d7da,stroke:#dc3545,color:#000
    style C2 fill:#f8d7da,stroke:#dc3545,color:#000
```

Notice blocks 1 and 2 produce the **same** ciphertext — the repetition is visible without ever cracking the key.

### Finding the tell-tale line

```python
import collections

lines = [bytes.fromhex(l.strip()) for l in Path('question-2/ciphertexts.txt').read_text().splitlines() if l.strip()]

for line_no, line in enumerate(lines, start=1):
    blocks = [line[i:i+16] for i in range(0, len(line), 16)]
    counts = collections.Counter(blocks)
    if counts.most_common(1)[0][1] > 1:
        print(f"Line {line_no} has repeated blocks -> ECB mode!")
```

**Line 23** has five identical 16-byte blocks out of six. That's essentially impossible by chance (random ciphertext blocks match by coincidence with probability roughly `1 in 2^128`) — it is overwhelming evidence of ECB mode with a repeated plaintext block.

### Why we stop here

Detecting ECB requires **no key at all** — that's exactly the point. *Decrypting* that line, however, would need the real AES key, which brute-forcing an AES-128 key (`2^128` possibilities) makes practically impossible, even for every computer on Earth combined. We deliberately cannot and do not claim a flag here.

### Lesson

**A cipher mode can leak structural information even when the cipher itself is unbroken.** ECB is considered unsafe for real-world data for exactly this reason — it is why TLS, disk encryption and modern file formats all use chained or counter-based modes (CBC, GCM, CTR) instead, where identical plaintext blocks produce *different* ciphertext every time (see Challenge 2.4 and 2.5 for those modes in action — including what goes wrong when CBC/CTR are used carelessly).

<br>

## 2.3 Known-plaintext XOR attack

![Difficulty](https://img.shields.io/badge/difficulty-easy-brightgreen)

> [!TIP]
> **Style: crib-dragging, XOR edition.** Same idea as Challenge 1.4's Vigenère crib, applied to a byte-level repeating-key XOR cipher.

### The setup

A longer message encrypted with repeating-key XOR (the byte version of Vigenère). We expect it to start with `ThunderCipher{`.

### Recovering the keystream

If `ciphertext = plaintext XOR keystream`, then:

> `keystream = ciphertext XOR plaintext`

We know (or can guess) the first several plaintext bytes, so we can compute the matching keystream bytes directly — no brute force needed:

```python
ciphertext = bytes.fromhex(Path('question-3/ciphertext.hex').read_text().strip())
crib = b'ThunderCipher{'
keystream_start = bytes(c ^ p for c, p in zip(ciphertext, crib))
print(keystream_start)   # b'Kr4k3n!Kr4k3n!'  <- repeats every 7 bytes!
```

The recovered bytes repeat every 7 characters — `Kr4k3n!` — revealing the full key immediately.

### Decrypting everything

```python
key = b'Kr4k3n!'
plaintext = bytes(c ^ key[i % len(key)] for i, c in enumerate(ciphertext))
print(plaintext.decode())
```

### Flag

```text
ThunderCipher{kn0wn_pl41nt3xt_br34ks_x0r}
```

### Lesson

Any time an attacker can predict **even a small part** of the plaintext (a common header, a standard greeting, a file format's magic bytes), a repeating-key XOR cipher gives up its key instantly. This is why real stream ciphers derive a *unique, unpredictable* keystream for every message, instead of reusing a short static key.

<br>

## 2.4 AES-CBC with a weak PIN

![Difficulty](https://img.shields.io/badge/difficulty-easy-brightgreen)

> [!IMPORTANT]
> **Style: "the lock is strong, the key is weak."** AES-128 itself is not broken here — the *key derivation* is.

### What we're given

`vault.bin` (an IV followed by AES-CBC ciphertext) and, crucially, `encrypt.py` — the exact script used to create it:

```python
PIN = "????"   # 4-digit PIN - REDACTED
key = hashlib.sha256(PIN.encode()).digest()[:16]   # AES-128 key derived from the PIN
```

### The insight

A 4-digit PIN has only **10,000** possible values (`0000`–`9999`). Even though AES-128 itself would take longer than the age of the universe to brute force directly, the *key* here isn't really 128 bits of randomness — it's a 4-digit number dressed up with SHA-256. Trying all 10,000 PINs takes a fraction of a second.

```mermaid
flowchart LR
    PIN["4-digit PIN<br/>10,000 possibilities"] --> H["SHA-256(PIN)"]
    H --> K["AES-128 key<br/>(looks random, isn't)"]
    K --> ENC["Encrypted vault"]
    style PIN fill:#f8d7da,stroke:#dc3545,color:#000
```

### How do we know when we've found the right PIN?

We check for **valid PKCS#7 padding** *and* readable text — requiring both avoids the roughly 1-in-256 chance that padding alone looks valid by pure luck:

```python
def looks_like_valid_plaintext(data):
    pad_len = data[-1]
    if not (1 <= pad_len <= 16 and data[-pad_len:] == bytes([pad_len]) * pad_len):
        return False
    message = data[:-pad_len]
    return bool(message) and all(32 <= b < 127 for b in message)
```

### The code

```python
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
import hashlib

blob = Path('question-4/vault.bin').read_bytes()
iv, ciphertext = blob[:16], blob[16:]

for n in range(10000):
    pin = f"{n:04d}"
    key = hashlib.sha256(pin.encode()).digest()[:16]
    decryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    plain = decryptor.update(ciphertext) + decryptor.finalize()
    if looks_like_valid_plaintext(plain):
        print(pin, plain)
        break
```

The PIN turns out to be **6219**.

### Flag

```text
ThunderCipher{4_d1g1t_p1n_1s_n0t_4_k3y}
```

### Lesson

**AES is only as strong as the entropy feeding it.** A 128-bit AES key chosen truly at random is unbreakable with current technology; one derived from a 4-digit PIN has effectively only `log₂(10000) ≈ 13.3` bits of real security — closer to a padlock with a 4-digit combination than a cryptographic key.

<br>

## 2.5 Stream-cipher nonce reuse

![Difficulty](https://img.shields.io/badge/difficulty-easy--medium-yellowgreen)

> [!CAUTION]
> **Style: "the two-time pad."** Reusing a one-time keystream even once turns unbreakable encryption into none at all.

### What we're given

- `announcement.txt` — a **known**, public plaintext.
- `announcement.enc` — that same text, encrypted.
- `secret.enc` — a **different**, secret message, encrypted with the *same keystream*.

### Why reusing a keystream is catastrophic

Stream ciphers (like AES-CTR, RC4, or a one-time pad) work by XORing the plaintext with a keystream: `C = P XOR keystream`. If that keystream is ever reused for two different messages:

> `C₁ XOR C₂ = (P₁ XOR keystream) XOR (P₂ XOR keystream) = P₁ XOR P₂`

The keystream cancels out entirely! If we know **either** plaintext, we instantly recover the other:

```mermaid
flowchart TD
    P1["Known plaintext P1<br/>(announcement.txt)"] --> X1["XOR with C1"]
    C1["C1 = P1 XOR keystream"] --> X1
    X1 --> KS["Recovered keystream"]
    KS --> X2["XOR with C2"]
    C2["C2 = P2 XOR keystream<br/>(secret.enc)"] --> X2
    X2 --> P2["Recovered secret P2"]
    style P2 fill:#d4edda,stroke:#28a745,color:#000
```

### The code

```python
known_plain  = Path('question-5/announcement.txt').read_bytes()
known_cipher = Path('question-5/announcement.enc').read_bytes()
target_cipher = Path('question-5/secret.enc').read_bytes()

keystream = bytes(p ^ c for p, c in zip(known_plain, known_cipher))
secret = bytes(c ^ k for c, k in zip(target_cipher, keystream))
print(secret.decode())
```

### Flag

```text
ThunderCipher{n0nc3_r3us3_k1lls_ctr_m0d3}
```

### Lesson

This is one of the most important rules in all of cryptography: **never reuse a nonce/IV/keystream with the same key.** It is exactly the mistake that broke real-world systems like the original WEP Wi-Fi protocol and Microsoft's early PPTP implementation. Modern protocols (AES-GCM, ChaCha20-Poly1305) generate a fresh random nonce for every single message specifically to prevent this.

---
---

---

| Previous | Index | Next |
| :--- | :---: | ---: |
| [‹ Lab 1 — Classical Ciphers](../Lab1-Classical-Ciphers/README.md) | [Cryptography Index](../README.md) | [Lab 3 — Asymmetric Encryption ›](../Lab3-Asymmetric-Encryption/README.md) |

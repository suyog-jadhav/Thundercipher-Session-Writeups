# Crypto Labs 1, 2 & 4 — Beginner-Friendly Writeups

![Category](https://img.shields.io/badge/category-cryptography-blue)
![Topics](https://img.shields.io/badge/topics-classical%20ciphers%20%7C%20symmetric%20encryption%20%7C%20hashing%20%7C%20signatures-purple)
![Language](https://img.shields.io/badge/solvers-Python%203.8%2B-yellow)
![Level](https://img.shields.io/badge/level-beginner-brightgreen)
![Solved](https://img.shields.io/badge/solved-14%20%2F%2015-success)

> Three CTF-style labs, fifteen challenges, solved step by step in Python.
> **No prior crypto knowledge is assumed.** If you can read basic Python, you can follow along.
>
> This writeup pairs with [`Lab3-Asymmetric-Encryption`](#) (RSA and Diffie-Hellman), which has its own repo. Together the four labs cover the main pillars of applied cryptography: classical ciphers, symmetric encryption, asymmetric encryption, and hashing/signatures.

---

## Table of contents

- [How to use this repo](#how-to-use-this-repo)
- [Results at a glance](#results-at-a-glance)
- [Setup](#setup)
- [Lab 1 — Classical Ciphers](#lab-1--classical-ciphers)
  - [1.1 Base64 encoding](#11-base64-encoding)
  - [1.2 Layered encodings](#12-layered-encodings)
  - [1.3 Caesar cipher](#13-caesar-cipher)
  - [1.4 Vigenère cipher](#14-vigenère-cipher)
  - [1.5 Substitution cipher](#15-substitution-cipher)
- [Lab 2 — Symmetric Encryption](#lab-2--symmetric-encryption)
  - [2.1 Single-byte XOR](#21-single-byte-xor)
  - [2.2 Detecting AES-ECB](#22-detecting-aes-ecb-no-flag-by-design)
  - [2.3 Known-plaintext XOR attack](#23-known-plaintext-xor-attack)
  - [2.4 AES-CBC with a weak PIN](#24-aes-cbc-with-a-weak-pin)
  - [2.5 Stream-cipher nonce reuse](#25-stream-cipher-nonce-reuse)
- [Lab 4 — Hashing and Signatures](#lab-4--hashing-and-signatures)
  - [4.1 Identify and crack weak hashes](#41-identify-and-crack-weak-hashes)
  - [4.2 Salted hash, weak PIN](#42-salted-hash-weak-pin)
  - [4.3 Forging an HMAC cookie](#43-forging-an-hmac-cookie)
  - [4.4 RSA signature verification](#44-rsa-signature-verification)
  - [4.5 ECDSA nonce reuse](#45-ecdsa-nonce-reuse)
- [Other tools that solve these](#other-tools-that-solve-these)
- [Glossary](#glossary)
- [Key takeaways](#key-takeaways)

---

## How to use this repo

```text
.
├── README.md                             <- this writeup
├── solve_lab1.py                         <- solves all 5 Lab 1 challenges
├── solve_lab2.py                         <- solves 4 of 5 Lab 2 challenges (+ detects the 5th)
├── solve_lab4.py                         <- solves all 5 Lab 4 challenges
├── requirements.txt
├── Lab1-Classical-Ciphers/
├── Lab2-Symmetric-Encryption/
└── Lab4-Hashing-and-Signatures/
```

```bash
pip install -r requirements.txt
python3 solve_lab1.py Lab1-Classical-Ciphers
python3 solve_lab2.py Lab2-Symmetric-Encryption
python3 solve_lab4.py Lab4-Hashing-and-Signatures
```

A **flag** is the hidden secret you hunt for in a CTF (Capture The Flag). Here every flag looks like `ThunderCipher{...}`.

> [!TIP]
> New to this material? Read a question's explanation fully before peeking at its code — the "aha" moment is the whole point.

---

## Results at a glance

### Lab 1 — Classical Ciphers

| # | Challenge | Technique | Flag |
|:-:|-----------|-----------|------|
| 1 | Base64 | Decode, don't decrypt | `ThunderCipher{b4s364_1s_n0t_3ncrypt10n}` |
| 2 | Layered encodings | Binary → hex → Base64 | `ThunderCipher{3nc0d1ng_l4y3rs_4r3_n0t_s3cur1ty}` |
| 3 | Caesar cipher | Brute force all 26 shifts | `ThunderCipher{c43s4r_w0uld_b3_pr0ud}` |
| 4 | Vigenère cipher | Crib-recovered key (`storm`) | `ThunderCipher{v1g3n3r3_squ4r3_c0nqu3r3d}` |
| 5 | Substitution cipher | Frequency analysis / hill-climbing | `ThunderCipher{fr3qu3ncy_4n4lys1s_w1ns}` |

### Lab 2 — Symmetric Encryption

| # | Challenge | Weakness | Flag |
|:-:|-----------|----------|------|
| 1 | Single-byte XOR | 1-byte keyspace | `ThunderCipher{s1ngl3_byt3_x0r_1s_w34k}` |
| 2 | AES-ECB detection | Repeated plaintext blocks leak | *(none — detection only, by design)* |
| 3 | Repeating-key XOR | Known-plaintext crib | `ThunderCipher{kn0wn_pl41nt3xt_br34ks_x0r}` |
| 4 | AES-CBC | 4-digit PIN as key | `ThunderCipher{4_d1g1t_p1n_1s_n0t_4_k3y}` |
| 5 | Stream cipher | Reused nonce/keystream | `ThunderCipher{n0nc3_r3us3_k1lls_ctr_m0d3}` |

### Lab 4 — Hashing and Signatures

| # | Challenge | Weakness | Flag / Result |
|:-:|-----------|----------|----------------|
| 1 | Hash cracking | Unsalted, common passwords | passwords recovered: `sunshine`, `dragon`, `princess` |
| 2 | Salted hash | Short numeric PIN | PIN recovered: `120728` |
| 3 | HMAC cookie | 4-character secret key | key `upxe`, admin cookie forged |
| 4 | RSA signatures | Only 1 of 8 is genuine | `ThunderCipher{0nly_tru5t_v3r1f13d_s1gn4tur3s}` |
| 5 | ECDSA nonce reuse | Repeated `r` value | `ThunderCipher{r3us3d_n0nc3_l34ks_3cdsa_k3y}` |

---

## Setup

```bash
pip install -r requirements.txt   # just 'cryptography' — used for AES and RSA/ECDSA checks
```

A tiny helper used throughout:

```python
from pathlib import Path

def read_params(path):
    """Read 'name = value' lines into a dict of strings."""
    params = {}
    for line in Path(path).read_text().splitlines():
        if '=' in line:
            k, v = line.split('=', 1)
            params[k.strip()] = v.strip()
    return params
```

---
---

# Lab 1 — Classical Ciphers

![Lab](https://img.shields.io/badge/lab-1%20of%204-blue)
![Focus](https://img.shields.io/badge/focus-pen%20%26%20paper%20ciphers-lightblue)

Classical ciphers predate computers. They are weak by modern standards, but learning them teaches the core ideas — substitution, keys, frequency — that every later cipher builds on or tries to fix.

<br>

## 1.1 Base64 encoding

![Difficulty](https://img.shields.io/badge/difficulty-trivial-brightgreen)

> [!NOTE]
> **Style: a one-line reveal.** Some "ciphers" aren't ciphers at all.

### The misconception this challenge corrects

Base64 **looks** mysterious — a jumble of letters, digits, `+`, `/` and `=` padding — so beginners often assume it must be "encrypted." It is not. Base64 is an **encoding**: a way to represent arbitrary bytes using only 64 printable characters, so binary data survives being pasted into text-only systems like emails or URLs. There is no key, and anyone can reverse it instantly.

### How to tell Base64 on sight

- Alphabet is exactly `A–Z`, `a–z`, `0–9`, `+`, `/`.
- Length is always a multiple of 4 characters.
- Often ends in `=` or `==` (padding).

### The code

```python
import base64

text = Path('Lab1-Classical-Ciphers/question-1/transmission.txt').read_text()
# the blob is the long run of base64-looking characters in the file
import re
b64 = re.search(r'[A-Za-z0-9+/=]{20,}', text).group()
print(base64.b64decode(b64).decode())
```

### Flag

```text
ThunderCipher{b4s364_1s_n0t_3ncrypt10n}
```

### Lesson

**Encoding ≠ encryption.** Encoding (Base64, hex, URL-encoding) protects nothing; it only changes *representation*. Encryption needs a secret the attacker doesn't have. If you can reverse something with a one-line standard-library call and no key, it was never secret.

<br>

## 1.2 Layered encodings

![Difficulty](https://img.shields.io/badge/difficulty-easy-brightgreen)

> [!TIP]
> **Style: peel the onion.** Three encodings were stacked on top of each other. We peel them one at a time, checking our work after each layer.

### What we're given

A long string of `0`s and `1`s grouped into 8-bit chunks — clearly **binary**.

```mermaid
flowchart LR
    B["Binary text<br/>'01010110 01000111...'"] --> H["ASCII hex text<br/>'VGh1bmRlc...'"]
    H --> R["Raw bytes"]
    R --> F["Base64 text<br/>decodes to the flag"]
    style F fill:#d4edda,stroke:#28a745,color:#000
```

### Peeling each layer

**Layer 1 — binary to text.** Each 8-bit group is one ASCII character's code point:

```python
bits = Path('question-2/layers.txt').read_text().split()
layer2 = ''.join(chr(int(b, 2)) for b in bits)
print(layer2[:40])   # '56476831626d526c636b4e706347686c636e73...'
```

**Layer 2 — that text is hex.** Decoding it as hexadecimal gives raw bytes:

```python
layer3 = bytes.fromhex(layer2)
print(layer3)   # b'VGh1bmRlckNpcGhlcnszbmMwZDFuZ19sNHkzcnNf...'
```

**Layer 3 — those bytes spell Base64.** One more decode:

```python
import base64
print(base64.b64decode(layer3).decode())
```

### Flag

```text
ThunderCipher{3nc0d1ng_l4y3rs_4r3_n0t_s3cur1ty}
```

### Lesson

Stacking encodings (binary → hex → Base64) makes something *look* more secure, the way wrapping a gift in five layers of paper makes it look special. But each layer is still just an encoding: fully reversible, with no secret key anywhere. **Ten layers of encoding provide exactly as much security as zero.**

<br>

## 1.3 Caesar cipher

![Difficulty](https://img.shields.io/badge/difficulty-easy-brightgreen)

> [!IMPORTANT]
> **Style: brute force, because we can.** A Caesar cipher only has 26 possible keys. We don't need to be clever — we just try all of them.

### How a Caesar cipher works

Every letter is shifted forward in the alphabet by a fixed number of places (the key). Shift by 3: `A→D`, `B→E`, ..., wrapping `X→A`. To *decrypt*, shift backwards by the same amount.

### Why brute force is the right tool here

| Cipher | Key space | Brute-forceable? |
|---|---|---|
| Caesar | 26 keys | Yes — instantly |
| Simple substitution | 26! ≈ 4×10²⁶ keys | No — needs smarter methods (see 1.5) |

With only 26 possibilities, we just try them all and let a human (or a simple check) recognize which one reads as English.

### The code

```python
def caesar_shift(text, key):
    out = []
    for ch in text:
        if ch.isalpha():
            base = ord('A') if ch.isupper() else ord('a')
            out.append(chr((ord(ch) - base + key) % 26 + base))
        else:
            out.append(ch)
    return ''.join(out)

ciphertext = Path('question-3/message.txt').read_text()
for key in range(26):
    candidate = caesar_shift(ciphertext, key)
    if 'ThunderCipher{' in candidate:
        print(key, candidate)
        break
```

The correct shift turns out to be **15**.

### Flag

```text
ThunderCipher{c43s4r_w0uld_b3_pr0ud}
```

### Lesson

Any cipher with a small key space is breakable by brute force, no cleverness required. Caesar's 26 keys are nothing for a computer; even a key space of a few billion is trivial today (see Lab 3's tiny Diffie-Hellman prime for a bigger-number example of the same idea).

<br>

## 1.4 Vigenère cipher

![Difficulty](https://img.shields.io/badge/difficulty-medium-yellow)

> [!NOTE]
> **Style: detective work with a known clue.** We know the message ends with a `ThunderCipher{...}` flag. That "crib" is enough to recover the entire key.

### How Vigenère improves on Caesar

Instead of one shift for the whole message, Vigenère repeats a **keyword**, letter by letter, as a sequence of shifts. `"storm"` becomes shifts `[s=18, t=19, o=14, r=17, m=12]`, repeating: `18, 19, 14, 17, 12, 18, 19, 14, ...` This defeated simple brute force and frequency analysis for centuries — hence its old nickname *le chiffre indéchiffrable* ("the unbreakable cipher").

### The crib-dragging trick

If we know (or can guess) a fragment of plaintext, we can recover the **key** directly:

> `key_letter = cipher_letter − plaintext_letter (mod 26)`

The note ends with a garbled word right before `{`, which must decrypt to `"ThunderCipher"`. That gives us 13 key letters in one shot:

```mermaid
flowchart LR
    C["Ciphertext crib:<br/>'MvlzvxfTuhasi'"] -->|subtract letter-by-letter| P["Known plaintext:<br/>'ThunderCipher'"]
    P --> K["Recovered key stream:<br/>'tormstormstor'"]
    K --> U["Repeating unit: 'storm'"]
```

### A beginner trap: key phase

The 13 recovered letters are `tormstormstor` — repeating, but **not starting at "storm"**, because the crib doesn't begin at the very first letter of the message. We have to realign the repeating unit to the start of the ciphertext before decrypting everything, or the rest of the message comes out garbled.

### The code

```python
def recover_key_stream(crib_cipher, crib_plain):
    return ''.join(
        chr((ord(c.lower()) - ord(p.lower())) % 26 + ord('a'))
        for c, p in zip(crib_cipher, crib_plain)
    )

def vigenere(text, key, decrypt=True):
    out, ki = [], 0
    for ch in text:
        if ch.isalpha():
            base = ord('A') if ch.isupper() else ord('a')
            shift = ord(key[ki % len(key)].lower()) - ord('a')
            if decrypt:
                shift = -shift
            out.append(chr((ord(ch) - base + shift) % 26 + base))
            ki += 1
        else:
            out.append(ch)
    return ''.join(out)

# crib_cipher = the mangled 13-letter word right before "{"
# offset      = how many letters came before it in the message
key_stream = recover_key_stream(crib_cipher, 'ThunderCipher')
# realign key_stream (which starts at `offset`) back to position 0, then:
plaintext = vigenere(ciphertext, key, decrypt=True)
```

### Flag

```text
ThunderCipher{v1g3n3r3_squ4r3_c0nqu3r3d}
```

### Lesson

Vigenère resists simple letter-frequency attacks because each plaintext letter can map to many different ciphertext letters depending on its position. But it still has a *repeating* key, and any known or guessable fragment of plaintext (a **crib**) collapses the whole thing instantly.

<br>

## 1.5 Substitution cipher

![Difficulty](https://img.shields.io/badge/difficulty-medium--hard-orange)

> [!CAUTION]
> **Style: an algorithmic search.** With 26! possible keys, we can't brute force. Instead we use **frequency analysis** turned into an automated hill-climbing search.

### Why this is harder than Caesar

A general substitution cipher maps each of the 26 letters to a different letter, with no simple shift pattern: `A→Q`, `B→F`, `C→Z`, ... The key space is `26! ≈ 4 × 10²⁶` — far too many to brute force.

### The idea: frequency analysis, automated

English text has a fingerprint: `E` is the most common letter, then `T`, `A`, `O`, `I`, `N`; short words like `THE` and `AND` appear constantly; certain 4-letter sequences ("quadgrams") like `TION`, `THER`, `THAT` are common and others never occur. A substitution cipher **scrambles the alphabet but not this statistical fingerprint**. We can exploit that automatically:

1. Build a table of how common each 4-letter sequence is in real English (a **quadgram model**).
2. Start with a random guess for the key (seeded with a crib, see below).
3. Repeatedly swap two letters in the key; if the decrypted text's quadgram score improves, keep the swap — otherwise undo it.
4. Repeat thousands of times. This "hill-climbing" search reliably converges on the correct key.

```mermaid
flowchart TD
    S["Start: random key<br/>+ known crib letters"] --> D["Decrypt with current key"]
    D --> SC["Score: how 'English' is this?<br/>(quadgram frequencies)"]
    SC --> Q{"Did a random<br/>letter-swap improve<br/>the score?"}
    Q -- "yes" --> K["Keep the swap"]
    Q -- "no" --> U["Undo the swap"]
    K --> D
    U --> D
```

### Giving the search a head start

Just like Challenge 1.4, we know the message contains `ThunderCipher{`. That fixes 10 of the 26 letter-mappings before the search even starts, dramatically speeding up convergence.

### The code (simplified)

```python
import collections, math, random, re, string

def score_text(letters, model, floor):
    return sum(model.get(letters[i:i+4], floor) for i in range(len(letters) - 3))

def crack_substitution(ciphertext, crib_map, model, floor, seeds=8, iters=4000):
    letters = re.sub('[^A-Z]', '', ciphertext.upper())
    best = (-1e18, None)
    for seed in range(seeds):
        rnd = random.Random(seed)
        free_c = [c for c in string.ascii_uppercase if c not in crib_map]
        free_p = [p for p in string.ascii_uppercase if p not in crib_map.values()]
        rnd.shuffle(free_p)
        key = dict(crib_map); key.update(zip(free_c, free_p))
        current = score_text(''.join(key[c] for c in letters), model, floor)
        stall = 0
        while stall < iters:
            a, b = rnd.sample(free_c, 2)
            key[a], key[b] = key[b], key[a]
            new = score_text(''.join(key[c] for c in letters), model, floor)
            if new > current:
                current, stall = new, 0
            else:
                key[a], key[b] = key[b], key[a]; stall += 1
        if current > best[0]:
            best = (current, dict(key))
    return best[1]
```

`solve_lab1.py` builds its quadgram model from text already in the Python standard library, so no internet access or extra data file is needed.

### Flag

```text
ThunderCipher{fr3qu3ncy_4n4lys1s_w1ns}
```

Fittingly, the decrypted message itself explains the very technique used to break it — frequency analysis, first described by the 9th-century scholar **Al-Kindi**.

### Lesson

A huge key space does **not** make a cipher strong if the cipher preserves statistical patterns from the underlying language. Modern ciphers (AES, RSA) are designed so that, as far as anyone can prove, their output is statistically indistinguishable from random noise — no fingerprint to attack.

---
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

# Lab 4 — Hashing and Signatures

![Lab](https://img.shields.io/badge/lab-4%20of%204-red)
![Focus](https://img.shields.io/badge/focus-hashing%20%7C%20HMAC%20%7C%20RSA%20%7C%20ECDSA-red)

Hashes turn data into a short fixed-size fingerprint; signatures prove *who* created data and that it wasn't altered. Both are everywhere — passwords, cookies, software updates, cryptocurrency — and both fail in very specific, very common ways.

<br>

## 4.1 Identify and crack weak hashes

![Difficulty](https://img.shields.io/badge/difficulty-easy-brightgreen)

> [!NOTE]
> **Style: a lookup-table lesson.** Hashing a *known* password always gives the *same* result — which is exactly the weakness we exploit.

### What is a hash, really?

A cryptographic hash function takes input of any size and produces a fixed-size "fingerprint." It's a **one-way** function: easy to compute forward, computationally infeasible to reverse. But "infeasible to reverse" is not the same as "infeasible to **guess and check**" — and that's the whole game here.

### Step 1 — identify the algorithm from the hash length

| Hex length | Bits | Algorithm |
|:-:|:-:|:-:|
| 32 | 128 | MD5 |
| 40 | 160 | SHA-1 |
| 64 | 256 | SHA-256 |

```python
HASH_ALGOS_BY_HEX_LENGTH = {32: hashlib.md5, 40: hashlib.sha1, 64: hashlib.sha256}
```

### Step 2 — crack with a wordlist (dictionary attack)

We can't reverse a hash mathematically, but we **can** hash every word in a list of common passwords and check for a match:

```python
for word in common_passwords:
    if hashlib.md5(word.encode()).hexdigest() == target_hash:
        print("cracked:", word)
```

| Hash | Algorithm | Cracked password |
|------|-----------|-------------------|
| 1 | MD5 | `sunshine` |
| 2 | SHA-1 | `dragon` |
| 3 | SHA-256 | `princess` |

### Lesson

**The strength of the hash algorithm is irrelevant if the input is a common, guessable password.** This is true for MD5, SHA-1, *and* SHA-256 — even the strongest hash function in the world doesn't protect `"princess"`. This is why real systems use **salting** (see 4.2) and slow, purpose-built password hashes (bcrypt, scrypt, Argon2) instead of a single fast general-purpose hash.

<br>

## 4.2 Salted hash, weak PIN

![Difficulty](https://img.shields.io/badge/difficulty-easy-brightgreen)

> [!TIP]
> **Style: read the recipe exactly.** The file hands us the formula. The only trap is a subtle one about how the salt is actually used.

### What a salt is for

A **salt** is random data mixed into a password before hashing, so that the same password produces a *different* hash for every user — defeating precomputed "rainbow table" lookups. `shadow.txt` gives us the exact recipe:

```text
algorithm = sha256(salt + pin)
salt = 202c4c5c0c6cf422
hash = 08320af4f436e74f3a26b6d036b82c9730d1cf3602bf812ad84ca860d6c1fd31
```

### The beginner trap: hex-looking text isn't always hex bytes

It's tempting to assume `salt = 202c4c5c0c6cf422` must be hex-encoded bytes that need `bytes.fromhex(...)` first. Here, it is actually used as its own **literal ASCII text** — `sha256("202c4c5c0c6cf422" + pin)`, not `sha256(bytes.fromhex("202c...") + pin)`. The lesson: **always try both interpretations** when a spec doesn't spell it out.

### Brute-forcing the PIN

The salt doesn't make the PIN itself any stronger — it only stops two identical PINs from producing the same hash across different users. A salt is public, known, and does nothing to slow down guessing a *specific* account's PIN:

```python
salt_text = b'202c4c5c0c6cf422'
target = '08320af4f436e74f3a26b6d036b82c9730d1cf3602bf812ad84ca860d6c1fd31'

for length in range(1, 9):
    for number in range(10 ** length):
        pin = str(number).zfill(length).encode()
        if hashlib.sha256(salt_text + pin).hexdigest() == target:
            print(pin.decode())
```

### Result

```text
PIN = 120728
```

### Lesson

Salting defeats *precomputed* rainbow-table attacks and stops identical secrets from producing identical hashes across accounts — but it does **not** add any strength against brute-forcing *this one* secret, because the salt itself is stored right alongside the hash, in plain sight. The PIN's own size is still the only thing protecting it.

<br>

## 4.3 Forging an HMAC cookie

![Difficulty](https://img.shields.io/badge/difficulty-medium-yellow)

> [!WARNING]
> **Style: break it, then exploit it.** First we crack the signing key. Then we use it to forge a cookie we were never supposed to have.

### What HMAC is for

A plain hash has a subtle flaw: if a server just checks `sha256(key + message)`, that construction can, in some circumstances, be extended by an attacker who doesn't even know the key (a **length-extension attack**). **HMAC** (`HMAC-SHA256`, etc.) is specifically engineered to avoid that flaw by hashing the key and message together in a more careful, two-pass way. Done right, HMAC is very strong — **provided the key itself is strong**.

```text
message      = user=student;role=guest;expires=2026-12-20
hmac_sha256  = afb0e7e37854d2abd3963813bcc34234406238130e2fb511a5b6ddca51f4fb5a
```

### The actual weakness: a tiny key

HMAC-SHA256 the *algorithm* is not broken here. The *key* is. If the key is only a handful of lowercase letters, we can simply try every possible short key until one produces the exact tag we were given:

```python
import hmac, hashlib, itertools, string

message = b'user=student;role=guest;expires=2026-12-20'
target = bytes.fromhex('afb0e7e37854d2abd3963813bcc34234406238130e2fb511a5b6ddca51f4fb5a')
alphabet = string.ascii_lowercase + string.digits + '_'

for length in range(1, 5):
    for guess in itertools.product(alphabet, repeat=length):
        key = ''.join(guess).encode()
        if hmac.new(key, message, hashlib.sha256).digest() == target:
            print("key =", key)
```

The key turns out to be just **four characters**: `upxe`. Checking length 1 through 4 over a 37-character alphabet is under 2 million guesses — well under a second of computer time.

### Forging a new, higher-privilege cookie

Now that we know the key, we aren't limited to verifying — we can **sign our own message**:

```mermaid
flowchart LR
    M1["user=student;role=guest;..."] -->|HMAC with cracked key| T1["valid tag (matches given one)"]
    M2["user=student;role=admin;..."] -->|HMAC with SAME key| T2["new, equally valid tag"]
    style T2 fill:#f8d7da,stroke:#dc3545,color:#000
```

```python
forged_message = message.replace(b'role=guest', b'role=admin')
forged_tag = hmac.new(key, forged_message, hashlib.sha256).hexdigest()
```

This produces a cookie claiming `role=admin` with a **perfectly valid** HMAC signature — because we now hold the same key the server uses to check it.

### Lesson

HMAC's mathematical security guarantee only holds if the **key** has enough randomness. A real secret key should be at least 128 bits (16+ random bytes) — not four lowercase characters, which only offer about `37⁴ ≈ 1.9 million` possibilities. This mirrors Challenge 2.4's PIN lesson exactly: **the strength of a cryptographic construction is capped by the weakest secret feeding it.**

<br>

## 4.4 RSA signature verification

![Difficulty](https://img.shields.io/badge/difficulty-easy-brightgreen)

> [!IMPORTANT]
> **Style: trust, but verify — literally.** Eight messages claim to be authentic HQ orders. Only the cryptographic signature can tell us which one really is.

### What a digital signature proves

A digital signature lets anyone holding the **public key** confirm that a message was signed by whoever holds the matching **private key**, and that the message hasn't been altered since. Unlike a handwritten signature, it's mathematically tied to the *exact* message content — changing even one character invalidates it.

### The setup

Eight "HQ orders," each claiming a different release code, each with its own `.sig` file — but only one was actually signed by the real private key. The rest are forgeries (or scrambled/corrupted signatures) designed to look plausible.

### Verifying each one

```python
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
import base64

public_key = serialization.load_pem_public_key(Path('question-4/public_key.pem').read_bytes())

for i in range(1, 9):
    message = Path(f'question-4/messages/order_{i}.txt').read_bytes()
    signature = base64.b64decode(Path(f'question-4/messages/order_{i}.sig').read_bytes())
    try:
        public_key.verify(signature, message, padding.PKCS1v15(), hashes.SHA256())
        print(f"order_{i}: GENUINE -> {message.decode()}")
    except Exception:
        print(f"order_{i}: forged / invalid")
```

Running this against all eight shows that **only `order_3.txt`** verifies successfully — every other signature fails the check.

### Flag

```text
ThunderCipher{0nly_tru5t_v3r1f13d_s1gn4tur3s}
```

### Lesson

**Never trust a message just because it looks official or arrived alongside "a signature."** A signature only means something if you actually run the verification math against the correct public key — and the moment that check fails, the message must be treated as untrusted, no matter how convincing its content looks.

<br>

## 4.5 ECDSA nonce reuse

![Difficulty](https://img.shields.io/badge/difficulty-hard-red)

> [!CAUTION]
> **Style: the algebra that broke the PlayStation 3.** This exact mistake — reusing the random nonce `k` in ECDSA — is a famous real-world vulnerability. Here we derive and run the attack from scratch.

### How ECDSA signing works (just enough to follow the attack)

To sign a message with elliptic-curve private key `d`:

1. Compute `z`, the hash of the message (as a number).
2. Pick a **random, secret, single-use nonce** `k` — this must *never* be reused.
3. Compute `r` from `k` and the curve's public generator point.
4. Compute `s = k⁻¹(z + r·d) mod n`.

The signature is the pair `(r, s)`. The entire security of ECDSA rests on `k` being random and used **exactly once**.

### What we're given

Two signatures over two different messages, from the **same key pair** — and both signatures have the **exact same `r` value**. That one detail is a dead giveaway: it means the signer accidentally reused the same `k` for both signatures.

```text
message1 = Transfer 10 credits to Alice     r1 = 0x3ec8...   s1 = 0xa4c1...
message2 = Transfer 99 credits to Bob       r2 = 0x3ec8...   s2 = 0x335c...
              (r1 == r2  ← the nonce was reused!)
```

### The algebra that cracks it open

With the same `k` for both signatures:

```text
s1 = k⁻¹(z1 + r·d) mod n
s2 = k⁻¹(z2 + r·d) mod n
```

Subtracting eliminates `d` entirely, solving for the nonce:

```text
s1 − s2 = k⁻¹(z1 − z2) mod n
      k = (z1 − z2) · (s1 − s2)⁻¹ mod n
```

Once `k` is known, the first equation rearranges to reveal the **private key**:

```text
d = (s1·k − z1) · r⁻¹ mod n
```

```mermaid
flowchart TD
    A["Two signatures,<br/>same r (nonce reused)"] --> B["Solve for the<br/>shared nonce k"]
    B --> C["Plug k back in to<br/>solve for private key d"]
    C --> D["Verify: d · G == published public key Q"]
    D --> E["Use d to decrypt the flag"]
    style C fill:#f8d7da,stroke:#dc3545,color:#000
```

### The code

```python
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141  # secp256k1 order

z1 = int.from_bytes(hashlib.sha256(message1.encode()).digest(), 'big') % N
z2 = int.from_bytes(hashlib.sha256(message2.encode()).digest(), 'big') % N

k = ((z1 - z2) * pow((s1 - s2) % N, -1, N)) % N
d = ((s1 * k - z1) * pow(r1, -1, N)) % N
```

### Checking our work

A recovered private key is only useful if it's *correct*. We verify it the same way a signature verifier would — by computing `d · G` (elliptic-curve point multiplication by the generator) and confirming it equals the published public key `Q`:

```python
assert ec_multiply(d, (Gx, Gy)) == (Qx, Qy)   # passes!
```

With the private key confirmed, we derive an AES key from it (`SHA-256(d)[:16]`) and decrypt the final flag file.

### Flag

```text
ThunderCipher{r3us3d_n0nc3_l34ks_3cdsa_k3y}
```

### Lesson

This is not a hypothetical weakness — **reusing an ECDSA nonce has broken real systems**, most famously Sony's PlayStation 3 signing key in 2010 (recovered via this exact algebra) and several Bitcoin wallets whose software had a flawed random number generator. The nonce `k` must be as carefully protected as the private key itself; modern standards (RFC 6979) generate it *deterministically* from the message and key specifically to eliminate this entire class of bug.

---

## Other tools that solve these

| Tool | What it does | Helps with |
|------|--------------|:----------:|
| [**CyberChef**](https://gchq.github.io/CyberChef/) | No-code browser toolkit: Base64/hex/binary conversion, Caesar/Vigenère/substitution "Magic" solver, XOR brute-forcer, AES decrypt, HMAC | Lab 1 (all), Lab 2 (1, 3, 4, 5) |
| [**dcode.fr**](https://www.dcode.fr/) | Online solvers for almost every classical cipher, with automatic key detection | Lab 1 (1.3, 1.4, 1.5) |
| [**quipqiup**](https://quipqiup.com/) | A dedicated automatic substitution-cipher solver | Lab 1 (1.5) |
| **hashcat** / **John the Ripher** | Industrial-strength password/hash cracking with huge wordlists and GPU acceleration | Lab 4 (4.1, 4.2, 4.3) |
| [**CrackStation**](https://crackstation.net/) | Free online lookup against huge precomputed hash databases | Lab 4 (4.1) |
| **OpenSSL** | `openssl enc` for AES, `openssl dgst` for hashes/HMAC, `openssl rsautl`/`openssl dgst -verify` for RSA signatures | Lab 2 (2.4), Lab 4 (4.3, 4.4) |
| [**pycryptodome**](https://pycryptodome.readthedocs.io/) | Python AES/RSA primitives (`Crypto.Cipher`, `Crypto.Signature`) | Lab 2, Lab 4 |
| [**SageMath**](https://www.sagemath.org/) | Full elliptic-curve arithmetic built in — point addition/multiplication without hand-rolling it | Lab 4 (4.5) |
| **Python `cryptography` library** | AES, RSA/ECDSA key loading and signature verification used throughout the solvers here | Lab 2, Lab 4 |

---

## Glossary

| Term | Meaning |
|------|---------|
| **Encoding** | A reversible, keyless representation of data (Base64, hex) — not security |
| **Encryption** | Transforming data with a *secret key* so it can't be read without that key |
| **Crib** | A known or guessed fragment of plaintext, used to recover a key or keystream |
| **Keystream** | The pseudo-random byte sequence XORed with plaintext in a stream cipher |
| **Nonce / IV** | A number used once per encryption to ensure the same plaintext never produces the same ciphertext twice |
| **ECB mode** | Encrypts each block independently — leaks repeated-block patterns |
| **CBC mode** | Chains each block's encryption to the previous ciphertext block |
| **PKCS#7 padding** | Fills the last block to a full block size; also doubles as an "is this key right?" check |
| **Salt** | Random public data mixed into a password before hashing, to defeat precomputed lookup tables |
| **HMAC** | A keyed hash construction resistant to length-extension attacks — strong only if the key is strong |
| **Digital signature** | Cryptographic proof that a message came from a specific private key and is unaltered |
| **Nonce reuse (ECDSA)** | Signing two different messages with the same random `k` — leaks the private key via simple algebra |

---

## Key takeaways

> **Across all three labs, almost every break came from the same handful of root causes.**

| Root cause | Where it showed up |
|---|---|
| Mistaking encoding for encryption | Lab 1.1, 1.2 |
| A key space small enough to brute force | Lab 1.3, Lab 2.1, Lab 4.3 |
| A secret derived from low-entropy input (a PIN, a password) | Lab 2.4, Lab 4.1, Lab 4.2 |
| Reusing a key/nonce/keystream that must be used only once | Lab 2.5, Lab 4.5 |
| A cipher/mode that preserves exploitable structure | Lab 1.5, Lab 2.2 |
| Trusting data without actually verifying its signature | Lab 4.4 |

Every one of these is a real mistake that has appeared — and been exploited — in real software, from Wi-Fi protocols to game consoles to cryptocurrency wallets.

---

<sub>Educational writeup for a university cryptography course. All challenge data comes from the provided lab files.</sub>

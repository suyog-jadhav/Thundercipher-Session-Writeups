[← Cryptography Index](../README.md) · [Next: Lab 2 ›](../Lab2-Symmetric-Encryption/README.md)

## Results at a Glance

| # | Challenge | Technique | Flag |
|:-:|-----------|-----------|------|
| 1 | Base64 | Decode, don't decrypt | `ThunderCipher{b4s364_1s_n0t_3ncrypt10n}` |
| 2 | Layered encodings | Binary → hex → Base64 | `ThunderCipher{3nc0d1ng_l4y3rs_4r3_n0t_s3cur1ty}` |
| 3 | Caesar cipher | Brute force all 26 shifts | `ThunderCipher{c43s4r_w0uld_b3_pr0ud}` |
| 4 | Vigenère cipher | Crib-recovered key (`storm`) | `ThunderCipher{v1g3n3r3_squ4r3_c0nqu3r3d}` |
| 5 | Substitution cipher | Frequency analysis / hill-climbing | `ThunderCipher{fr3qu3ncy_4n4lys1s_w1ns}` |

## Running the Solver

```bash
cd ..
python3 solve_lab1.py Lab1-Classical-Ciphers
```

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

---

| Previous | Index | Next |
| :--- | :---: | ---: |
| [← Cryptography Index](../README.md) | [Cryptography Index](../README.md) | [Lab 2 — Symmetric Encryption ›](../Lab2-Symmetric-Encryption/README.md) |

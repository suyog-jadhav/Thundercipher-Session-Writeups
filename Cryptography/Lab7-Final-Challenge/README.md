[← Cryptography Index](../README.md) · [‹ Prev: Lab 6](../Lab6-Crypto-Attacks/README.md)

# Lab 7 — The Final Challenge (Beginner-Friendly Writeup)

![Category](https://img.shields.io/badge/category-cryptography-blue)
![Topics](https://img.shields.io/badge/topics-encoding%20%7C%20RSA%20%7C%20stream%20ciphers%20%7C%20classical%20ciphers-purple)
![Language](https://img.shields.io/badge/solver-Python%203.8%2B-yellow)
![Level](https://img.shields.io/badge/level-capstone-brightgreen)
![Solved](https://img.shields.io/badge/solved-4%20%2F%204-success)

> The capstone lab: four challenges that each quietly combine two or three ideas from the earlier labs, with no hints about which technique applies. This writeup names the "aha" moment for each one and shows the full, verified solve.
>
> This pairs with the [Lab 1](../Lab1-Classical-Ciphers/README.md)–[Lab 6](../Lab6-Crypto-Attacks/README.md) writeups. If a technique here feels unfamiliar, it was almost certainly introduced in one of those — this lab is designed to be solved *with* that toolbox, not a new one.

---

## Table of contents

- [How to use this repo](#how-to-use-this-repo)
- [Results at a glance](#results-at-a-glance)
- [Setup](#setup)
- [Challenge 1 — Matryoshka](#challenge-1--matryoshka)
- [Challenge 2 — The intern's RSA](#challenge-2--the-interns-rsa)
- [Challenge 3 — Predict the stream](#challenge-3--predict-the-stream)
- [Challenge 4 — The Thunder Vault](#challenge-4--the-thunder-vault)
- [How to recognize an unknown cipher (a general method)](#how-to-recognize-an-unknown-cipher-a-general-method)
- [Other tools that solve these](#other-tools-that-solve-these)
- [Glossary](#glossary)
- [Key takeaways](#key-takeaways)

---

## How to use this repo

```text
.
├── README.md
├── solve_lab7.py                       <- solves all 4 challenges end to end
├── requirements.txt
└── Lab7-Final-Challenge/
    ├── question-1/matryoshka.txt
    ├── question-2/public.txt
    ├── question-3/{lcg_cipher.py, ciphertext.hex}
    └── question-4/{memo.enc, rsa_wrap.txt, vault.bin}
```

```bash
cd ..
pip install -r requirements.txt
python3 solve_lab7.py Lab7-Final-Challenge
```

A **flag** is the hidden secret you hunt for in a CTF (Capture The Flag). Here every flag looks like `ThunderCipher{...}`.

> [!TIP]
> None of these four challenges name their technique up front — that's the point of a final lab. Section ["How to recognize an unknown cipher"](#how-to-recognize-an-unknown-cipher-a-general-method) at the end distills the detective process used across all four into a reusable checklist.

---

## Results at a glance

| # | Challenge | What made it tricky | Techniques combined | Flag |
|:-:|-----------|----------------------|----------------------|------|
| 1 | Matryoshka | Seven *different* encodings stacked with no labels | Base64, Ascii85, Base32, hex, ROT13, string reversal | `ThunderCipher{m4tryoshk4_d0lls_4ll_th3_w4y_d0wn}` |
| 2 | The intern's RSA | A modulus that *looks* like ordinary two-prime RSA | General-purpose factoring (not Fermat), φ(n) with many primes | `ThunderCipher{sm00th_mult1_pr1m3_rs4}` |
| 3 | Predict the stream | Looks like "just AES," but it's a hand-rolled LCG stream cipher | Known-plaintext crib + LCG algebra | `ThunderCipher{l1n34r_c0ngru3nc3_1s_pr3d1ct4bl3}` |
| 4 | The Thunder Vault | A 3-stage chain: Vigenère → RSA unwrap → AES | Index of coincidence, frequency + quadgram cracking, small-`e` RSA, AES-CBC | `ThunderCipher{y0u_0p3n3d_th3_thund3r_v4ult}` |

---

## Setup

```bash
pip install cryptography sympy
```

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

# Challenge 1 — Matryoshka

![Difficulty](https://img.shields.io/badge/difficulty-medium-yellow)
![Technique](https://img.shields.io/badge/technique-automated%20layer%20peeling-blue)

> [!NOTE]
> **Style: let the computer recognize the layers, not you.** A matryoshka doll challenge isn't really about knowing seven encodings by heart — it's about having a *process* that recognizes each one automatically and keeps going until nothing more can be peeled.

### The challenge

One long blob of text in `matryoshka.txt`. No hints about what encodings were used or in what order — only the lab's opening line: "identify an unknown encoding or cipher on your own."

### The general approach: try everything, keep what looks like progress

Rather than guessing the order by eye, we write a loop that, at each layer, tries every standard transform we know (Base64, Ascii85, Base32, hex) and keeps whichever one turns the gibberish into something more "text-like" — readable ASCII, or at least a string that successfully decodes as the *next* most plausible encoding:

```mermaid
flowchart TD
    L["Current layer"] --> T1{"Valid Base64/Ascii85/<br/>Base32/hex, AND result<br/>looks like text?"}
    T1 -- "yes" --> N["Peel that layer, repeat"]
    T1 -- "no" --> T2{"Reversing the string<br/>then unlocks a decode?"}
    T2 -- "yes" --> N
    T2 -- "no" --> T3["Try ROT13<br/>(it never 'fails', so it's last resort)"]
    T3 --> N
    N --> F{"Contains<br/>'ThunderCipher{'?"}
    F -- "yes" --> DONE["Done!"]
    F -- "no" --> L
```

ROT13 is tried last specifically because it **always "succeeds"** (every input is valid ROT13 input) — if we tried it first, we'd never know whether we'd actually made progress or just scrambled letters differently.

### Peeling it, layer by layer

Running this process on the real file reveals the seven layers in order:

| Step | Transform | What the data looked like after |
|:-:|---|---|
| 1 | Base64 decode | `4Ztr,<*E9l<)QF\<*;%J6<$]O6o...` |
| 2 | Ascii85 decode | `===STZUGTRMGTY4GBTNID2IG...` |
| 3 | **Reverse the string** | `GQ4TKNBXGUZTCNTGG5QTINJX...` |
| 4 | Base32 decode | `495475316f7a45797078416370...` |
| 5 | Hex decode | `ITu1ozEypxAcpTuypaggAUEl...` |
| 6 | ROT13 | `VGh1bmRlckNpcGhlcnttNHRy...` |
| 7 | Base64 decode | `ThunderCipher{m4tryoshk4_...}` |

Step 3 is the one most people get stuck on: the Ascii85 output doesn't look like *any* known encoding at first glance — until you notice it reads like Base32 **backwards**. Reversing a string costs nothing to try, so it belongs early in any "try everything" checklist.

### The code

```python
import base64, codecs

def looks_textish(data):
    try:
        text = data.decode()
    except Exception:
        return False
    return sum(32 <= ord(c) < 127 or c in '\n\r\t' for c in text) / max(len(text), 1) > 0.9

def try_transforms(text):
    results = []
    for name, fn in [('base64', base64.b64decode), ('ascii85', base64.a85decode),
                      ('base32', base64.b32decode), ('hex', bytes.fromhex)]:
        try:
            out = fn(text)
            if looks_textish(out):
                results.append((name, out))
        except Exception:
            continue
    return results

layer = open('matryoshka.txt').read().strip()
while 'ThunderCipher{' not in layer:
    decoded = try_transforms(layer)
    if decoded:
        layer = decoded[0][1].decode()
    elif try_transforms(layer[::-1]):
        layer = layer[::-1]
    else:
        layer = codecs.decode(layer, 'rot_13')
```

### Flag

```text
ThunderCipher{m4tryoshk4_d0lls_4ll_th3_w4y_d0wn}
```

### Lesson

Stacking encodings (this lab's Lab 1.2 already made this point once) is never real security — it's always fully reversible with no secret key. What's new here is the *meta*-lesson: when you don't know what you're looking at, **don't try to recognize it by eye; write a loop that recognizes it for you.** The same "try every known transform, keep whatever looks like progress" pattern scales to far deeper nesting than a human would want to peel by hand.

<br>

---
---

# Challenge 2 — The intern's RSA

![Difficulty](https://img.shields.io/badge/difficulty-medium-yellow)
![Technique](https://img.shields.io/badge/technique-general%20factoring-orange)

> [!IMPORTANT]
> **Style: don't assume the shape of the problem.** Every RSA challenge so far in these labs assumed `n = p × q` (two primes). This one quietly breaks that assumption — and the fix is to stop assuming and just factor.

### Why this isn't Lab 3's Fermat trick again

Lab 3's "close primes" challenge used **Fermat's method**, which specifically exploits `n = p × q` where `p` and `q` are close together. Here:

```text
n bit-length: 631
```

631 bits is an unusual size for a "normal" RSA modulus (which are almost always a round power-of-two-ish size like 1024 or 2048 bits). That oddity — plus the lab calling this "the intern's RSA," hinting at a mistake — is worth noticing *before* reaching for Fermat.

### The real structure: many small primes, not two large ones

Instead of guessing, we hand the modulus to a general-purpose factoring routine and see what comes back:

```python
import sympy
factors = sympy.factorint(n, limit=10**7)
```

```mermaid
flowchart LR
    N["631-bit modulus n"] --> F["sympy.factorint()"]
    F --> P["20 distinct ~32-bit primes,<br/>each one small enough for<br/>simple trial division / Pollard's rho"]
    P --> PHI["phi(n) = product of (p_i - 1)<br/>for all 20 primes"]
    PHI --> D["d = e^-1 mod phi(n)"]
    style P fill:#d4edda,stroke:#28a745,color:#000
```

It turns out `n` is the product of **20 separate ~32-bit primes** — not two 315-bit primes at all. Thirty-two-bit numbers are *trivial* to factor (even simple trial division finds them in microseconds); the "intern's mistake" was almost certainly generating many small factors (maybe meant to look impressively large when multiplied together) rather than two genuinely large, hard-to-factor primes.

### Why RSA still "works" mathematically with many primes — but isn't safe

RSA's math doesn't strictly require exactly two prime factors. Given *any* complete factorization of `n` into primes `p₁, p₂, ..., pₖ`, Euler's totient generalizes cleanly:

```text
φ(n) = (p₁ - 1)(p₂ - 1) ... (pₖ - 1)
```

and everything else (computing `d = e⁻¹ mod φ(n)`, decrypting with `m = c^d mod n`) proceeds exactly as in two-prime RSA. The math holds — but **security was never about the formula being "a two-factor equation."** It's about factoring being hard, and factoring a product of twenty 32-bit numbers is not hard at all.

### The code

```python
import sympy

n, e, c = ...  # from public.txt

factors = sympy.factorint(n, limit=10**7)
primes = list(factors.keys())

phi = 1
for p in primes:
    phi *= (p - 1)

d = pow(e, -1, phi)
m = pow(c, d, n)
print(m.to_bytes((m.bit_length() + 7) // 8, 'big'))
```

### Flag

```text
ThunderCipher{sm00th_mult1_pr1m3_rs4}
```

("Smooth" is the technical term for a number whose factors are all small — exactly the property that makes `n` here easy to factor.)

### Lesson

**A big modulus is not automatically a secure modulus.** Security depends entirely on how `n` was built. This is a real historical category of RSA failure (tools like `sympy.factorint`, `yafu`, and the GNFS implementations used in Lab 3 and 5's writeups all exist in part to catch exactly this kind of weak-generation mistake) — and it's why production systems use certified prime-generation routines, never custom or ad-hoc approaches.

<br>

---
---

# Challenge 3 — Predict the stream

![Difficulty](https://img.shields.io/badge/difficulty-medium-yellow)
![Technique](https://img.shields.io/badge/technique-LCG%20algebra-red)

> [!CAUTION]
> **Style: read the source, not just the ciphertext.** This one *gives us the cipher's exact code* — the only secret is three numbers plugged into it. The entire attack is "solve for three unknowns."

### The cipher we're given

```python
M = 2**31 - 1          # public
a = ?                  # secret
c = ?                  # secret
seed = ?               # secret

def keystream():
    s = seed
    while True:
        s = (a * s + c) % M
        yield s.to_bytes(4, "big")
```

This is a **Linear Congruential Generator (LCG)** — a classic, fast pseudo-random number generator, the same *family* of algorithm Lab 6.3 showed is dangerous for cryptography (Python's own `random` module is a different, more complex LCG-like generator — a Mersenne Twister — but shares the core weakness: **its internal state is fully determined by a short recurrence relation**).

### The key insight: three plaintext bytes are all we need

Every flag in this series begins with the fixed string `ThunderCipher{`. XOR-ing that known plaintext against the start of the ciphertext hands us the **exact keystream bytes** the cipher produced — no guessing required:

```text
keystream_bytes = ciphertext XOR known_plaintext
```

That gives us three full 4-byte LCG outputs, `s1`, `s2`, `s3` (one generator call = 4 keystream bytes). Three consecutive outputs of a linear recurrence is *exactly* enough information to solve for both unknowns `a` and `c`:

```mermaid
flowchart LR
    CT["ciphertext bytes"] -->|"XOR known<br/>'ThunderCipher{'"| KS["keystream bytes"]
    KS --> S["s1, s2, s3<br/>(three LCG outputs)"]
    S --> ALG["Simple algebra<br/>(see below)"]
    ALG --> AC["Recovered a and c"]
    AC --> SEED["Run the recurrence<br/>backwards to get seed"]
    SEED --> FULL["Regenerate the ENTIRE<br/>keystream from scratch"]
    style FULL fill:#d4edda,stroke:#28a745,color:#000
```

### The algebra

The recurrence is `s_{i+1} = a·s_i + c (mod M)`. Writing it for consecutive pairs and subtracting cancels out `c`:

```text
s2 = a·s1 + c   (mod M)
s3 = a·s2 + c   (mod M)
-----------------------
s3 - s2 = a·(s2 - s1)   (mod M)

      a = (s3 - s2) · (s2 - s1)⁻¹   (mod M)
      c = s2 - a·s1                  (mod M)
```

`M = 2³¹ - 1` happens to be a **Mersenne prime**, which guarantees every nonzero value has a modular inverse — exactly what `pow(x, -1, M)` needs to work.

### Recovering the seed and decrypting everything

Once `a` and `c` are known, the very first equation (`s1 = a·seed + c mod M`) rearranges to solve for the seed too, letting us regenerate the *entire* keystream from scratch — not just the three blocks we started with:

```python
M = 2**31 - 1
ciphertext = bytes.fromhex(open('ciphertext.hex').read().strip())
crib = b'ThunderCipher{'

keystream_prefix = bytes(c ^ p for c, p in zip(ciphertext, crib))
states = [int.from_bytes(keystream_prefix[i:i+4], 'big') for i in range(0, 12, 4)]
s1, s2, s3 = states

a = ((s3 - s2) * pow((s2 - s1) % M, -1, M)) % M
c = (s2 - a * s1) % M
seed = ((s1 - c) * pow(a, -1, M)) % M

def keystream(seed, a, c, M):
    s = seed
    while True:
        s = (a * s + c) % M
        yield s.to_bytes(4, 'big')

ks = keystream(seed, a, c, M)
plaintext = b''.join(
    bytes(p ^ k for p, k in zip(ciphertext[i:i+4], next(ks)))
    for i in range(0, len(ciphertext), 4)
)
```

### Flag

```text
ThunderCipher{l1n34r_c0ngru3nc3_1s_pr3d1ct4bl3}
```

The decrypted message even ends with its own moral: `// stay unpredictable`.

### Lesson

**A linear recurrence is the opposite of unpredictable.** Any PRNG whose next output is a simple, known mathematical function of its current state — as every LCG is, by definition — can be fully reconstructed from just a handful of consecutive outputs, which is exactly what a few bytes of known/guessed plaintext hands an attacker for free. This is the same fundamental flaw as Lab 6.3's `time.time()`-seeded PRNG, just exploited a different way: there, we guessed the *seed*; here, we solved for the *entire recurrence* directly. Cryptographically secure generators are specifically designed so that no such closed-form relationship between outputs exists.

<br>

---
---

# Challenge 4 — The Thunder Vault

![Difficulty](https://img.shields.io/badge/difficulty-hard-red)
![Technique](https://img.shields.io/badge/technique-3--stage%20chain-red)

> [!WARNING]
> **Style: a chain, not a single puzzle.** Three separate weaknesses, each from an earlier lab, stacked so that solving one unlocks the information needed for the next. This is the lab's own description of "The Thunder Vault" in miniature.

### The three stages

```mermaid
flowchart TD
    A["Stage A: memo.enc<br/>(Base64-wrapped Vigenere cipher)"] -->|"decrypt to read<br/>the vault creator's notes"| B["Stage B: rsa_wrap.txt<br/>(RSA-wrapped AES key, e=3, no padding)"]
    B -->|"integer cube root<br/>unwraps the AES key"| C["Stage C: vault.bin<br/>(AES-128-CBC, PKCS7 padding)"]
    C -->|"decrypt with the<br/>recovered AES key"| FLAG["The flag"]
    style FLAG fill:#d4edda,stroke:#28a745,color:#000
```

<br>

### Stage A — Cracking the memo (Vigenère, the hard way)

`memo.enc` is Base64 text that decodes to a message mixing readable punctuation/spacing with scrambled letters — the signature of a **Vigenère cipher** applied only to alphabetic characters (exactly like Lab 1.4 and Lab 1.5).

**Finding the key length** with the **index of coincidence** (IC): for each candidate key length, split the ciphertext's letters into that many interleaved groups (one per key position) and measure how "clumped" the letter frequencies are within each group. English text has an IC around 0.065–0.070; random letters sit around 0.038. Testing lengths 1–15 shows one unmistakable winner:

```text
key length  1     2     3     4     5     6     7     8     9     10    ...
IC         0.042 0.042 0.051 0.041 0.042 0.051 0.040 0.040 0.0705 0.044 ...
                                                        ^^^^^^
                                                  clear winner: length 9
```

**Cracking each key letter** by single-letter frequency analysis gets most of the key right — but on a message this short (314 letters ÷ 9 ≈ 35 letters per key position), frequency statistics are noisy, and one or two letters often come out wrong on the first pass:

```text
first guess:  LIGHINIYG   ->  "VAULE MEBO - EYES ZNLN" (close, but clearly wrong)
```

**Refining with quadgrams** (the same technique Lab 1.5 used to crack a full substitution cipher): try all 26 possibilities for each key letter in turn, keeping whichever makes the decrypted text's 4-letter-sequence statistics look most like real English, and repeat until no single-letter change helps anymore:

```python
def refine_key_with_quadgrams(letters, key, model, floor):
    key = list(key)
    best_total = score_letters(vigenere_decrypt(letters, ''.join(key)), model, floor)
    for _ in range(10):
        improved = False
        for i in range(len(key)):
            best_letter, best_score = key[i], best_total
            for candidate in 'ABCDEFGHIJKLMNOPQRSTUVWXYZ':
                if candidate == key[i]:
                    continue
                key[i] = candidate
                score = score_letters(vigenere_decrypt(letters, ''.join(key)), model, floor)
                if score > best_score:
                    best_score, best_letter = score, candidate
            key[i] = best_letter
            if best_score > best_total:
                best_total, improved = best_score, True
        if not improved:
            break
    return ''.join(key)
```

This converges to the real key — **`LIGHTNING`** — and the memo reads perfectly:

```text
VAULT MEMO - EYES ONLY
The AES key that protects vault.bin was wrapped with our RSA key from rsa_wrap.txt.
We used a public exponent of three and skipped the padding step to save time.
The AES key is sixteen bytes long, used as AES one two eight in CBC mode with PKCS seven padding.
Layout of vault.bin: the first sixteen bytes are the IV, the rest is the ciphertext.
Destroy this memo after reading.
```

The vault's own creator has just told us exactly how to attack it.

<br>

### Stage B — Unwrapping the AES key (textbook RSA strikes again)

The memo confirms it in plain English: **`e=3`, no padding.** That's the exact setup from Lab 3.2 ("small exponent, no padding") — the AES key, as a number, was simply never large enough for `wrapped_key = key³ mod n` to wrap around the modulus. So the "encrypted" key is really just `key³`, in disguise:

```python
def integer_nth_root(x, k):
    lo, hi = 0, 1 << (x.bit_length() // k + 1)
    while lo < hi:
        mid = (lo + hi) // 2
        if mid**k < x: lo = mid + 1
        else: hi = mid
    return lo

aes_key_int = integer_nth_root(wrapped_key, 3)
assert aes_key_int ** 3 == wrapped_key      # confirms no modular wraparound occurred
aes_key = aes_key_int.to_bytes(16, 'big')
```

<br>

### Stage C — Opening the vault (AES-CBC, by the book)

The memo told us the exact layout: first 16 bytes are the IV, the rest is AES-128-CBC ciphertext with standard PKCS#7 padding:

```python
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

blob = open('vault.bin', 'rb').read()
iv, body = blob[:16], blob[16:]
decryptor = Cipher(algorithms.AES(aes_key), modes.CBC(iv)).decryptor()
plaintext = decryptor.update(body) + decryptor.finalize()
pad_len = plaintext[-1]
print(plaintext[:-pad_len].decode())
```

### Flag

```text
ThunderCipher{y0u_0p3n3d_th3_thund3r_v4ult}
```

### Lesson

Real-world compromises are rarely "one giant crack." They're usually a **chain**: a classical cipher protecting a memo that documents a key-management mistake, which exposes a key protected by a textbook RSA mistake, which decrypts the actual payload. Breaking the chain at its weakest link (here, the classical cipher, which took the least computational effort of the three) cascades into everything downstream of it. This is exactly why defense-in-depth only works if *every* layer is independently strong — a chain really is only as strong as its weakest link.

---
---

# How to recognize an unknown cipher (a general method)

Every challenge in this lab deliberately withheld the name of the technique. Here's the checklist that worked, distilled from all four:

1. **Look at the raw data first.** Length, character set, and structure tell you a lot before you decrypt anything:
   - Only `A–Z a–z 0–9 + /` and length a multiple of 4, often `=`-padded → **Base64**.
   - Only `A–Z 2–7`, often `=`-padded → **Base32**.
   - Only `0–9 a–f` → **hex**.
   - A modulus and exponent and ciphertext together → **RSA**; check its bit length against what's "normal" (1024/2048/4096) before assuming anything about its structure.
   - A README, comment, or source file *given to you* describing the algorithm → read it. (Challenge 3 handed us the entire cipher; the only unknowns were three numbers.)

2. **If it decodes but still looks scrambled, suspect a classical cipher next.** Compute the **index of coincidence** to tell a transposition/substitution-family cipher (clumped letter frequencies) from true randomness (flat frequencies) and to guess a repeating key's length.

3. **Known or guessable plaintext breaks almost everything.** Every "fixed-format flag" (`ThunderCipher{...}`), every standard file header, every expected greeting is a crib waiting to be used — against XOR (Lab 2), Vigenère (Lab 1 and here), and even a custom stream cipher's internal recurrence (Challenge 3).

4. **A "big number" isn't automatically secure.** Before applying a specific RSA attack (Fermat, Wiener, common modulus), just try general factoring first (`sympy.factorint`) — it's cheap, and it catches mistakes (like Challenge 2's many small primes) that a more "clever" targeted attack would miss entirely.

5. **When several weaknesses chain together, solve them in the order the data unlocks them**, not necessarily the order they're listed. Challenge 4's memo had to come first, purely because it told us *which* RSA weakness to look for next.

---

## Other tools that solve these

| Tool | What it does | Helps with |
|------|--------------|:----------:|
| [**CyberChef**](https://gchq.github.io/CyberChef/) | Its "Magic" wand recognizes and auto-peels stacked encodings exactly like Challenge 1 | Challenge 1 |
| [**RsaCtfTool**](https://github.com/RsaCtfTool/RsaCtfTool) | Automatically tries many-small-prime factoring, Wiener, and more against a single `n`/`e`/`c` | Challenge 2 |
| **sympy** (`factorint`, `discrete_log`) | General-purpose factoring and number theory in a few lines of Python | Challenge 2 |
| **gmpy2** | Fast arbitrary-precision integer roots and modular arithmetic for large numbers | Challenge 3, 4 |
| [**dcode.fr**](https://www.dcode.fr/) | Automatic Vigenère key-length/key detection, and dozens of classical cipher solvers | Challenge 4 |
| **OpenSSL** | `openssl enc` for the final AES-CBC step once the key is recovered | Challenge 4 |
| **Python `cryptography` library** | AES primitives used throughout this solver | Challenge 4 |

---

## Glossary

| Term | Meaning |
|------|---------|
| **Crib** | A known or guessed fragment of plaintext, used to recover a key or keystream |
| **Index of coincidence (IC)** | A statistic measuring how "clumped" letter frequencies are — distinguishes English-like text from random letters, and helps find a repeating key's length |
| **Quadgram model** | Statistics on how common every 4-letter sequence is in real English, used to score candidate decryptions automatically |
| **Smooth number** | A number whose prime factors are all small — easy to factor, regardless of the number's total size |
| **LCG (Linear Congruential Generator)** | A simple, fast, but fully predictable pseudo-random number generator defined by `s_{i+1} = a·s_i + c mod M` |
| **Key wrapping** | Encrypting one cryptographic key with another key/algorithm, so it can be stored or transmitted safely |
| **Chained vulnerability** | A sequence of weaknesses where breaking one reveals the information needed to break the next |

---

## Key takeaways

> **Nothing in this lab introduced a new mathematical weakness. Every technique came from Labs 1 through 6 — this lab's real lesson is recognizing *which* one applies when nobody tells you.**

| Challenge | Where its technique first appeared |
|---|---|
| Stacked encodings | Lab 1.1, 1.2 |
| General RSA factoring over a targeted trick | Lab 3 (Fermat), Lab 5 (shared primes) — generalized here |
| Known-plaintext breaking a keystream generator | Lab 2.3 (XOR), Lab 6.3 (PRNG seed) — generalized here |
| Vigenère key recovery via IC + frequency + quadgrams | Lab 1.4, Lab 1.5 — combined here |
| Small-exponent RSA with no padding | Lab 3.2, Lab 6.1 |
| AES-CBC with a known key | Lab 2.4, Lab 2.5 |
| Chaining multiple weaknesses into one exploit | The whole lab |

Across all seven labs, the throughline has stayed the same: **cryptographic algorithms, used correctly, are extraordinarily strong. Nearly every flag captured this week came from a gap between the algorithm and how it was actually implemented, configured, or combined.**

---

<sub>Educational writeup for a university cryptography course — the capstone lab. All challenge data comes from the provided lab files.</sub>

---

| Previous | Index | Next |
| :--- | :---: | ---: |
| [‹ Lab 6 — Crypto Attacks](../Lab6-Crypto-Attacks/README.md) | [Cryptography Index](../README.md) | [Tools, Glossary & Takeaways →](../REFERENCE.md) |

[← Cryptography Index](../README.md) · [‹ Prev: Lab 2](../Lab2-Symmetric-Encryption/README.md) · [Next: Lab 4 ›](../Lab4-Hashing-and-Signatures/README.md)

# Lab 3 – Asymmetric Encryption: Beginner-Friendly Writeup

![Category](https://img.shields.io/badge/category-cryptography-blue)
![Topics](https://img.shields.io/badge/topics-RSA%20%7C%20Diffie--Hellman%20%7C%20AES-purple)
![Language](https://img.shields.io/badge/solver-Python%203.8%2B-yellow)
![Level](https://img.shields.io/badge/level-beginner-brightgreen)
![Solved](https://img.shields.io/badge/solved-5%20%2F%205-success)

> Five CTF-style crypto challenges, solved step by step in Python.
> **No prior crypto knowledge is assumed.** If you can read basic Python, you can follow along.

---

## Table of contents

- [How to use this repo](#how-to-use-this-repo)
- [Results at a glance](#results-at-a-glance)
- [Concepts you need first](#concepts-you-need-first)
- [Setup](#setup)
- [Challenge 1 – RSA 101](#challenge-1--rsa-101)
- [Challenge 2 – Small exponent](#challenge-2--small-exponent-e--3)
- [Challenge 3 – Close primes](#challenge-3--close-primes-fermat)
- [Challenge 4 – Common modulus](#challenge-4--common-modulus-attack)
- [Challenge 5 – Diffie-Hellman + AES](#challenge-5--diffie-hellman--aes)
- [Other tools that solve these](#other-tools-that-solve-these)
- [Cheat sheet: spotting the attack](#cheat-sheet-spotting-the-attack)
- [Glossary](#glossary)
- [Key takeaways](#key-takeaways)

---

## How to use this repo

```text
.
├── README.md                      <- this writeup
├── solve_lab3.py                  <- one script that solves all five challenges
└── Lab3-Asymmetric-Encryption/    <- the challenge files (from the lab zip)
    ├── question-1/rsa101.txt
    ├── question-2/public.txt
    ├── question-3/public.txt
    ├── question-4/intercept.txt
    └── question-5/exchange.txt
```

```bash
pip install -r ../requirements.txt   # only needed for Challenge 5 (AES)
cd .. && python3 solve_lab3.py Lab3-Asymmetric-Encryption
```

A **flag** is the hidden secret you hunt for in a CTF (Capture The Flag). Here every flag looks like `ThunderCipher{...}`.

> [!TIP]
> Want to learn rather than just read? Try each challenge yourself after reading the *Concepts* section, and only then open that challenge's solution.

---

## Results at a glance

| # | Challenge | Weakness | Technique | Flag |
|:-:|-----------|----------|-----------|------|
| 1 | RSA 101 | Primes `p`, `q` are given | Normal RSA decryption | `ThunderCipher{rs4_101_ph1_4nd_d}` |
| 2 | Small exponent | `e = 3`, no padding | Integer cube root | `ThunderCipher{sm4ll_3_n0_p4dd1ng_n0_pr0bl3m}` |
| 3 | Close primes | `p` and `q` nearly equal | Fermat factorisation | `ThunderCipher{f3rm4t_l0v3s_cl0s3_pr1m3s}` |
| 4 | Common modulus | Same `n`, two exponents | Extended Euclid | `ThunderCipher{c0mm0n_m0dulus_3xt3nd3d_3ucl1d}` |
| 5 | DH + AES | Tiny prime `p` | Discrete log, then AES-CBC | `ThunderCipher{d1scr3t3_l0g_1s_e4sy_w1th_sm4ll_p}` |

---

## Concepts you need first

<details>
<summary><b>1. Symmetric vs. asymmetric encryption</b></summary>

- **Symmetric** encryption uses *one* secret key to lock and unlock (like a house key). It is fast, e.g. **AES**, but both people must share the key first.
- **Asymmetric** encryption uses a *pair* of keys. The **public key** locks and can be shared with anyone. The **private key** unlocks and stays secret. Think of a mailbox: anyone can drop a letter in, but only the owner can open it. Example: **RSA**.

</details>

<details>
<summary><b>2. Messages are just numbers</b></summary>

Computers store text as bytes, and bytes are numbers (`A` = 65). A whole sentence is one very large number. RSA works on that number, so after decrypting we convert the number back to text.

```python
m = int.from_bytes(b'Hi', 'big')            # text -> number: 18537
m.to_bytes((m.bit_length() + 7) // 8, 'big')  # number -> text: b'Hi'
```

</details>

<details>
<summary><b>3. Modular arithmetic ("clock maths")</b></summary>

`a mod n` is the remainder after dividing `a` by `n`. On a 12-hour clock, 10 o'clock + 5 hours = 3 o'clock, because `15 mod 12 = 3`.

- Python: `a % n` for the remainder.
- Python: `pow(a, b, n)` computes `a^b mod n` quickly, even for gigantic numbers.
- A **modular inverse** of `e` is a number `d` with `e × d ≡ 1`. Python 3.8+: `pow(e, -1, modulus)`.

</details>

<details>
<summary><b>4. Primes and why factoring is hard</b></summary>

A prime can only be divided by 1 and itself. Multiplying two primes is easy (61 × 53 = 3233). Going backwards, from 3233 to 61 and 53, is *hard* once the numbers have hundreds of digits. **That one-way difficulty is the entire security of RSA.**

</details>

<details>
<summary><b>5. How RSA works</b></summary>

**Making keys (receiver):**

1. Pick two large secret primes `p` and `q`.
2. `n = p × q` (the **modulus**, public).
3. `φ(n) = (p − 1) × (q − 1)` ("phi", secret).
4. Choose a public exponent `e` (usually **65537**).
5. `d = e⁻¹ mod φ(n)` (the **private exponent**, secret).

Public key = `(n, e)`. Private key = `d`.

**Encrypt:** `c = m^e mod n`  **Decrypt:** `m = c^d mod n`

To compute `d` you need `φ(n)`, which needs `p` and `q`, which means factoring `n`. So every RSA challenge is either *"get p and q"* or *"find a trick that avoids needing d"*.

Real RSA also adds **padding** (OAEP) before encrypting. These challenges use "textbook RSA" with none, which is why they are breakable.

</details>

<details>
<summary><b>6. Diffie-Hellman (DH) key exchange</b></summary>

Two people agree on a shared secret over a public channel.

1. Public: a prime `p` and a base `g`.
2. Alice picks secret `a`, sends `A = g^a mod p`. Bob picks secret `b`, sends `B = g^b mod p`.
3. Alice computes `B^a mod p`, Bob computes `A^b mod p`. Both equal `g^(ab) mod p`, the **shared secret**.

An eavesdropper sees `p, g, A, B` and must solve the **discrete logarithm problem** (find `a` from `g^a mod p`). That is hard for a big `p` and trivial for a tiny one.

</details>

<details>
<summary><b>7. AES-CBC and padding</b></summary>

AES encrypts **16-byte blocks**. **CBC mode** chains blocks together and starts from a public random value, the **IV**. If the message is not a multiple of 16 bytes it is **padded** (PKCS#7: add N bytes, each with the value N). After decrypting, strip that padding.

</details>

---

## Setup

All five solutions share two tiny helpers. Paste them at the top of a file (`solve_lab3.py` already contains them).

```python
from pathlib import Path

def read_params(path):
    """Read lines like 'n = 1234' into a dict of strings."""
    params = {}
    for line in Path(path).read_text().splitlines():
        if '=' in line:
            k, v = line.split('=', 1)
            params[k.strip()] = v.strip()
    return params

def int_to_text(number):
    """Big integer -> readable text."""
    return number.to_bytes((number.bit_length() + 7) // 8, 'big').decode()
```

---

<br>

# Challenge 1 – RSA 101

![Difficulty](https://img.shields.io/badge/difficulty-easy-brightgreen)
![Technique](https://img.shields.io/badge/technique-textbook%20RSA-blue)

> [!NOTE]
> **Style of this section: a guided tutorial.** We follow the RSA recipe one numbered step at a time, using a toy example first and the real data second.

### What we are given

`question-1/rsa101.txt` contains `p`, `q`, `e = 65537` and `c`. The two secret primes are handed over.

### Step 0 – try it on a toy example first

Use the classic small numbers `p = 61`, `q = 53`, `e = 17`, message `m = 65`:

| Step | Calculation | Result |
|:----:|-------------|:------:|
| 1 | `n = 61 × 53` | `3233` |
| 2 | `φ = 60 × 52` | `3120` |
| 3 | `d = 17⁻¹ mod 3120` | `2753` |
| 4 | Encrypt: `65^17 mod 3233` | `c = 2790` |
| 5 | Decrypt: `2790^2753 mod 3233` | `65` (matches the original message) |

The real challenge is exactly this, with 512-bit primes.

### Step 1 – the plan

1. Compute `n = p × q`.
2. Compute `φ = (p − 1)(q − 1)`.
3. Compute `d = pow(e, -1, φ)`.
4. Compute `m = pow(c, d, n)` and convert to text.

### Step 2 – the code

```python
d = read_params('Lab3-Asymmetric-Encryption/question-1/rsa101.txt')
p, q, e, c = (int(d[k]) for k in ('p', 'q', 'e', 'c'))

n = p * q
phi = (p - 1) * (q - 1)
private_d = pow(e, -1, phi)
m = pow(c, private_d, n)
print(int_to_text(m))
```

### Flag

```text
ThunderCipher{rs4_101_ph1_4nd_d}
```

The flag even names the ingredients: RSA, **phi** and **d**.

### Lesson

RSA's strength lies *entirely* in keeping `p` and `q` secret. A 1024-bit modulus is fine, but leaking the primes breaks it instantly.

---

<br>

# Challenge 2 – Small exponent (e = 3)

![Difficulty](https://img.shields.io/badge/difficulty-easy-brightgreen)
![Technique](https://img.shields.io/badge/technique-integer%20root-orange)

> [!TIP]
> **Style of this section: a detective story.** We look at the clues (a tiny `e`, a short message, a huge `n`), reach one insight, and the answer drops out with no factoring.

### The clues

- `n` is a huge **2047-bit** number.
- `e = 3`, which is tiny.
- The message is a short sentence, about **351 bits**.

### The "aha"

Encryption is `c = m³ mod n`. The `mod n` only does something when `m³` is **bigger than `n`** (the clock wraps around). Let's check:

```mermaid
flowchart LR
    M["short message m<br/>~351 bits"] --> CUBE["compute m cubed<br/>~1053 bits"]
    CUBE --> Q{"is it bigger than n?<br/>n has 2047 bits"}
    Q -- "yes" --> HARD["wraps around: modulus hides m<br/>hard problem"]
    Q -- "NO, 1053 < 2047" --> EASY["no wrap-around: c equals m cubed<br/>just take a cube root"]
    style EASY fill:#d4edda,stroke:#28a745,color:#000
    style HARD fill:#f8d7da,stroke:#dc3545,color:#000
```

`1053 < 2047`, so the modulus never kicked in. The ciphertext is simply `m³`, and the plaintext is the **cube root** of `c`.

> [!WARNING]
> **Beginner trap:** `c ** (1/3)` in Python uses *floating-point* numbers and is only accurate to about 15 digits. For a 600-digit number it gives garbage. You need an exact **integer** root.

### The code

```python
def integer_nth_root(x, k):
    """Exact integer k-th root using binary search."""
    lo, hi = 0, 1 << (x.bit_length() // k + 1)
    while lo < hi:
        mid = (lo + hi) // 2
        if mid ** k < x:
            lo = mid + 1
        else:
            hi = mid
    return lo

d = read_params('Lab3-Asymmetric-Encryption/question-2/public.txt')
c, e = int(d['c']), int(d['e'])

m = integer_nth_root(c, e)
assert m ** e == c            # proves the root is exact -> attack worked
print(int_to_text(m))
```

The `assert` is a built-in proof: if `m³` equals `c` exactly, there was no wrap-around.

### Flag

```text
ThunderCipher{sm4ll_3_n0_p4dd1ng_n0_pr0bl3m}
```

### Lesson

A small `e` is only dangerous **without padding**, and unpadded RSA must never be used. Real systems add OAEP padding so that `m^e` is always huge and random-looking.

---

<br>

# Challenge 3 – Close primes (Fermat)

![Difficulty](https://img.shields.io/badge/difficulty-medium-yellow)
![Technique](https://img.shields.io/badge/technique-Fermat%20factoring-green)

> [!IMPORTANT]
> **Style of this section: a maths mini-lesson.** We learn one neat trick on paper first, then let Python do it on a 1023-bit number.

### What we are given

`n` (1023 bits), `e = 65537` and `c`. No `p` or `q` this time, so we must **factor `n`**.

### The trick: a difference of two squares

Any `n = p × q` (both odd) can be written as

```text
n = a² − b² = (a − b)(a + b)      so    p = a − b,   q = a + b
```

- `a` is the **average** of the two primes: `(p + q) / 2`.
- `b` is **half the gap** between them: `(q − p) / 2`.

If the primes are **close**, `b` is tiny, so `a` is just barely above `√n`. The method:

1. Start at `a = ⌈√n⌉`.
2. Compute `a² − n`. Is it a perfect square?
3. If yes, that square root is `b`: done. If no, try `a + 1` and repeat.

### Worked toy example: factor `n = 5959`

| Try `a` | `a² − 5959` | Perfect square? |
|:------:|:-----------:|:---------------:|
| 78 | 125 | No |
| 79 | 282 | No |
| 80 | 441 | Yes, `21²` |

So `b = 21`, giving `p = 80 − 21 = 59` and `q = 80 + 21 = 101`. Check: `59 × 101 = 5959`, correct

### The code

```python
from math import isqrt

def fermat_factor(n):
    a = isqrt(n)
    if a * a < n:
        a += 1                     # round up to ceil(sqrt(n))
    while True:
        b2 = a * a - n
        b = isqrt(b2)
        if b * b == b2:            # perfect square -> found it
            return a - b, a + b
        a += 1

d = read_params('Lab3-Asymmetric-Encryption/question-3/public.txt')
n, e, c = (int(d[k]) for k in ('n', 'e', 'c'))

p, q = fermat_factor(n)
phi = (p - 1) * (q - 1)
m = pow(c, pow(e, -1, phi), n)     # same decryption as Challenge 1
print(int_to_text(m))
```

### What actually happened

The primes are about **154 digits** long, but they differ by only about `4 × 10⁵⁹`, which is tiny in comparison. Fermat's method found the answer on the **very first try** (`a = ⌈√n⌉` was already correct). After that, decryption is identical to Challenge 1.

### Flag

```text
ThunderCipher{f3rm4t_l0v3s_cl0s3_pr1m3s}
```

### Lesson

`p` and `q` must be picked **independently at random**. Picking "a prime, then the next prime after it" is a fatal mistake.

---

<br>

# Challenge 4 – Common modulus attack

![Difficulty](https://img.shields.io/badge/difficulty-medium-yellow)
![Technique](https://img.shields.io/badge/technique-extended%20Euclid-purple)

> [!NOTE]
> **Style of this section: a proof-by-algebra walkthrough.** The attack is a short chain of algebra, so we show the maths line by line before any code.

### The intercepted data

The same secret message `m` was encrypted **twice** under the *same* modulus `n` but different exponents:

```text
c1 = m^e1 mod n     with e1 = 65537
c2 = m^e2 mod n     with e2 = 257
```

```mermaid
sequenceDiagram
    participant S as Sender
    participant R1 as Receiver 1 (n, e1)
    participant R2 as Receiver 2 (n, e2)
    participant E as Eve (attacker)
    S->>R1: c1 = m^e1 mod n
    S->>R2: c2 = m^e2 mod n
    Note over E: Eve sees n, e1, e2, c1, c2
    E->>E: no factoring needed, only algebra
```

### The algebra

1. `gcd(65537, 257) = 1` (both are prime), so the exponents are **coprime**.
2. The **Extended Euclidean Algorithm** finds integers `a`, `b` with

   ```text
   a·e1 + b·e2 = 1
   ```

3. Raise each ciphertext to its coefficient and multiply:

   ```text
   c1^a · c2^b = (m^e1)^a · (m^e2)^b = m^(a·e1 + b·e2) = m^1 = m
   ```

4. One of `a`, `b` is always **negative**. A negative power means "use the modular inverse", so first replace that ciphertext by `pow(c, -1, n)`.

### Toy example

`n = 55`, `e1 = 3`, `e2 = 7`, secret `m = 2`.

- `c1 = 2³ mod 55 = 8`, `c2 = 2⁷ mod 55 = 18`
- Extended Euclid: `(−2)·3 + 1·7 = 1`, so `a = −2`, `b = 1`
- `8⁻¹ mod 55 = 7` (since `8 × 7 = 56 ≡ 1`), so `c1^(−2) = 7² = 49`
- `m = 49 × 18 mod 55 = 882 mod 55 = 2`, matches the original message

### The code

```python
def extended_gcd(a, b):
    """Return (g, x, y) with a*x + b*y = g = gcd(a, b)."""
    if b == 0:
        return a, 1, 0
    g, x, y = extended_gcd(b, a % b)
    return g, y, x - (a // b) * y

d = read_params('Lab3-Asymmetric-Encryption/question-4/intercept.txt')
n = int(d['n'])
e1, c1 = int(d['e1']), int(d['c1'])
e2, c2 = int(d['e2']), int(d['c2'])

g, a, b = extended_gcd(e1, e2)
assert g == 1                        # exponents must be coprime

if a < 0: c1, a = pow(c1, -1, n), -a  # negative power -> modular inverse
if b < 0: c2, b = pow(c2, -1, n), -b

m = (pow(c1, a, n) * pow(c2, b, n)) % n
print(int_to_text(m))
```

### Flag

```text
ThunderCipher{c0mm0n_m0dulus_3xt3nd3d_3ucl1d}
```

(The flag says it: *extended euclid*.)

### Lesson

Never reuse one modulus `n` across users or exponents, and never encrypt the same plaintext twice without random padding.

---

<br>

# Challenge 5 – Diffie-Hellman + AES

![Difficulty](https://img.shields.io/badge/difficulty-medium-yellow)
![Technique](https://img.shields.io/badge/technique-discrete%20log%20%2B%20AES--CBC-red)

> [!CAUTION]
> **Style of this section: a pipeline.** The challenge chains several stages together (DH, then key derivation, then AES), so we treat it as an assembly line and check each stage.

### What we are given

```text
p = 2955698341        (public prime, only ~32 bits!)
g = 5                 (public base)
A = 2408685383        (Alice's public value)
B = 1425956043        (Bob's public value)
iv, ciphertext        (hex, an AES-CBC message)
```

### The pipeline

```mermaid
flowchart TD
    A1["Stage 1: break DH<br/>find a with g^a = A mod p"] --> A2["Stage 2: shared secret<br/>S = B^a mod p"]
    A2 --> A3["Stage 3: derive AES key<br/>SHA-256 of str(S), first 16 bytes"]
    A3 --> A4["Stage 4: AES-CBC decrypt<br/>with the given IV"]
    A4 --> A5["Stage 5: strip PKCS#7 padding<br/>read the flag"]
```

### What the eavesdropper sees

```mermaid
sequenceDiagram
    participant Alice
    participant Eve as Eve (attacker)
    participant Bob
    Alice->>Bob: p, g, A = g^a mod p
    Bob->>Alice: B = g^b mod p
    Note over Eve: Eve sees p, g, A, B
    Note over Alice,Bob: both compute S = g^(ab) mod p
    Eve->>Eve: solves discrete log (easy: p is tiny)
```

### Toy example (to see why it works)

`p = 23`, `g = 5`. Alice picks `a = 6`, Bob picks `b = 15`.

- `A = 5⁶ mod 23 = 8`, `B = 5¹⁵ mod 23 = 19`
- Alice: `19⁶ mod 23 = 2`. Bob: `8¹⁵ mod 23 = 2`. Both get **2**.
- Eve sees `8` and `19` and just tries `5¹, 5², 5³, ...` until she reaches `8`. She finds `a = 6`. Done.

Our real `p` is bigger, but still only about 3 billion possibilities, which a computer can try.

### How do we know we guessed the key derivation correctly?

The file doesn't say how the AES key was made, so we try the usual recipes. A **wrong key** decrypts to random garbage. The **right key** gives readable text that ends in valid padding (sixteen `0x10` bytes). That is a built-in answer checker. The winner:

```text
key = SHA-256( decimal string of S )[:16]      # AES-128
```

### The code

```python
import hashlib
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

d = read_params('Lab3-Asymmetric-Encryption/question-5/exchange.txt')
p, g, A, B = (int(d[k]) for k in ('p', 'g', 'A', 'B'))
iv = bytes.fromhex(d['iv'])
ct = bytes.fromhex(d['ciphertext'])

# Stage 1: brute-force the discrete log (takes up to ~1 minute in pure Python)
value = 1
for a in range(1, p):
    value = (value * g) % p
    if value == A:
        break
print('Alice secret a =', a)           # 345290145

# Stage 2: shared secret
S = pow(B, a, p)
print('shared secret  =', S)           # 1029571160

# Stage 3: derive the AES key
key = hashlib.sha256(str(S).encode()).digest()[:16]

# Stages 4-5: decrypt and strip PKCS#7 padding
dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
plain = dec.update(ct) + dec.finalize()
print(plain[:-plain[-1]].decode())
```

> [!TIP]
> **Faster:** replace the `for` loop with SymPy's baby-step giant-step: `from sympy.ntheory import discrete_log; a = discrete_log(p, A, g)`. It finishes instantly.

### Flag

```text
ThunderCipher{d1scr3t3_l0g_1s_e4sy_w1th_sm4ll_p}
```

### Lesson

DH is only as strong as `p`. Use 2048-bit primes (or elliptic-curve DH). DH also only gives a shared *number*: you still need a proper key-derivation step and a symmetric cipher to protect data.

---

<br>

## Other tools that solve these

Writing your own code is the best way to learn. In a real CTF you would also reach for:

| Tool | What it does | Helps with |
|------|--------------|:----------:|
| [**RsaCtfTool**](https://github.com/RsaCtfTool/RsaCtfTool) | Automatically tries many RSA attacks (small `e`, Fermat, common modulus, FactorDB, Wiener, ...). `python3 RsaCtfTool.py -n <n> -e <e> --uncipher <c>` | Q2, Q3, Q4 |
| [**FactorDB**](https://factordb.com) | Website with a huge database of already-factored numbers. Paste `n`. Always a quick first check. | Q3 |
| [**CyberChef**](https://gchq.github.io/CyberChef/) | No-code browser toolkit: hex/decimal/text conversion, SHA-256, AES decrypt (CBC, paste key and IV). | Q5 and conversions |
| **OpenSSL** | Command line crypto: `openssl enc -d -aes-128-cbc -K <hexkey> -iv <hexiv> -in cipher.bin` | Q5 |
| [**SageMath**](https://www.sagemath.org/) | Maths system built on Python: `factor(n)`, `inverse_mod`, `discrete_log(Mod(A,p), Mod(g,p))` | Q1, Q3, Q5 |
| **pycryptodome** | AES, RSA and helpers like `long_to_bytes`, `inverse` | all |
| **gmpy2** | Very fast big-integer maths, e.g. `gmpy2.iroot(c, 3)` | Q2 |
| **SymPy** | `factorint(n)` for small `n`, `discrete_log(p, A, g)` (baby-step giant-step), `mod_inverse` | Q3, Q5 |
| **yafu / msieve / CADO-NFS** | Heavy factoring programs for medium-sized `n` with no obvious weakness | not needed here |

---

## Cheat sheet: spotting the attack

When you meet an unknown RSA challenge, ask in order:

1. **Are `p` and `q` given?** Decrypt normally (Challenge 1).
2. **Is `e` tiny (3, 5, 17) and the message short?** Take an integer `e`-th root (Challenge 2).
3. **Is `n` small, or already on FactorDB?** Look it up.
4. **Is the same `n` used with different `e`?** Common modulus attack (Challenge 4).
5. **Could `p` and `q` be close?** Try Fermat. It costs nothing (Challenge 3).
6. **Is `e` huge (so `d` may be small)?** Try Wiener's attack *(not needed here)*.
7. **Same message to 3+ people with `e = 3` and different `n`?** Håstad's broadcast attack with the Chinese Remainder Theorem *(not needed here)*.

For **Diffie-Hellman**: check the size of `p`. Under about 60 bits, brute force or baby-step giant-step wins. If `p − 1` has only small prime factors, Pohlig-Hellman wins. Then find how the key was derived (a hash of the secret is the most common) and which cipher mode is used.

---

## Glossary

| Term | Meaning |
|------|---------|
| **Plaintext (`m`)** | The original message, as a number |
| **Ciphertext (`c`)** | The encrypted message |
| **Modulus (`n`)** | `p × q`, the public "clock size" of RSA |
| **Public exponent (`e`)** | Part of the public key, usually 65537 |
| **Private exponent (`d`)** | The secret that decrypts: `d = e⁻¹ mod φ(n)` |
| **φ (phi, totient)** | `(p − 1)(q − 1)` |
| **Modular inverse** | The number you multiply by to get 1 on the clock |
| **GCD** | Greatest common divisor. "Coprime" means GCD = 1 |
| **Padding** | Extra bytes added for safety (OAEP for RSA) or to fill AES blocks (PKCS#7) |
| **Discrete logarithm** | Finding `x` in `g^x mod p`. Easy for small `p`, hard for large `p` |
| **IV** | Public, non-secret starting value for CBC mode |
| **Flag** | The secret string you hunt for in a CTF |

---

## Key takeaways

> **The maths of RSA and Diffie-Hellman is strong. Implementations fail through bad parameters.**

| Mistake | Where it showed up |
|---------|--------------------|
| Leaking the secret primes | Challenge 1 |
| Tiny exponent with no padding | Challenge 2 |
| Primes chosen too close together | Challenge 3 |
| Reusing one modulus with different exponents | Challenge 4 |
| Tiny Diffie-Hellman prime | Challenge 5 |

Every one of these is a real mistake that has appeared in real software.

---

<sub>Educational writeup for a university cryptography lab. All challenge data comes from the provided lab files.</sub>

---

| Previous | Index | Next |
| :--- | :---: | ---: |
| [‹ Lab 2 — Symmetric Encryption](../Lab2-Symmetric-Encryption/README.md) | [Cryptography Index](../README.md) | [Lab 4 — Hashing and Signatures ›](../Lab4-Hashing-and-Signatures/README.md) |

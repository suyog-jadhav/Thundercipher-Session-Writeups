[← Cryptography Index](../README.md) · [‹ Prev: Lab 5](../Lab5-PKI-and-Certificates/README.md) · [Next: Lab 7 ›](../Lab7-Final-Challenge/README.md)

## Results at a Glance

| # | Challenge | Real-world name | Flag |
|:-:|-----------|------------------|------|
| 1 | Same message, 3 recipients, `e=3`, no padding | Håstad's broadcast attack | `ThunderCipher{h4st4d_br04dc4st_cr7_m4g1c}` |
| 2 | Enormous public exponent `e` | Wiener's attack (small `d`) | `ThunderCipher{w13n3r_s4ys_d_t00_sm4ll}` |
| 3 | `random.seed(int(time.time()))` | Predictable PRNG seed | `ThunderCipher{t1m3_1s_n0t_4_s33d}` |
| 4 | Encrypted session token, live service | CBC bit-flipping | *(your own live flag — see below)* |
| 5 | VALID/INVALID oracle, live service | CBC padding-oracle (Vaudenay) attack | *(your own live flag — see below)* |

> [!NOTE]
> Questions 4 and 5 generate a **fresh random AES key and a fresh flag environment variable every time the server starts**, so there's no single fixed flag to publish here — the exploit code is what matters. Every code sample below was proven against a local test run of the lab's exact `server.py`, printing `ThunderCipher{BITFLIP_TEST}` and `ThunderCipher{ORACLE_TEST}` as stand-ins; pointing the same script at the real `host:port` recovers the real flag the same way.

## Running the Solver

```bash
cd ..
pip install -r requirements.txt
python3 solve_lab6.py Lab6-Crypto-Attacks
```

---

# Lab 6 — Crypto Attacks and Implementation Mistakes

![Lab](https://img.shields.io/badge/lab-6-red)
![Focus](https://img.shields.io/badge/focus-RSA%20attacks%20%7C%20PRNG%20%7C%20live%20CBC%20attacks-red)

This lab's whole premise, stated outright in its description, is the most important lesson in applied cryptography: **most real-world breaks come from implementation mistakes, not broken algorithms.** RSA and AES, used correctly, are not broken by anything in this lab. Used carelessly, they fall to decades-old, well-documented attacks.

<br>

## 6.1 Håstad's broadcast attack

![Difficulty](https://img.shields.io/badge/difficulty-medium-yellow)

> [!NOTE]
> **Style: "same plaintext, three keys, no salt."** A single bad habit — reusing a small public exponent with no padding — lets three separate, otherwise-secure-looking ciphertexts combine into one trivial solve.

### The setup

The *same* alert message was broadcast to three stations, each encrypted with textbook RSA, `e = 3`, under three **different** moduli `n1`, `n2`, `n3` (so it's not the exact "common modulus" trick from Lab 3 — here, the repetition is in the *exponent and message*, not the modulus).

### Why reusing e=3 across recipients is fatal (with no padding)

Since `m < n1, n2, n3` (the message is smaller than every modulus) and there's no random padding, we have:

```text
c1 = m³ mod n1
c2 = m³ mod n2
c3 = m³ mod n3
```

The **Chinese Remainder Theorem (CRT)** combines these three congruences into one: it finds the unique number, modulo `n1 × n2 × n3`, that satisfies all three simultaneously. Since `m³` is smaller than `n1 × n2 × n3` (three moduli multiplied together, versus one cubed message), that combined result **is exactly `m³`** — no wraparound, just like Lab 3's small-exponent attack. One cube root away from the flag.

```mermaid
flowchart LR
    C1["c1 = m³ mod n1"] --> CRT["Chinese Remainder<br/>Theorem"]
    C2["c2 = m³ mod n2"] --> CRT
    C3["c3 = m³ mod n3"] --> CRT
    CRT --> M3["m³ (exactly, no modulus left)"]
    M3 --> ROOT["integer cube root"]
    ROOT --> M["m (the plaintext)"]
    style M fill:#d4edda,stroke:#28a745,color:#000
```

### The code

```python
def extended_gcd(a, b):
    if b == 0: return a, 1, 0
    g, x, y = extended_gcd(b, a % b)
    return g, y, x - (a // b) * y

def crt(residues, moduli):
    total = 1
    for m in moduli: total *= m
    result = 0
    for r, m in zip(residues, moduli):
        partial = total // m
        _, inverse, _ = extended_gcd(partial, m)
        result += r * partial * inverse
    return result % total

combined = crt([c1, c2, c3], [n1, n2, n3])   # == m**3 exactly
m = integer_cube_root(combined)
assert m ** 3 == combined
```

### Flag

```text
ThunderCipher{h4st4d_br04dc4st_cr7_m4g1c}
```

### Lesson

This is **Håstad's broadcast attack**, a classic named result from 1988. Using a small public exponent (`e=3`) is not inherently fatal — the fatal part is combining it with **no padding** and **sending the same message to multiple recipients**. Modern RSA (OAEP padding, random per-message salting) defeats this completely, because padding makes every ciphertext encrypt a *different* randomized number, breaking the CRT trick entirely.

<br>

## 6.2 Wiener's attack on a small private exponent

![Difficulty](https://img.shields.io/badge/difficulty-medium-yellow)

> [!IMPORTANT]
> **Style: reading the warning sign.** A genuinely enormous public exponent `e` is itself a red flag worth recognizing on sight, before doing any math.

### The tell

```text
n = 1081...728361      (1024-bit, unremarkable)
e = 2149...504221      (also ~1024 bits — nearly as big as n itself!)
```

A normal RSA public exponent is small — usually the fixed value `65537`. Seeing `e` anywhere close to the size of `n` itself is a strong hint: for `e` to be that large, the corresponding private exponent `d` (defined by `e·d ≡ 1 mod φ(n)`) is very likely **unusually small**.

### Why a small `d` breaks everything

**Wiener's attack** (1990) shows that if `d < n^0.25 / 3` (roughly: `d` smaller than about a quarter of `n`'s bit-length), the attacker can recover `d` directly from the public key alone — no factoring required — using the theory of **continued fractions**. The exponent `e/n` is expanded into a continued fraction, and one of its early "convergents" (best small-denominator approximations) turns out to equal `d` exactly.

```mermaid
flowchart LR
    E["e / n as a fraction"] --> CF["Continued fraction<br/>expansion"]
    CF --> CV["A handful of convergents<br/>(candidate k/d pairs)"]
    CV --> CHK["Check: does this d<br/>make phi(n) factor n<br/>back into two primes?"]
    CHK -- "yes" --> D["Found it! This is the real d"]
    style D fill:#d4edda,stroke:#28a745,color:#000
```

### The code (continued fractions, from scratch)

```python
def continued_fraction(num, den):
    terms = []
    while den:
        q = num // den
        terms.append(q)
        num, den = den, num - q * den
    return terms

def convergents(terms):
    nums, dens = [], []
    for i, t in enumerate(terms):
        if i == 0: n, d = t, 1
        elif i == 1: n, d = t*terms[0] + 1, t
        else: n, d = t*nums[-1] + nums[-2], t*dens[-1] + dens[-2]
        nums.append(n); dens.append(d)
    return list(zip(nums, dens))

def wiener_attack(e, n):
    for k, d in convergents(continued_fraction(e, n)):
        if k == 0 or (e*d - 1) % k != 0:
            continue
        phi = (e*d - 1) // k
        b = n - phi + 1                 # p + q, if this k,d pair is correct
        disc = b*b - 4*n                # discriminant of x^2 - (p+q)x + pq = 0
        root = isqrt(disc) if disc >= 0 else -1
        if root*root == disc and (b - root) % 2 == 0:
            return d                    # verified: p and q come out as integers
    return None
```

Only a handful of convergents need checking — this finishes in milliseconds, even for a 1024-bit key.

### Flag

```text
ThunderCipher{w13n3r_s4ys_d_t00_sm4ll}
```

### Lesson

**Both RSA exponents need to be "reasonably sized."** A tiny `e` without padding breaks RSA (Lab 3, Lab 6.1); a tiny `d` breaks it too, from the opposite direction, via Wiener's attack. This is precisely why `e = 65537` became the universal standard — large enough to avoid small-exponent attacks, small enough to keep encryption fast, and (critically) never so large that it forces `d` to be dangerously small.

<br>

## 6.3 Predictable randomness (time-seeded PRNG)

![Difficulty](https://img.shields.io/badge/difficulty-easy--medium-yellowgreen)

> [!CAUTION]
> **Style: reconnaissance first, brute force second.** A server log hands us almost everything we need before we write a single line of cryptographic code.

### The leaked source code

```python
random.seed(int(time.time()))                      # seeded with the current time
key = random.getrandbits(128).to_bytes(16, "big")
iv = random.getrandbits(128).to_bytes(16, "big")
```

### Why this is catastrophic, not just "a bit weak"

Python's `random` module is a **Mersenne Twister** — a high-quality PRNG for simulations and games, but explicitly **not cryptographically secure**, and Python's own documentation says so. Its entire internal state is determined completely by its seed. If an attacker can guess (or narrow down) the seed, they can reproduce *every* "random" value it ever produces — the AES key and IV included.

`time.time()` as a seed is a Unix timestamp: an ordinary integer that increases by exactly 1 every second. If we know roughly *when* the encryption happened, the search space collapses from "astronomically large" to "a few thousand integers":

```mermaid
flowchart LR
    LOG["server.log:<br/>backup ran between<br/>10:00 and 11:00 UTC"] --> WIN["Search window:<br/>3,600 possible seeds"]
    WIN --> LOOP["For each second in<br/>that window: re-derive<br/>key + IV, try decrypting"]
    LOOP --> CHK{"Valid padding AND<br/>readable text?"}
    CHK -- "yes" --> FOUND["That's the real seed!"]
    style FOUND fill:#d4edda,stroke:#28a745,color:#000
```

`server.log` gives us exactly that window: the backup job (which encrypted the flag "somewhere in between") ran from 10:00:00 to 11:00:00 UTC — a 3,600-second search space.

### The code

```python
import random, datetime

ciphertext = bytes.fromhex(open('output.txt').read().strip())
start = int(datetime.datetime(2026, 12, 19, 10, 0, 0, tzinfo=datetime.timezone.utc).timestamp())
end   = int(datetime.datetime(2026, 12, 19, 11, 0, 0, tzinfo=datetime.timezone.utc).timestamp())

for seed in range(start, end + 1):
    random.seed(seed)
    key = random.getrandbits(128).to_bytes(16, 'big')
    iv  = random.getrandbits(128).to_bytes(16, 'big')
    decryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    plaintext = decryptor.update(ciphertext) + decryptor.finalize()
    if looks_like_valid_plaintext(plaintext):      # padding check, as in Lab 2.4
        print(seed, plaintext)
        break
```

3,600 iterations finishes in well under a second.

### Flag

```text
ThunderCipher{t1m3_1s_n0t_4_s33d}
```

### Lesson

**Never use a general-purpose PRNG for anything security-related — use a cryptographically secure one.** In Python, that means `secrets.token_bytes()` or `os.urandom()`, never the `random` module. The flaw here isn't really "the seed was too predictable" in isolation — it's using the wrong *kind* of random number generator for the job in the first place. (Side note: this exact mistake — using Mersenne Twister output directly as cryptographic key material — has shown up in real vulnerable software and CTFs for years; the fix is always the same, swap libraries.)

<br>

## 6.4 CBC bit-flipping (live service)

![Difficulty](https://img.shields.io/badge/difficulty-medium-yellow)
![Service](https://img.shields.io/badge/live%20service-port%201337-red)

> [!WARNING]
> **Style: attacking a running target.** This challenge is a live TCP service, not a static file. We read the server's own source code first, then exploit the exact behavior it describes.

### What the server does (from `server.py`)

1. On connect, it encrypts a fixed profile string with AES-128-CBC and a secret key, and hands us `IV || ciphertext` in hex:

   ```python
   PROFILE = b"role=guest;uid=1003;team=thunder"
   ```

2. It then reads back any `IV || ciphertext` (hex) we send, decrypts it with the **same secret key**, and checks whether the decrypted `role` field equals `admin`.

We don't know the AES key, and we're not meant to. **CBC bit-flipping doesn't need it.**

### Why flipping IV bits works

In CBC mode, decrypting the first block of ciphertext uses:

```text
plaintext_block_0 = AES_decrypt(key, ciphertext_block_0) XOR IV
```

The IV is simply XORed in at the very end — and we control the IV completely, since we're the ones sending it! Flip a bit in the IV, and the **exact same bit** flips in the decrypted first plaintext block, with **no effect at all** on any other block (because only block 0 depends on the IV). No key needed; no guessing required.

```mermaid
flowchart LR
    subgraph Server["What the server decrypts"]
        IV["Our chosen IV"] -->|"XOR"| P0["Plaintext block 0"]
        D["AES_decrypt(C0)"] -->|"XOR"| P0
    end
    IV -.->|"flip bits here"| FLIP["Same bits flip in P0,<br/>nothing else changes"]
    style FLIP fill:#f8d7da,stroke:#dc3545,color:#000
```

### Picking the right bits to flip

`"guest"` and `"admin"` are both exactly **5 letters** — a convenient coincidence (or deliberate hint!) that means we don't need to change the message's length at all, which would otherwise break the padding. Both words fall entirely inside the first 16-byte block, so a pure IV-bit-flip is all we need:

```text
role=guest;uid=1003;team=thunder
     ^^^^^
     bytes 5-9, inside block 0 (bytes 0-15)
```

To turn ciphertext byte `i`'s decrypted output from `old_byte` into `new_byte`, XOR the IV at position `i` with `old_byte XOR new_byte`:

```python
PROFILE_TEMPLATE = b"role=guest;uid=1003;team=thunder"

iv, ciphertext = bytearray(token[:16]), token[16:]

old_word, new_word = b"guest", b"admin"
start = PROFILE_TEMPLATE.index(old_word)
for i in range(len(old_word)):
    iv[start + i] ^= old_word[i] ^ new_word[i]

forged_token = bytes(iv) + ciphertext   # same ciphertext, modified IV
```

Sending `forged_token` back makes the server decrypt it to `role=admin;uid=1003;team=thunder` — a message we were never given the key to create, built entirely out of a legitimate message we *were* given.

### Full exploit

```python
import socket

sock = socket.create_connection((host, port))
f = sock.makefile('rwb')
f.readline(); f.readline()
token = bytes.fromhex(f.readline().decode().strip())
f.readline()

iv, ciphertext = bytearray(token[:16]), token[16:]
old_word, new_word = b"guest", b"admin"
start = b"role=guest;uid=1003;team=thunder".index(old_word)
for i in range(len(old_word)):
    iv[start + i] ^= old_word[i] ^ new_word[i]

f.write((bytes(iv) + ciphertext).hex().encode() + b"\n"); f.flush()
print(f.readline().decode())   # "Welcome, admin. ThunderCipher{...}"
```

> [!TIP]
> This exact exploit was verified by running the lab's own `server.py` locally (`FLAG=... python3 server.py 1337`) and attacking `127.0.0.1` before pointing it at the real host — a good habit whenever you have the server's source code available.

### Lesson

**Encryption alone does not guarantee integrity.** AES-CBC hides the *content* of data, but it has no built-in way to detect *tampering* — an attacker who can predictably manipulate ciphertext bits can predictably manipulate plaintext bits, without ever learning the key. This is exactly why modern protocols use **authenticated encryption** (AES-GCM, ChaCha20-Poly1305), which adds a cryptographic check that fails loudly the instant a single bit is altered.

<br>

## 6.5 CBC padding-oracle attack (live service)

![Difficulty](https://img.shields.io/badge/difficulty-hard-red)
![Service](https://img.shields.io/badge/live%20service-port%201338-red)

> [!CAUTION]
> **Style: an oracle that says almost nothing — and that's enough.** This is one of the most famous attacks in applied cryptography (Vaudenay, 2002), and it needs only a single bit of information per guess: VALID or INVALID.

### What the server does

It encrypts a secret message with AES-CBC and gives us `IV || ciphertext`. It will then decrypt **any** `IV || ciphertext` we send back — but it tells us *only* whether the PKCS#7 padding came out valid, never the actual plaintext:

```python
self.say("VALID" if padding_ok(pt) else "INVALID")
```

That single bit, asked up to 256 times per byte, is enough to decrypt the **entire message without ever learning the AES key.**

### The key insight: padding as a side channel

Recall CBC decryption: `plaintext_block[i] = AES_decrypt(ciphertext_block[i]) XOR ciphertext_block[i-1]`. If we can control `ciphertext_block[i-1]` completely (by forging a fake "previous block" — for the final block, that's whatever we send as our IV-equivalent), we can manipulate the **last byte** of the resulting plaintext directly, byte by byte, and use the oracle's VALID/INVALID answer to learn one byte of `AES_decrypt(ciphertext_block[i])` at a time — without ever decrypting anything ourselves.

```mermaid
flowchart TD
    A["Forge a fake previous block,<br/>try all 256 values for its last byte"] --> B["Send fake_block + real target_block"]
    B --> C{"Server says<br/>VALID padding?"}
    C -- "yes" --> D["Last plaintext byte must be 0x01<br/>(or we confirm it isn't a fluke)"]
    C -- "no" --> A
    D --> E["XOR trick reveals one byte of<br/>the TRUE intermediate value"]
    E --> F["Repeat for byte 2 (target pad=0x02 0x02),<br/>then byte 3, 4, ... all 16"]
    F --> G["Full plaintext block recovered —<br/>no key needed, ever"]
    style G fill:#d4edda,stroke:#28a745,color:#000
```

### Working one byte at a time, from the end of the block

To recover the **last** byte of a 16-byte block: try all 256 possible values for byte 15 of a forged "previous block" (keeping all other bytes 0), and send `forged_block + real_target_block` to the oracle. Exactly one guess will make the padding look like a valid single `0x01` byte (the simplest valid padding) — when the oracle says VALID, that guess reveals:

> `intermediate[15] = guess XOR 0x01`
>
> `true_plaintext[15] = intermediate[15] XOR real_previous_block[15]`

Then, to find byte 14, we first **force** byte 15 of the plaintext to read `0x02` (using the `intermediate[15]` we just learned), and search for the byte-14 guess that makes the padding read `0x02 0x02` — a valid 2-byte pad. Repeat up through all 16 bytes, then slide the whole process to the next block.

### Handling one subtlety

When testing for a trailing `0x01` pad, there's a small chance of a false positive where a *different*, longer padding (`0x02 0x02`) also happens to look valid. The standard fix: after a hit, flip the byte right before it and re-test — a genuine `0x01` hit stays valid either way, but a `0x02 0x02` false positive won't.

### The code (full block-decryption routine)

```python
def decrypt_block(oracle, prev_block, target_block):
    intermediate = bytearray(16)
    plaintext = bytearray(16)

    for pad_val in range(1, 17):
        pos = 16 - pad_val
        for guess in range(256):
            fake_prev = bytearray(16)
            fake_prev[pos] = guess
            for i in range(pos + 1, 16):
                fake_prev[i] = intermediate[i] ^ pad_val

            if not oracle.is_valid(bytes(fake_prev) + target_block):
                continue
            if pad_val == 1:                       # rule out the 0x02 0x02 false positive
                check = bytearray(fake_prev); check[pos - 1] ^= 0xFF
                if not oracle.is_valid(bytes(check) + target_block):
                    continue

            intermediate[pos] = guess ^ pad_val
            plaintext[pos] = intermediate[pos] ^ prev_block[pos]
            break

    return bytes(plaintext)
```

A full standalone, runnable version lives in [`Lab6-Crypto-Attacks/question-5/padding_oracle_client.py`](Lab6-Crypto-Attacks/question-5/padding_oracle_client.py). In the worst case it needs `16 × 256 = 4096` requests per 16-byte block — still fast enough to finish in well under a minute over a normal network connection.

### Lesson

**Revealing even one bit of information about decryption success can be enough to break an entire cipher.** This exact flaw, discovered by Serge Vaudenay in 2002, has been found in real production systems for *years* afterward — including early versions of ASP.NET, JavaServer Faces, and several VPN products — because "tell the user their padding was wrong" felt like a harmless, helpful error message. The fix: use authenticated encryption (again, AES-GCM), and when you must report a decryption failure, give exactly one generic error for *every* kind of failure.

---

| Previous | Index | Next |
| :--- | :---: | ---: |
| [‹ Lab 5 — PKI and Certificates](../Lab5-PKI-and-Certificates/README.md) | [Cryptography Index](../README.md) | [Lab 7 — Final Challenge ›](../Lab7-Final-Challenge/README.md) |

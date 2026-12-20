# Crypto Labs 5 & 6 — Beginner-Friendly Writeups

![Category](https://img.shields.io/badge/category-cryptography-blue)
![Topics](https://img.shields.io/badge/topics-PKI%20%7C%20X.509%20%7C%20RSA%20attacks%20%7C%20CBC%20attacks-purple)
![Language](https://img.shields.io/badge/solvers-Python%203.8%2B-yellow)
![Level](https://img.shields.io/badge/level-easy-brightgreen)
![Solved](https://img.shields.io/badge/solved-9%20%2F%209-success)

> Two CTF-style labs, nine challenges, solved step by step in Python (plus OpenSSL for certificate work).
> **No prior crypto knowledge is assumed.** If you can read basic Python, you can follow along.
>
> These pair with the earlier [`Lab1`–`Lab4`](#) writeups. Lab 5 covers PKI/certificates; Lab 6 is a tour of real-world implementation mistakes — the kind that break systems even when the underlying math (RSA, AES) is sound.

---

## Table of contents

- [How to use this repo](#how-to-use-this-repo)
- [Results at a glance](#results-at-a-glance)
- [Setup](#setup)
- [Lab 5 — PKI and Certificates](#lab-5--pki-and-certificates)
  - [5.1 A flag hidden across an X.509 certificate](#51-a-flag-hidden-across-an-x509-certificate)
  - [5.2 Which certificate does the CA really trust?](#52-which-certificate-does-the-ca-really-trust)
  - [5.3 Cracking an encrypted private key](#53-cracking-an-encrypted-private-key)
  - [5.4 Shared RSA primes across certificates](#54-shared-rsa-primes-across-certificates)
- [Lab 6 — Crypto Attacks and Implementation Mistakes](#lab-6--crypto-attacks-and-implementation-mistakes)
  - [6.1 Håstad's broadcast attack](#61-håstads-broadcast-attack)
  - [6.2 Wiener's attack on a small private exponent](#62-wieners-attack-on-a-small-private-exponent)
  - [6.3 Predictable randomness (time-seeded PRNG)](#63-predictable-randomness-time-seeded-prng)
  - [6.4 CBC bit-flipping (live service)](#64-cbc-bit-flipping-live-service)
  - [6.5 CBC padding-oracle attack (live service)](#65-cbc-padding-oracle-attack-live-service)
- [Other tools that solve these](#other-tools-that-solve-these)
- [Glossary](#glossary)
- [Key takeaways](#key-takeaways)

---

## How to use this repo

```text
.
├── README.md
├── solve_lab5.py                          <- solves all 4 Lab 5 challenges
├── solve_lab6.py                          <- solves all 5 Lab 6 challenges (incl. 2 live services)
├── requirements.txt
├── Lab5-PKI-and-Certificates/
└── Lab6-Crypto-Attacks/
    └── question-5/padding_oracle_client.py   <- standalone copy of the Q5 attack
```

```bash
pip install -r requirements.txt                 # needs 'cryptography'; also needs OpenSSL on PATH

python3 solve_lab5.py Lab5-PKI-and-Certificates

python3 solve_lab6.py Lab6-Crypto-Attacks        # Questions 1-3 (static files)
python3 solve_lab6.py --q4 <host> 1337           # Question 4 (live service)
python3 solve_lab6.py --q5 <host> 1338           # Question 5 (live service)
```

A **flag** is the hidden secret you hunt for in a CTF (Capture The Flag). Here every flag looks like `ThunderCipher{...}`.

> [!IMPORTANT]
> Questions 4 and 5 in Lab 6 connect to a running server over the network — they can't be solved from static files alone. Every exploit in this repo was verified by running the lab's own `server.py` locally and attacking that copy, before pointing the same code at the real host and port.

---

## Results at a glance

### Lab 5 — PKI and Certificates

| # | Challenge | Technique | Flag |
|:-:|-----------|-----------|------|
| 1 | Flag hidden in a certificate | Read every field with `openssl x509 -text` | `ThunderCipher{x509_f13lds_h1d3_s3cr3ts}` |
| 2 | Which cert does the CA trust? | `openssl verify` against the root CA | CN = `ThunderCipher{ch41n_0f_trust_v3r1f13d}` |
| 3 | Encrypted private key | Wordlist-crack the PKCS#8 passphrase, then RSA-OAEP decrypt | `ThunderCipher{w34k_p4ssphr4s3_w34k_pr1v4t3_k3y}` |
| 4 | Recover gamma's key | Shared-prime GCD attack across two certificates | `ThunderCipher{sh4r3d_pr1m3s_br34k_c3rt1f1c4t3s}` |

### Lab 6 — Crypto Attacks and Implementation Mistakes

| # | Challenge | Real-world name | Flag |
|:-:|-----------|------------------|------|
| 1 | Same message, 3 recipients, `e=3`, no padding | Håstad's broadcast attack | `ThunderCipher{h4st4d_br04dc4st_cr7_m4g1c}` |
| 2 | Enormous public exponent `e` | Wiener's attack (small `d`) | `ThunderCipher{w13n3r_s4ys_d_t00_sm4ll}` |
| 3 | `random.seed(int(time.time()))` | Predictable PRNG seed | `ThunderCipher{t1m3_1s_n0t_4_s33d}` |
| 4 | Encrypted session token, live service | CBC bit-flipping | *(your own live flag — see below)* |
| 5 | VALID/INVALID oracle, live service | CBC padding-oracle (Vaudenay) attack | *(your own live flag — see below)* |

> [!NOTE]
> Questions 4 and 5 generate a **fresh random AES key and a fresh flag environment variable every time the server starts**, so there's no single fixed flag to publish here — the exploit code is what matters. Every code sample below was proven against a local test run of the lab's exact `server.py`, printing `ThunderCipher{BITFLIP_TEST}` and `ThunderCipher{ORACLE_TEST}` as stand-ins; pointing the same script at the real `host:port` recovers the real flag the same way.

---

## Setup

```bash
pip install -r requirements.txt   # 'cryptography' for X.509 / RSA / AES work
```

OpenSSL's command-line tool is used directly for Lab 5's certificate inspection — it ships by default on macOS and Linux; on Windows, Git Bash or WSL both include it.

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

# Lab 5 — PKI and Certificates

![Lab](https://img.shields.io/badge/lab-5-blue)
![Focus](https://img.shields.io/badge/focus-X.509%20%7C%20CAs%20%7C%20private%20keys-lightblue)

PKI (Public Key Infrastructure) is the system of certificates and certificate authorities that makes HTTPS trustworthy. A certificate is a public key plus a name, signed by someone (a CA) who vouches that the name and key really belong together.

<br>

## 5.1 A flag hidden across an X.509 certificate

![Difficulty](https://img.shields.io/badge/difficulty-easy-brightgreen)

> [!NOTE]
> **Style: a guided tour of a certificate's anatomy.** We open one certificate and read it field by field — every one of them, including the ones most people skip.

### What's actually inside a certificate?

An X.509 certificate is a structured document, not just "a public key." Opening it with `openssl x509 -text` reveals every section:

```bash
openssl x509 -in server.pem -text -noout
```

```mermaid
flowchart TD
    CERT["server.pem"] --> SUBJ["Subject / Issuer<br/>(CN, O, OU fields)"]
    CERT --> SAN["Subject Alternative Name<br/>(DNS names, URIs, etc.)"]
    CERT --> EXT["Custom / vendor extensions<br/>(arbitrary OIDs)"]
    CERT --> SIG["Signature"]
    style SUBJ fill:#d4edda,stroke:#28a745,color:#000
    style SAN fill:#d4edda,stroke:#28a745,color:#000
    style EXT fill:#d4edda,stroke:#28a745,color:#000
```

### Where each flag piece was hiding

| Flag part | Where it lives | What it looks like in `-text` output |
|---|---|---|
| **Part 1** | The Issuer/Subject **Organizational Unit (OU)** field | `OU = part1=ThunderCipher{x509_` |
| **Part 2** | A **Subject Alternative Name** URI | `URI:urn:thundercipher:part2:f13lds_` |
| **Part 3** | A **custom X.509 extension** (an arbitrary OID nobody usually reads) | `1.3.6.1.4.1.55555.1.1: part3=h1d3_s3cr3ts}` |

### The code

```python
import subprocess, re

text = subprocess.run(
    ["openssl", "x509", "-in", "server.pem", "-text", "-noout"],
    capture_output=True, text=True, check=True,
).stdout

part1 = re.search(r"part1=(\S+)", text).group(1)
part2 = re.search(r"part2:(\S+?)(?:$|\s)", text).group(1).rstrip(",")
part3 = re.search(r"part3=(\S+)", text).group(1)

print(part1 + part2 + part3)
```

### Flag

```text
ThunderCipher{x509_f13lds_h1d3_s3cr3ts}
```

### Lesson

A certificate has far more fields than the ones a browser shows you in its padlock UI. **Subject Alternative Names and custom extensions are plain text, not encrypted or hidden**, and tools (and attackers) that only glance at the Common Name can miss data sitting in plain sight elsewhere in the same file.

<br>

## 5.2 Which certificate does the CA really trust?

![Difficulty](https://img.shields.io/badge/difficulty-easy-brightgreen)

> [!TIP]
> **Style: don't trust names, verify math.** All six certificates *claim* to be signed by the same root CA. Only cryptographic verification tells us which one actually is.

### Why "issuer name matches" isn't enough

Every one of the six `server_N.pem` files lists `Issuer: CN = ThunderCipher Root CA` — but **anyone can type that text into a certificate**, signed or not. The issuer *field* is just a claim. What actually matters is whether the certificate's digital **signature** verifies against the CA's real public key:

```mermaid
flowchart LR
    C["Certificate claims:<br/>'Issuer: Root CA'"] --> Q{"Does the signature<br/>verify with the CA's<br/>real public key?"}
    Q -- "yes" --> T["Genuinely trusted"]
    Q -- "no" --> F["Forged / corrupted —<br/>the name means nothing"]
    style T fill:#d4edda,stroke:#28a745,color:#000
    style F fill:#f8d7da,stroke:#dc3545,color:#000
```

### Checking all six at once

```bash
for i in 1 2 3 4 5 6; do
    echo "--- server_$i ---"
    openssl verify -CAfile root_ca.pem certs/server_$i.pem
done
```

Five of the six fail with `certificate signature failure` — their signatures don't check out against the root CA's public key, no matter what their `Issuer` field says. Only **`server_5.pem`** prints `OK`.

```python
import subprocess

for i in range(1, 7):
    result = subprocess.run(
        ["openssl", "verify", "-CAfile", "root_ca.pem", f"certs/server_{i}.pem"],
        capture_output=True, text=True,
    )
    if "OK" in result.stdout:
        print(f"server_{i}.pem is genuinely trusted")
```

### Flag

The flag **is** the Common Name of the one certificate that actually verifies:

```text
ThunderCipher{ch41n_0f_trust_v3r1f13d}
```

### Lesson

**Never trust a certificate's claimed issuer without verifying the signature.** This is exactly what every browser and TLS library does automatically and silently on every HTTPS connection — and exactly what attackers hope you *won't* do if you ever inspect certificates by hand.

<br>

## 5.3 Cracking an encrypted private key

![Difficulty](https://img.shields.io/badge/difficulty-easy-brightgreen)

> [!IMPORTANT]
> **Style: "the lock is strong, the passphrase is weak."** RSA-2048 and AES-256 (which protects the key file itself) are both fine here. The passphrase a human chose is the actual weak point.

### What's inside an "ENCRYPTED PRIVATE KEY"

```text
-----BEGIN ENCRYPTED PRIVATE KEY-----
...
-----END ENCRYPTED PRIVATE KEY-----
```

This is a **PKCS#8** private key, itself encrypted (usually with AES, derived from a passphrase via PBKDF2) so that even if the file leaks, it's useless without the passphrase. That's a good design — *if* the passphrase is strong.

### Cracking the passphrase

We don't need to know the encryption details — Python's `cryptography` library handles that. We just need the *right passphrase*, which we find the same way as cracking a password hash in Lab 4: try a wordlist.

```python
from cryptography.hazmat.primitives.serialization import load_pem_private_key

pem_bytes = open('private_key.pem', 'rb').read()

for word in common_passwords:
    try:
        private_key = load_pem_private_key(pem_bytes, password=word.encode())
        print("passphrase found:", word)
        break
    except Exception:
        continue   # wrong guess - try the next word
```

The passphrase turns out to be **`iloveyou`** — a password that regularly appears in the top 10 of every leaked-password list ever published.

### Decrypting the flag

`flag.enc` is exactly 256 bytes — the size of an RSA-2048 ciphertext — so it's RSA-encrypted directly, using **OAEP** padding (the modern, secure RSA padding scheme):

```python
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes

ciphertext = open('flag.enc', 'rb').read()
plaintext = private_key.decrypt(
    ciphertext,
    padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
)
print(plaintext.decode())
```

### Flag

```text
ThunderCipher{w34k_p4ssphr4s3_w34k_pr1v4t3_k3y}
```

### Lesson

Encrypting a private key is only as strong as the passphrase protecting it. This is the exact same lesson as Lab 2's 4-digit PIN and Lab 4's HMAC key, now applied to the thing meant to protect *every other secret* — a private key. A weak passphrase here undermines the entire certificate chain built on top of it.

<br>

## 5.4 Shared RSA primes across certificates

![Difficulty](https://img.shields.io/badge/difficulty-medium-yellow)

> [!CAUTION]
> **Style: a one-line attack with an outsized real-world history.** This single `gcd()` call is responsible for breaking thousands of real embedded devices.

### The setup

Three certificates — `alpha`, `beta`, `gamma` — each with their own RSA key pair. All look equally secure at a glance (1023–1024-bit moduli, the usual `e=65537`).

### The real-world vulnerability this recreates

RSA key generation needs two large **random** primes, `p` and `q`. If the random number generator feeding that process has **too little entropy** — a well-documented problem on embedded devices, routers, and IoT gear that generate keys immediately at first boot, before the OS has gathered enough randomness — two *different* devices can unknowingly pick the **same prime** for one of their two factors. This exact flaw was the subject of the famous 2012 paper *["Mining Your Ps and Qs"](https://factorable.net/)*, which found tens of thousands of real-world RSA keys sharing primes with each other.

### Why a shared prime is catastrophic

If `n_alpha = p × q_alpha` and `n_gamma = p × q_gamma` share the same `p`, then:

> `gcd(n_alpha, n_gamma) = p`

Computing a GCD is extremely fast (microseconds), even for 1024-bit numbers — unlike factoring a single RSA modulus on its own, which would take longer than the age of the universe. **One shared prime silently converts an unbreakable problem into instant arithmetic.**

```mermaid
flowchart TD
    A["n_alpha = p × q_alpha"] --> G["gcd(n_alpha, n_gamma)"]
    B["n_gamma = p × q_gamma"] --> G
    G --> P["= p (the shared prime!)"]
    P --> QA["q_alpha = n_alpha / p"]
    P --> QG["q_gamma = n_gamma / p"]
    QG --> D["Full private key for gamma"]
    style P fill:#f8d7da,stroke:#dc3545,color:#000
    style D fill:#d4edda,stroke:#28a745,color:#000
```

### Finding the shared pair

```python
from cryptography import x509
from math import gcd

moduli = {}
for name in ("alpha", "beta", "gamma"):
    cert = x509.load_pem_x509_certificate(open(f"{name}.pem", "rb").read())
    moduli[name] = cert.public_key().public_numbers().n

for a in moduli:
    for b in moduli:
        if a < b and gcd(moduli[a], moduli[b]) > 1:
            print(f"{a} and {b} share a prime factor!")
```

`alpha` and `gamma` share one; `beta` is unrelated.

### Recovering gamma's private key

```python
p = gcd(moduli['alpha'], moduli['gamma'])
q_gamma = moduli['gamma'] // p

e = 65537
phi = (p - 1) * (q_gamma - 1)
d = pow(e, -1, phi)            # gamma's private exponent, fully recovered

m = pow(c, d, moduli['gamma'])  # decrypt the message addressed to gamma
```

### Flag

```text
ThunderCipher{sh4r3d_pr1m3s_br34k_c3rt1f1c4t3s}
```

### Lesson

**The size of an RSA key tells you nothing if the randomness behind it is weak.** A 1024-bit (or even 4096-bit) key is only as strong as the entropy source that generated its primes. This is why modern systems collect and mix multiple sources of real-world randomness (hardware noise, timing jitter, OS entropy pools) before ever generating a key — and why security audits specifically check large key collections for shared factors.

---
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

## Other tools that solve these

| Tool | What it does | Helps with |
|------|--------------|:----------:|
| **OpenSSL** (`openssl x509`, `openssl verify`, `openssl rsa`) | Inspect, verify and manipulate certificates and keys from the command line | Lab 5 (5.1, 5.2, 5.3) |
| **John the Ripper** (`openssl2john.py` + `john`) | Dedicated, GPU-accelerated cracking of encrypted PEM/PKCS#8 passphrases | Lab 5 (5.3) |
| [**RsaCtfTool**](https://github.com/RsaCtfTool/RsaCtfTool) | Automates shared-prime detection, Wiener's attack, Håstad's broadcast attack and more | Lab 5 (5.4), Lab 6 (6.1, 6.2) |
| [**SageMath**](https://www.sagemath.org/) | Built-in `continued_fraction()`, `crt()`, and arbitrary-precision number theory | Lab 6 (6.1, 6.2) |
| **pwntools** | Simplifies talking to live TCP services (`remote()`, byte packing helpers) | Lab 6 (6.4, 6.5) |
| [**PadBuster**](https://github.com/AonCyberLabs/PadBuster) | A dedicated, off-the-shelf CBC padding-oracle exploitation tool | Lab 6 (6.5) |
| **Python `cryptography` library** | AES/RSA primitives, X.509 parsing, used throughout every solver here | Lab 5, Lab 6 |
| [**CyberChef**](https://gchq.github.io/CyberChef/) | Quick manual hex/AES experiments while prototyping an attack | Lab 6 (6.3, 6.4, 6.5) |

---

## Glossary

| Term | Meaning |
|------|---------|
| **X.509** | The standard format for public-key certificates |
| **Certificate Authority (CA)** | An entity whose signature on a certificate is meant to be trusted |
| **Subject Alternative Name (SAN)** | A certificate field listing extra names (DNS, URI, etc.) the cert is valid for |
| **PKCS#8** | A standard format for storing private keys, optionally passphrase-encrypted |
| **OAEP** | A secure, randomized padding scheme for RSA encryption |
| **Shared prime (RSA)** | Two different RSA keys that accidentally use the same prime factor |
| **Håstad's broadcast attack** | Recovering a message sent with small `e`, no padding, to multiple recipients |
| **Wiener's attack** | Recovering a small RSA private exponent `d` via continued fractions |
| **Mersenne Twister** | Python's default `random` PRNG — fast and high-quality, but not cryptographically secure |
| **CBC bit-flipping** | Modifying ciphertext/IV bits to predictably alter decrypted plaintext bits |
| **Padding oracle** | A system that leaks whether decrypted padding was valid, enabling full plaintext recovery |
| **Authenticated encryption** | Encryption that also detects tampering (e.g. AES-GCM), unlike plain AES-CBC |

---

## Key takeaways

> **Every challenge in Lab 6, and three of Lab 5's four, is an implementation mistake layered on top of sound mathematics.**

| Root cause | Where it showed up |
|---|---|
| Trusting a claimed name instead of verifying a signature | Lab 5.2 |
| A weak human-chosen secret protecting strong cryptography | Lab 5.3 |
| Weak randomness when generating keys | Lab 5.4 |
| No padding + a small exponent + message reuse | Lab 6.1 |
| An exponent chosen without respecting both ends of the RSA math | Lab 6.2 |
| Using a non-cryptographic PRNG for cryptographic secrets | Lab 6.3 |
| Encryption with no integrity check | Lab 6.4 |
| Leaking even one bit of information about decryption success | Lab 6.5 |

Across all six labs so far, the pattern holds: **the math of modern cryptography is extraordinarily strong. Nearly every real break comes from how people implement, configure, or operate it.**

---

<sub>Educational writeup for a university cryptography course. All challenge data comes from the provided lab files. Live-service exploits (6.4, 6.5) were verified against local copies of the lab's own server.py before being pointed at any real host.</sub>

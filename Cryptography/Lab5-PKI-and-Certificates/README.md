[← Cryptography Index](../README.md) · [‹ Prev: Lab 4](../Lab4-Hashing-and-Signatures/README.md) · [Next: Lab 6 ›](../Lab6-Crypto-Attacks/README.md)

## Results at a Glance

| # | Challenge | Technique | Flag |
|:-:|-----------|-----------|------|
| 1 | Flag hidden in a certificate | Read every field with `openssl x509 -text` | `ThunderCipher{x509_f13lds_h1d3_s3cr3ts}` |
| 2 | Which cert does the CA trust? | `openssl verify` against the root CA | CN = `ThunderCipher{ch41n_0f_trust_v3r1f13d}` |
| 3 | Encrypted private key | Wordlist-crack the PKCS#8 passphrase, then RSA-OAEP decrypt | `ThunderCipher{w34k_p4ssphr4s3_w34k_pr1v4t3_k3y}` |
| 4 | Recover gamma's key | Shared-prime GCD attack across two certificates | `ThunderCipher{sh4r3d_pr1m3s_br34k_c3rt1f1c4t3s}` |

## Running the Solver

```bash
cd ..
pip install -r requirements.txt
python3 solve_lab5.py Lab5-PKI-and-Certificates
```

> OpenSSL CLI (`openssl x509`, `openssl verify`, `openssl rsa`) is used for inspecting certificates.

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

---

| Previous | Index | Next |
| :--- | :---: | ---: |
| [‹ Lab 4 — Hashing and Signatures](../Lab4-Hashing-and-Signatures/README.md) | [Cryptography Index](../README.md) | [Lab 6 — Crypto Attacks ›](../Lab6-Crypto-Attacks/README.md) |

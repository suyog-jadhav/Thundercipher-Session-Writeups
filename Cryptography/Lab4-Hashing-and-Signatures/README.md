[← Cryptography Index](../README.md) · [‹ Prev: Lab 3](../Lab3-Asymmetric-Encryption/README.md) · [Next: Lab 5 ›](../Lab5-PKI-and-Certificates/README.md)

## Results at a Glance

| # | Challenge | Weakness | Flag / Result |
|:-:|-----------|----------|----------------|
| 1 | Hash cracking | Unsalted, common passwords | passwords recovered: `sunshine`, `dragon`, `princess` |
| 2 | Salted hash | Short numeric PIN | PIN recovered: `120728` |
| 3 | HMAC cookie | 4-character secret key | key `upxe`, admin cookie forged |
| 4 | RSA signatures | Only 1 of 8 is genuine | `ThunderCipher{0nly_tru5t_v3r1f13d_s1gn4tur3s}` |
| 5 | ECDSA nonce reuse | Repeated `r` value | `ThunderCipher{r3us3d_n0nc3_l34ks_3cdsa_k3y}` |

## Running the Solver

```bash
cd ..
pip install -r requirements.txt
python3 solve_lab4.py Lab4-Hashing-and-Signatures
```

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

| Previous | Index | Next |
| :--- | :---: | ---: |
| [‹ Lab 3 — Asymmetric Encryption](../Lab3-Asymmetric-Encryption/README.md) | [Cryptography Index](../README.md) | [Lab 5 — PKI and Certificates ›](../Lab5-PKI-and-Certificates/README.md) |
